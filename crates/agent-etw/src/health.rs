//! Periodic 2-second health sampler (`EventsLost`, `RealTimeBuffersLost`, WorkingSet, CPU %).

use crate::decoder::EtwCounters;
use arc_swap::ArcSwap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Default)]
pub struct HealthSnapshot {
    pub events_lost: u64,
    pub buffers_lost: u64,
    pub channel_dropped: u64,
    pub decode_errors: u64,
    pub cmdline_missing_count: u64,
    pub working_set_bytes: u64,
    pub cpu_percent: f32,
}

pub struct HealthMonitor {
    stop_flag: Arc<AtomicBool>,
    snapshot: Arc<ArcSwap<HealthSnapshot>>,
    thread: Option<JoinHandle<()>>,
}

impl HealthMonitor {
    pub fn start(counters: Arc<EtwCounters>, stop_flag: Arc<AtomicBool>) -> Self {
        let snapshot = Arc::new(ArcSwap::from_pointee(HealthSnapshot::default()));
        let snap_tx = Arc::clone(&snapshot);
        let stop_rx = Arc::clone(&stop_flag);

        let thread = std::thread::Builder::new()
            .name("ephem-health".into())
            .spawn(move || {
                #[cfg(windows)]
                let mut prev_cpu = sample_cpu_100ns();
                let mut prev_wall = Instant::now();

                while !stop_rx.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_secs(2));
                    if stop_rx.load(Ordering::Relaxed) {
                        break;
                    }

                    let elapsed_100ns = prev_wall.elapsed().as_nanos() as f64 / 100.0;
                    prev_wall = Instant::now();

                    #[cfg(windows)]
                    let (rss, cpu_pct) = {
                        let rss = sample_working_set_bytes();
                        let now_cpu = sample_cpu_100ns();
                        let delta = now_cpu.saturating_sub(prev_cpu) as f64;
                        prev_cpu = now_cpu;
                        let n_cpus = num_cpus_approx().max(1.0);
                        let pct = if elapsed_100ns > 0.0 {
                            ((delta / (elapsed_100ns * n_cpus)) * 100.0).clamp(0.0, 100.0)
                        } else {
                            0.0
                        };
                        (rss, pct as f32)
                    };
                    #[cfg(not(windows))]
                    let (rss, cpu_pct) = {
                        let _ = elapsed_100ns;
                        (0u64, 0.0f32)
                    };

                    counters.working_set_bytes.store(rss, Ordering::Relaxed);
                    counters
                        .cpu_percent_x100
                        .store((cpu_pct * 100.0) as u64, Ordering::Relaxed);

                    let next = HealthSnapshot {
                        events_lost: counters.events_lost.load(Ordering::Relaxed),
                        buffers_lost: counters.buffers_lost.load(Ordering::Relaxed),
                        channel_dropped: counters.channel_dropped.load(Ordering::Relaxed),
                        decode_errors: counters.decode_errors.load(Ordering::Relaxed),
                        cmdline_missing_count: counters
                            .cmdline_missing_count
                            .load(Ordering::Relaxed),
                        working_set_bytes: rss,
                        cpu_percent: cpu_pct,
                    };
                    snap_tx.store(Arc::new(next));
                }
            })
            .ok();

        Self {
            stop_flag,
            snapshot,
            thread,
        }
    }

    pub fn snapshot(&self) -> Arc<HealthSnapshot> {
        self.snapshot.load_full()
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for HealthMonitor {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(windows)]
fn sample_working_set_bytes() -> u64 {
    use std::mem::size_of;
    use windows::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
    };
    use windows::Win32::System::Threading::GetCurrentProcess;

    let mut pmc = PROCESS_MEMORY_COUNTERS {
        cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };
    // SAFETY: Valid current process pseudo-handle and initialized `PROCESS_MEMORY_COUNTERS`.
    let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) }.as_bool();
    if ok {
        pmc.WorkingSetSize as u64
    } else {
        0
    }
}

#[cfg(windows)]
fn sample_cpu_100ns() -> u64 {
    use windows::Win32::Foundation::FILETIME;
    use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: Valid current process pseudo-handle and FILETIME output pointers.
    if unsafe { GetProcessTimes(GetCurrentProcess(), &mut creation, &mut exit, &mut kernel, &mut user) }
        .is_ok()
    {
        let k = ((kernel.dwHighDateTime as u64) << 32) | (kernel.dwLowDateTime as u64);
        let u = ((user.dwHighDateTime as u64) << 32) | (user.dwLowDateTime as u64);
        k.saturating_add(u)
    } else {
        0
    }
}

#[cfg(windows)]
fn num_cpus_approx() -> f64 {
    std::thread::available_parallelism()
        .map(|n| n.get() as f64)
        .unwrap_or(1.0)
}

