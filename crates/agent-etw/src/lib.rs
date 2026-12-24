pub mod decoder;
pub mod guids;
pub mod health;
pub mod input_hook;
pub mod mock;
pub mod seeder;
pub mod session;
pub mod tdh_layout;
pub mod worker;

pub use decoder::{extract_exe_name, EtwCounters, RawFileKind, RawProcEvent, RawTelemetryEvent};
pub use guids::{ETW_SESSION_NAME, PROVIDER_DESCRIPTIONS};
pub use health::{HealthMonitor, HealthSnapshot};
pub use input_hook::MouseHookHandle;
pub use mock::MockTelemetrySource;
pub use worker::{run_router_loop, EventSink, RouterConfig};

use agent_core::{AppConfig, BoundedEventStore, JsonlExporter, PidFilter, ProcessTreeTracker};
use arc_swap::ArcSwap;
use crossbeam_channel::bounded;
use parking_lot::Mutex;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

/// High-level handle owning the ETW session (Windows), health monitor, optional JSONL exporter,
/// and priority router worker thread.
pub struct TelemetryPipeline {
    stop_flag: Arc<AtomicBool>,
    router_thread: Option<JoinHandle<()>>,
    health: Option<HealthMonitor>,
    exporter: Option<Arc<JsonlExporter>>,
    live_config: Arc<ArcSwap<AppConfig>>,
    live_config_version: Arc<AtomicU64>,
    pub next_event_id: Arc<AtomicU64>,
    pub paused: Arc<AtomicBool>,
    #[cfg(windows)]
    raw_tx: crossbeam_channel::Sender<RawTelemetryEvent>,
    #[cfg(windows)]
    mouse_hook: Mutex<Option<MouseHookHandle>>,
    #[cfg(windows)]
    session: Option<session::EtwSession>,
    pub counters: Arc<EtwCounters>,
    pub tracker: Arc<Mutex<ProcessTreeTracker>>,
    pub store: Arc<Mutex<BoundedEventStore>>,
    pub pid_filter: Arc<PidFilter>,
}

impl TelemetryPipeline {
    #[cfg(windows)]
    pub fn start_live(
        config: AppConfig,
        sink: Option<EventSink>,
        export_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        let dos_map = seeder::build_dos_device_map();
        let pid_filter = Arc::new(PidFilter::new());
        let tracker = Arc::new(Mutex::new(ProcessTreeTracker::new(
            std::process::id(),
            config.general.parent_exit_grace_ms,
            Arc::clone(&pid_filter),
        )));
        let store = Arc::new(Mutex::new(BoundedEventStore::new(
            config.general.max_events,
            config.general.max_memory_mb,
        )));
        let counters = Arc::new(EtwCounters::default());
        let stop_flag = Arc::new(AtomicBool::new(false));

        let exporter = if let Some(path) = export_path {
            Some(Arc::new(
                JsonlExporter::start(
                    path,
                    config.general.export_max_mb,
                    config.general.export_keep_files,
                    config.general.redact_sensitive_values,
                )
                .map_err(|e| format!("failed to start JSONL exporter: {e}"))?,
            ))
        } else if config.general.auto_export_jsonl {
            let p = PathBuf::from(&config.general.export_dir).join("ephem-audit.jsonl");
            Some(Arc::new(
                JsonlExporter::start(
                    p,
                    config.general.export_max_mb,
                    config.general.export_keep_files,
                    config.general.redact_sensitive_values,
                )
                .map_err(|e| format!("failed to start auto JSONL exporter: {e}"))?,
            ))
        } else {
            None
        };

        let (proc_tx, proc_rx) = bounded::<RawProcEvent>(4_096);
        let (raw_tx, raw_rx) = bounded::<RawTelemetryEvent>(16_384);

        // Exact startup order:
        // 1. Start ETW session first (all 4 providers) so live events buffer in channels
        let session = session::EtwSession::start_all_providers(
            proc_tx.clone(),
            raw_tx.clone(),
            Arc::clone(&pid_filter),
            config.general.track_file_info_ops,
            Arc::clone(&counters),
        )?;

        // 2. Seed already-running processes sorted ascending by start_time_100ns
        for ev in seeder::seed_running_processes() {
            let _ = proc_tx.try_send(ev);
        }

        // 3. Seed open TCP/UDP sockets (`seeded: true`)
        for ev in seeder::seed_open_sockets() {
            let _ = raw_tx.try_send(ev);
        }

        let live_config = Arc::new(ArcSwap::from_pointee(config.clone()));
        let live_config_version = Arc::new(AtomicU64::new(0));
        let next_event_id = Arc::new(AtomicU64::new(1));
        let paused = Arc::new(AtomicBool::new(false));
        let mouse_hook = if config.general.enable_mouse_hook {
            MouseHookHandle::start(raw_tx.clone()).ok()
        } else {
            None
        };

        // 4. Start priority-biased router thread (dedups matching ProcessKey entries)
        let router_cfg = RouterConfig {
            config,
            live_config: Some(Arc::clone(&live_config)),
            live_config_version: Some(Arc::clone(&live_config_version)),
            next_event_id: Some(Arc::clone(&next_event_id)),
            paused: Some(Arc::clone(&paused)),
            dos_map,
            store: Arc::clone(&store),
            tracker: Arc::clone(&tracker),
            counters: Arc::clone(&counters),
            sink,
            exporter: exporter.as_ref().map(Arc::clone),
            stop_flag: Arc::clone(&stop_flag),
        };
        let router_thread = std::thread::Builder::new()
            .name("ephem-router".into())
            .spawn(move || run_router_loop(proc_rx, raw_rx, router_cfg))
            .map_err(|e| format!("failed to spawn router thread: {e}"))?;

        let health = HealthMonitor::start(Arc::clone(&counters), Arc::clone(&stop_flag));

        Ok(Self {
            stop_flag,
            router_thread: Some(router_thread),
            health: Some(health),
            exporter,
            live_config,
            live_config_version,
            next_event_id,
            paused,
            raw_tx,
            mouse_hook: Mutex::new(mouse_hook),
            session: Some(session),
            counters,
            tracker,
            store,
            pid_filter,
        })
    }

    #[cfg(not(windows))]
    pub fn start_live(
        _config: AppConfig,
        _sink: Option<EventSink>,
        _export_path: Option<PathBuf>,
    ) -> Result<Self, String> {
        Err("Live ETW capture requires Windows 10/11".into())
    }

    /// Exports an event (e.g. `ControlAction`) through the pipeline's owned exporter without
    /// leaking extra `Arc<JsonlExporter>` clones to callers.
    pub fn export_event(&self, event: &agent_core::AgentEvent) {
        if let Some(exp) = &self.exporter {
            exp.try_send(event.clone());
        }
    }

    pub fn set_paused(&self, paused: bool) {
        self.paused.store(paused, Ordering::Release);
    }

    pub fn set_mouse_hook_enabled(&self, enabled: bool) -> Result<(), String> {
        #[cfg(windows)]
        {
            let mut guard = self.mouse_hook.lock();
            if enabled {
                if guard.is_none() {
                    let h = MouseHookHandle::start(self.raw_tx.clone())?;
                    *guard = Some(h);
                }
            } else if let Some(mut h) = guard.take() {
                h.stop();
            }
            Ok(())
        }
        #[cfg(not(windows))]
        {
            let _ = enabled;
            Ok(())
        }
    }

    /// Hot-reloads agent matchers and compiled detection rules into the running router thread.
    pub fn update_config(&self, config: AppConfig) {
        self.live_config.store(Arc::new(config));
        self.live_config_version.fetch_add(1, Ordering::Release);
    }

    pub fn health_snapshot(&self) -> HealthSnapshot {
        #[cfg(windows)]
        if let Some(sess) = &self.session {
            if let Some((lost, buf_lost)) = sess.query_stats() {
                self.counters.events_lost.store(lost, Ordering::Relaxed);
                self.counters.buffers_lost.store(buf_lost, Ordering::Relaxed);
            }
        }
        self.health
            .as_ref()
            .map(|h| (*h.snapshot()).clone())
            .unwrap_or_default()
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::Release);
        #[cfg(windows)]
        if let Some(mut h) = self.mouse_hook.lock().take() {
            h.stop();
        }
        #[cfg(windows)]
        if let Some(mut s) = self.session.take() {
            s.stop();
        }
        if let Some(t) = self.router_thread.take() {
            let _ = t.join();
        }
        if let Some(mut h) = self.health.take() {
            h.stop();
        }
        // Drop exporter Arc so background writer flushes on shutdown
        self.exporter.take();
    }
}

impl Drop for TelemetryPipeline {
    fn drop(&mut self) {
        self.stop();
    }
}
