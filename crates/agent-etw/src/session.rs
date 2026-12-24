//! Real-time ETW trace session lifecycle (`Ephem-ETW-v1`).
//! Enables `Kernel-Process`, `Kernel-File`, `Kernel-Network`, and `DNS-Client`.
//! Uses `Wnode.ClientContext = 2` (SystemTime) so timestamps align directly with `GetProcessTimes`.

#[cfg(windows)]
use crate::decoder::{
    win::{decode_dns_record, decode_file_record, decode_network_record, decode_process_record},
    EtwCounters, RawProcEvent, RawTelemetryEvent,
};
#[cfg(windows)]
use crate::guids::{
    ETW_SESSION_NAME, GUID_DNS_CLIENT, GUID_KERNEL_FILE, GUID_KERNEL_NETWORK, GUID_KERNEL_PROCESS,
    WINEVENT_KEYWORD_DNS_ALL, WINEVENT_KEYWORD_FILE_ALL_TRACKED, WINEVENT_KEYWORD_NETWORK_IPV4,
    WINEVENT_KEYWORD_NETWORK_IPV6, WINEVENT_KEYWORD_PROCESS,
};
#[cfg(windows)]
use agent_core::PidFilter;
#[cfg(windows)]
use crossbeam_channel::Sender;
#[cfg(windows)]
use std::ffi::c_void;
#[cfg(windows)]
use std::mem::size_of;
#[cfg(windows)]
use std::sync::atomic::Ordering;
#[cfg(windows)]
use std::sync::Arc;
#[cfg(windows)]
use std::thread::JoinHandle;
#[cfg(windows)]
use windows::core::{GUID, PWSTR};
#[cfg(windows)]
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS};
#[cfg(windows)]
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, ENABLE_TRACE_PARAMETERS, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD,
    EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW,
    EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, TRACE_LEVEL_INFORMATION,
};

#[cfg(windows)]
const WNODE_FLAG_TRACED_GUID: u32 = 0x0002_0000;

#[cfg(windows)]
struct CallbackContext {
    proc_tx: Sender<RawProcEvent>,
    raw_tx: Sender<RawTelemetryEvent>,
    pid_filter: Arc<PidFilter>,
    track_file_info_ops: bool,
    counters: Arc<EtwCounters>,
}

#[cfg(windows)]
unsafe extern "system" fn event_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    // SAFETY: ETW guarantees `record` is valid for the duration of this callback.
    let rec = unsafe { &*record };
    if rec.UserContext.is_null() {
        return;
    }
    // SAFETY: `UserContext` points to `CallbackContext` owned for the entire `ProcessTrace` lifetime.
    let ctx = unsafe { &*(rec.UserContext as *const CallbackContext) };
    ctx.counters.cb_total.fetch_add(1, Ordering::Relaxed);
    let prov = rec.EventHeader.ProviderId;

    if prov == GUID_KERNEL_PROCESS {
        ctx.counters.cb_proc.fetch_add(1, Ordering::Relaxed);
        if let Some(proc_ev) = decode_process_record(rec, &ctx.counters) {
            ctx.counters.cb_proc_decoded.fetch_add(1, Ordering::Relaxed);
            if ctx.proc_tx.try_send(proc_ev).is_err() {
                ctx.counters.channel_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    } else if prov == GUID_KERNEL_FILE {
        ctx.counters.cb_file.fetch_add(1, Ordering::Relaxed);
        if let Some(ev) =
            decode_file_record(rec, &ctx.pid_filter, ctx.track_file_info_ops, &ctx.counters)
        {
            if ctx.raw_tx.try_send(ev).is_err() {
                ctx.counters.channel_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    } else if prov == GUID_KERNEL_NETWORK {
        ctx.counters.cb_net.fetch_add(1, Ordering::Relaxed);
        if let Some(ev) = decode_network_record(rec, &ctx.pid_filter, &ctx.counters) {
            if ctx.raw_tx.try_send(ev).is_err() {
                ctx.counters.channel_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    } else if prov == GUID_DNS_CLIENT {
        ctx.counters.cb_dns.fetch_add(1, Ordering::Relaxed);
        if let Some(ev) = decode_dns_record(rec, &ctx.counters) {
            if ctx.raw_tx.try_send(ev).is_err() {
                ctx.counters.channel_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(windows)]
fn allocate_properties(session_name: &str) -> (Vec<u8>, Vec<u16>) {
    let mut name_utf16: Vec<u16> = session_name.encode_utf16().collect();
    name_utf16.push(0);
    let props_size = size_of::<EVENT_TRACE_PROPERTIES>();
    let total_size = props_size + name_utf16.len() * 2 + 16;
    let mut buf = vec![0u8; total_size];

    // SAFETY: `buf` is freshly zeroed and large enough for `EVENT_TRACE_PROPERTIES`.
    let props = unsafe { &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
    props.Wnode.BufferSize = total_size as u32;
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    // Pin strictly to SystemTime (FILETIME 100ns UTC) matching GetProcessTimes directly.
    props.Wnode.ClientContext = 2;
    props.Wnode.Guid = GUID::zeroed();
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props.BufferSize = 64; // KB
    props.MinimumBuffers = 8;
    props.MaximumBuffers = 32;
    props.FlushTimer = 1; // seconds
    props.LoggerNameOffset = props_size as u32;
    props.LogFileNameOffset = 0;

    // SAFETY: `name_utf16` is valid for `name_utf16.len() * 2` bytes.
    let name_bytes = unsafe {
        std::slice::from_raw_parts(name_utf16.as_ptr() as *const u8, name_utf16.len() * 2)
    };
    buf[props_size..props_size + name_bytes.len()].copy_from_slice(name_bytes);

    (buf, name_utf16)
}

#[cfg(windows)]
fn enable_provider(
    session_handle: CONTROLTRACE_HANDLE,
    guid: &GUID,
    keywords: u64,
    label: &str,
) -> Result<(), String> {
    let params = ENABLE_TRACE_PARAMETERS {
        Version: 2,
        ..Default::default()
    };
    // SAFETY: Valid active `session_handle` and provider GUID.
    let err = unsafe {
        EnableTraceEx2(
            session_handle,
            guid,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION as u8,
            keywords,
            0,
            0,
            Some(&params),
        )
    };
    if err != ERROR_SUCCESS {
        return Err(format!(
            "EnableTraceEx2({label}) failed with Win32 error {}",
            err.0
        ));
    }
    Ok(())
}

#[cfg(windows)]
pub struct EtwSession {
    session_handle: CONTROLTRACE_HANDLE,
    trace_handle: PROCESSTRACE_HANDLE,
    name_utf16: Vec<u16>,
    thread: Option<JoinHandle<()>>,
    stopped: bool,
}

#[cfg(windows)]
impl EtwSession {
    pub fn start_all_providers(
        proc_tx: Sender<RawProcEvent>,
        raw_tx: Sender<RawTelemetryEvent>,
        pid_filter: Arc<PidFilter>,
        track_file_info_ops: bool,
        counters: Arc<EtwCounters>,
    ) -> Result<Self, String> {
        let (mut props_buf, name_utf16) = allocate_properties(ETW_SESSION_NAME);
        let mut session_handle = CONTROLTRACE_HANDLE::default();

        // SAFETY: `props_buf` holds a valid initialized `EVENT_TRACE_PROPERTIES`; `name_utf16` is NUL-terminated.
        let mut err = unsafe {
            StartTraceW(
                &mut session_handle,
                PWSTR(name_utf16.as_ptr() as *mut u16),
                props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
            )
        };

        if err == ERROR_ALREADY_EXISTS {
            let (mut stop_buf, _) = allocate_properties(ETW_SESSION_NAME);
            // SAFETY: Stopping stale real-time session from a previous crashed run.
            unsafe {
                let _ = ControlTraceW(
                    CONTROLTRACE_HANDLE::default(),
                    PWSTR(name_utf16.as_ptr() as *mut u16),
                    stop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            let (retry_buf, _) = allocate_properties(ETW_SESSION_NAME);
            props_buf = retry_buf;
            // SAFETY: Retry `StartTraceW` once after stale session cleanup.
            err = unsafe {
                StartTraceW(
                    &mut session_handle,
                    PWSTR(name_utf16.as_ptr() as *mut u16),
                    props_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                )
            };
        }

        if err != ERROR_SUCCESS {
            return Err(format!("StartTraceW failed with Win32 error {}", err.0));
        }

        // Kernel-Process is mandatory; other providers log warnings if unavailable on stripped builds.
        if let Err(e) = enable_provider(
            session_handle,
            &GUID_KERNEL_PROCESS,
            WINEVENT_KEYWORD_PROCESS,
            "Kernel-Process",
        ) {
            let (mut stop_buf, _) = allocate_properties(ETW_SESSION_NAME);
            // SAFETY: Clean up session handle on fatal enable failure.
            unsafe {
                let _ = ControlTraceW(
                    session_handle,
                    PWSTR(name_utf16.as_ptr() as *mut u16),
                    stop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            return Err(e);
        }

        if let Err(e) = enable_provider(
            session_handle,
            &GUID_KERNEL_FILE,
            WINEVENT_KEYWORD_FILE_ALL_TRACKED,
            "Kernel-File",
        ) {
            tracing::warn!("{e}");
        }
        if let Err(e) = enable_provider(
            session_handle,
            &GUID_KERNEL_NETWORK,
            WINEVENT_KEYWORD_NETWORK_IPV4 | WINEVENT_KEYWORD_NETWORK_IPV6,
            "Kernel-Network",
        ) {
            tracing::warn!("{e}");
        }
        if let Err(e) = enable_provider(
            session_handle,
            &GUID_DNS_CLIENT,
            WINEVENT_KEYWORD_DNS_ALL,
            "DNS-Client",
        ) {
            tracing::warn!("{e}");
        }

        let ctx = Box::new(CallbackContext {
            proc_tx,
            raw_tx,
            pid_filter,
            track_file_info_ops,
            counters,
        });
        let ctx_ptr = Box::into_raw(ctx);

        let mut logfile = EVENT_TRACE_LOGFILEW {
            LoggerName: PWSTR(name_utf16.as_ptr() as *mut u16),
            Anonymous1: windows::Win32::System::Diagnostics::Etw::EVENT_TRACE_LOGFILEW_0 {
                ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
            },
            Anonymous2: windows::Win32::System::Diagnostics::Etw::EVENT_TRACE_LOGFILEW_1 {
                EventRecordCallback: Some(event_record_callback),
            },
            Context: ctx_ptr as *mut c_void,
            ..Default::default()
        };

        // SAFETY: `logfile` references valid callback, NUL-terminated logger name, and leaked `CallbackContext`.
        let trace_handle = unsafe { OpenTraceW(&mut logfile) };
        if trace_handle.Value == u64::MAX {
            // SAFETY: Reclaim `CallbackContext` since `ProcessTrace` will never run.
            unsafe {
                let _ = Box::from_raw(ctx_ptr);
            }
            let (mut stop_buf, _) = allocate_properties(ETW_SESSION_NAME);
            // SAFETY: Stop trace session since `OpenTraceW` failed.
            unsafe {
                let _ = ControlTraceW(
                    session_handle,
                    PWSTR(name_utf16.as_ptr() as *mut u16),
                    stop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            return Err("OpenTraceW returned INVALID_PROCESSTRACE_HANDLE".into());
        }

        let handle_val = trace_handle.Value;
        let ctx_addr = ctx_ptr as usize;
        let thread = match std::thread::Builder::new()
            .name("ephem-etw-consumer".into())
            .spawn(move || {
                let handles = [PROCESSTRACE_HANDLE { Value: handle_val }];
                // SAFETY: `handles` contains a valid open `PROCESSTRACE_HANDLE`.
                unsafe {
                    let _ = ProcessTrace(&handles, None, None);
                    // Reclaim `CallbackContext` strictly after `ProcessTrace` exits.
                    let _ = Box::from_raw(ctx_addr as *mut CallbackContext);
                }
            }) {
            Ok(t) => t,
            Err(e) => {
                // SAFETY: Reclaim `CallbackContext` and close/stop ETW session on spawn failure.
                unsafe {
                    let _ = CloseTrace(trace_handle);
                    let _ = Box::from_raw(ctx_ptr);
                    let (mut stop_buf, _) = allocate_properties(ETW_SESSION_NAME);
                    let _ = ControlTraceW(
                        session_handle,
                        PWSTR(name_utf16.as_ptr() as *mut u16),
                        stop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                        EVENT_TRACE_CONTROL_STOP,
                    );
                }
                return Err(format!("failed to spawn ETW consumer thread: {e}"));
            }
        };

        Ok(Self {
            session_handle,
            trace_handle,
            name_utf16,
            thread: Some(thread),
            stopped: false,
        })
    }

    /// Queries `(events_lost, real_time_buffers_lost)` from the active ETW session.
    pub fn query_stats(&self) -> Option<(u64, u64)> {
        let (mut query_buf, _) = allocate_properties(ETW_SESSION_NAME);
        // SAFETY: Valid active session handle and initialized properties buffer.
        let err = unsafe {
            ControlTraceW(
                self.session_handle,
                PWSTR(self.name_utf16.as_ptr() as *mut u16),
                query_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                EVENT_TRACE_CONTROL_QUERY,
            )
        };
        if err != ERROR_SUCCESS {
            return None;
        }
        // SAFETY: `query_buf` holds a populated `EVENT_TRACE_PROPERTIES` after `ControlTraceW` succeeded.
        let props = unsafe { &*(query_buf.as_ptr() as *const EVENT_TRACE_PROPERTIES) };
        Some((props.EventsLost as u64, props.RealTimeBuffersLost as u64))
    }

    pub fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        // SAFETY: Closing open trace handle unblocks `ProcessTrace`.
        unsafe {
            let _ = CloseTrace(self.trace_handle);
        }
        let (mut stop_buf, _) = allocate_properties(ETW_SESSION_NAME);
        // SAFETY: Stopping real-time session created by `StartTraceW`.
        unsafe {
            let _ = ControlTraceW(
                self.session_handle,
                PWSTR(self.name_utf16.as_ptr() as *mut u16),
                stop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
                EVENT_TRACE_CONTROL_STOP,
            );
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(windows)]
impl Drop for EtwSession {
    fn drop(&mut self) {
        self.stop();
    }
}
