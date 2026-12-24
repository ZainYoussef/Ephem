//! Hardened local Windows Named Pipe transport for Option B (`ephem.exe` <-> `--viewer`).
//!
//! Security & Reliability Guarantees:
//! - `FILE_FLAG_FIRST_PIPE_INSTANCE`, `nMaxInstances = 1`, `PIPE_REJECT_REMOTE_CLIENTS`.
//! - Explicit DACL allowing only `SYSTEM` and `Built-in Administrators`.
//! - Overlapped `ConnectNamedPipe` waited alongside a manual-reset shutdown event so exit never hangs.
//! - Verifies client PID via `GetNamedPipeClientProcessId` matches the daemon-spawned viewer child PID.
//! - Reuses the single pipe instance handle across disconnects (`DisconnectNamedPipe`).
//! - Caps incoming JSON-line frames at `MAX_IPC_LINE_BYTES` (64 KB).

#[cfg(windows)]
pub mod win {
    use crate::app_state::{AppSharedState, UiCommand};
    use agent_control::ShutdownCoordinator;
    use agent_core::{
        AgentSessionDto, BannerDto, ConfigSummaryDto, EventFilter, EventPayload, HealthSnapshotDto,
        IpcCommand, IpcRequest, IpcResponse, ProcessNodeDto, Severity, IPC_PIPE_NAME,
        MAX_IPC_EVENTS_PER_BATCH, MAX_IPC_LINE_BYTES,
    };
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::Arc;
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};
    use windows::core::w;
    use windows::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, ERROR_BROKEN_PIPE, ERROR_IO_PENDING,
        ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE,
        HANDLE, HLOCAL, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
    };
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE,
        FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    };
    use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows::Win32::System::Threading::{
        CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects,
    };

    pub struct IpcServerHandle {
        shutdown_event: usize,
        thread: Option<JoinHandle<()>>,
    }

    impl IpcServerHandle {
        pub fn signal_shutdown(&self) {
            if self.shutdown_event != 0 {
                // SAFETY: Valid manual-reset event handle owned until `Drop`.
                unsafe {
                    let _ = SetEvent(HANDLE(self.shutdown_event as *mut c_void));
                }
            }
        }

        pub fn stop(&mut self) {
            self.signal_shutdown();
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
            if self.shutdown_event != 0 {
                let ev = HANDLE(self.shutdown_event as *mut c_void);
                self.shutdown_event = 0;
                // SAFETY: Closing valid event handle after server thread joined.
                unsafe {
                    let _ = CloseHandle(ev);
                }
            }
        }
    }

    impl Drop for IpcServerHandle {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn create_restricted_pipe() -> Result<HANDLE, String> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // Protected DACL: Generic All strictly to SYSTEM (SY) and Built-in Administrators (BA).
        // SAFETY: Valid SDDL string literal and output `PSECURITY_DESCRIPTOR` pointer.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w!("D:P(A;;GA;;;SY)(A;;GA;;;BA)"),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .map_err(|e| format!("ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {e}"))?;

        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };

        // SAFETY: Creating single-instance overlapped local-only named pipe with restricted DACL.
        let pipe = unsafe {
            CreateNamedPipeW(
                w!(r"\\.\pipe\Ephem.IPC.v1"),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                128 * 1024,
                64 * 1024,
                0,
                Some(&sa),
            )
        };

        // Always free the security descriptor allocated by ConvertStringSecurityDescriptor...
        // SAFETY: `sd.0` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
        unsafe {
            let _ = LocalFree(HLOCAL(sd.0));
        }

        if pipe == INVALID_HANDLE_VALUE {
            // SAFETY: Querying last Win32 error after `CreateNamedPipeW` returned invalid handle.
            let err = unsafe { GetLastError() };
            return Err(format!(
                "CreateNamedPipeW({}) failed with Win32 error {} (refusing to start IPC)",
                IPC_PIPE_NAME, err.0
            ));
        }
        Ok(pipe)
    }

    pub fn spawn_ipc_server(
        state: Arc<AppSharedState>,
        shutdown: Arc<ShutdownCoordinator>,
        expected_viewer_pid: Arc<AtomicU32>,
        focus_requested: Arc<AtomicBool>,
    ) -> Result<IpcServerHandle, String> {
        let pipe = create_restricted_pipe()?;
        // SAFETY: Creating manual-reset event to unblock overlapped `ConnectNamedPipe` on shutdown.
        let shutdown_ev = unsafe { CreateEventW(None, true, false, None) }
            .map_err(|e| format!("CreateEventW(shutdown) failed: {e}"))?;
        let pipe_addr = pipe.0 as usize;
        let shutdown_ev_addr = shutdown_ev.0 as usize;

        let thread = std::thread::Builder::new()
            .name("ephem-ipc".into())
            .spawn(move || {
                let pipe = HANDLE(pipe_addr as *mut c_void);
                let shutdown_ev = HANDLE(shutdown_ev_addr as *mut c_void);
                // SAFETY: Creating manual-reset event for overlapped pipe I/O.
                let Ok(io_ev) = (unsafe { CreateEventW(None, true, false, None) }) else {
                    // SAFETY: Closing pipe handle on setup failure.
                    unsafe {
                        let _ = CloseHandle(pipe);
                    }
                    return;
                };

                while !shutdown.is_shutting_down() {
                    if !wait_for_client_overlapped(pipe, io_ev, shutdown_ev) {
                        break;
                    }

                    // Verify client PID matches our daemon-spawned viewer child PID.
                    let mut client_pid = 0u32;
                    // SAFETY: Valid connected pipe handle and output PID pointer.
                    let pid_ok = unsafe { GetNamedPipeClientProcessId(pipe, &mut client_pid) }.is_ok();
                    let expected = expected_viewer_pid.load(Ordering::Acquire);
                    if !pid_ok || expected == 0 || client_pid != expected {
                        tracing::warn!(
                            client_pid,
                            expected,
                            "rejected unauthorized IPC client connection"
                        );
                        // SAFETY: Disconnecting rejected client and reusing the single pipe instance.
                        unsafe {
                            let _ = DisconnectNamedPipe(pipe);
                        }
                        continue;
                    }

                    serve_client(pipe, io_ev, shutdown_ev, &state, &shutdown, &focus_requested);

                    // Reuse the exact same pipe instance handle (no close/recreate race window).
                    // SAFETY: Disconnecting finished client session.
                    unsafe {
                        let _ = DisconnectNamedPipe(pipe);
                    }
                }

                // SAFETY: Cleaning up pipe and event handles when IPC server exits.
                unsafe {
                    let _ = CloseHandle(io_ev);
                    let _ = CloseHandle(pipe);
                }
            })
            .map_err(|e| format!("failed to spawn IPC server thread: {e}"))?;

        Ok(IpcServerHandle {
            shutdown_event: shutdown_ev_addr,
            thread: Some(thread),
        })
    }

    fn wait_for_client_overlapped(pipe: HANDLE, io_ev: HANDLE, shutdown_ev: HANDLE) -> bool {
        // SAFETY: Always reset the manual-reset event before issuing a new overlapped operation.
        if unsafe { ResetEvent(io_ev) }.is_err() {
            return false;
        }
        let mut ov = OVERLAPPED {
            hEvent: io_ev,
            ..Default::default()
        };
        // SAFETY: Overlapped `ConnectNamedPipe` on valid pipe handle.
        let res = unsafe { ConnectNamedPipe(pipe, Some(&mut ov)) };
        if res.is_ok() {
            return true;
        }
        // SAFETY: Inspecting last error from `ConnectNamedPipe`.
        let err = unsafe { GetLastError() };
        if err == ERROR_PIPE_CONNECTED {
            return true;
        }
        if err != ERROR_IO_PENDING {
            return false;
        }

        let handles = [io_ev, shutdown_ev];
        // SAFETY: Waiting on valid event handles until either a client connects or shutdown signals.
        let wait = unsafe { WaitForMultipleObjects(&handles, false, u32::MAX) };
        if wait == WAIT_OBJECT_0 {
            let mut transferred = 0u32;
            // SAFETY: Overlapped event signaled; retrieve final status.
            unsafe { GetOverlappedResult(pipe, &ov, &mut transferred, false) }.is_ok()
        } else {
            // Shutdown requested: cancel pending overlapped connect AND wait for completion
            // so stack-local `ov` is never popped while still in flight.
            // SAFETY: Valid pipe handle and overlapped struct.
            unsafe {
                let _ = CancelIoEx(pipe, Some(&ov));
                let mut _transferred = 0u32;
                let _ = GetOverlappedResult(pipe, &ov, &mut _transferred, true);
            }
            false
        }
    }

    fn serve_client(
        pipe: HANDLE,
        io_ev: HANDLE,
        shutdown_ev: HANDLE,
        state: &Arc<AppSharedState>,
        shutdown: &Arc<ShutdownCoordinator>,
        focus_requested: &Arc<AtomicBool>,
    ) {
        let mut pending = Vec::new();
        let mut chunk = [0u8; 4096];

        while !shutdown.is_shutting_down() {
            let line = match read_line_overlapped(pipe, io_ev, shutdown_ev, &mut pending, &mut chunk)
            {
                Ok(l) => l,
                Err(_) => break,
            };

            let response = match serde_json::from_str::<IpcRequest>(&line) {
                Ok(req) => handle_request(req, state, focus_requested),
                Err(e) => IpcResponse::Error(format!("invalid IPC request JSON: {e}")),
            };

            if let Ok(mut bytes) = serde_json::to_vec(&response) {
                bytes.push(b'\n');
                if write_all_overlapped(pipe, io_ev, shutdown_ev, &bytes).is_err() {
                    break;
                }
            }
        }
    }

    fn read_line_overlapped(
        pipe: HANDLE,
        io_ev: HANDLE,
        shutdown_ev: HANDLE,
        pending: &mut Vec<u8>,
        chunk: &mut [u8],
    ) -> Result<String, ()> {
        loop {
            if let Some(pos) = pending.iter().position(|&b| b == b'\n') {
                let line_bytes: Vec<u8> = pending.drain(..=pos).collect();
                let s = String::from_utf8_lossy(&line_bytes[..pos]).into_owned();
                return Ok(s);
            }
            if pending.len() > MAX_IPC_LINE_BYTES {
                return Err(());
            }

            // SAFETY: Always reset the manual-reset event before issuing a new overlapped read.
            if unsafe { ResetEvent(io_ev) }.is_err() {
                return Err(());
            }
            let mut ov = OVERLAPPED {
                hEvent: io_ev,
                ..Default::default()
            };
            let mut read = 0u32;
            // SAFETY: Overlapped read into valid slice `chunk`.
            let res = unsafe { ReadFile(pipe, Some(chunk), Some(&mut read), Some(&mut ov)) };
            if res.is_err() {
                // SAFETY: Inspecting last error from `ReadFile`.
                let err = unsafe { GetLastError() };
                if err == ERROR_BROKEN_PIPE || err == ERROR_NO_DATA {
                    return Err(());
                }
                if err != ERROR_IO_PENDING {
                    return Err(());
                }
                let handles = [io_ev, shutdown_ev];
                // SAFETY: Waiting on valid event handles.
                let wait = unsafe { WaitForMultipleObjects(&handles, false, u32::MAX) };
                if wait != WAIT_OBJECT_0 {
                    // SAFETY: Cancel pending overlapped read and wait for kernel completion so
                    // stack-allocated `OVERLAPPED` and `chunk` remain valid until I/O finishes.
                    unsafe {
                        let _ = CancelIoEx(pipe, Some(&ov));
                        let mut _transferred = 0u32;
                        let _ = GetOverlappedResult(pipe, &ov, &mut _transferred, true);
                    }
                    return Err(());
                }
                // SAFETY: Event signaled; retrieve transferred byte count.
                if unsafe { GetOverlappedResult(pipe, &ov, &mut read, false) }.is_err() {
                    return Err(());
                }
            }
            if read == 0 {
                return Err(());
            }
            pending.extend_from_slice(&chunk[..read as usize]);
        }
    }

    fn write_all_overlapped(
        pipe: HANDLE,
        io_ev: HANDLE,
        shutdown_ev: HANDLE,
        data: &[u8],
    ) -> Result<(), ()> {
        let mut written_total = 0usize;
        while written_total < data.len() {
            // SAFETY: Always reset the manual-reset event before issuing a new overlapped read.
            if unsafe { ResetEvent(io_ev) }.is_err() {
                return Err(());
            }
            let mut ov = OVERLAPPED {
                hEvent: io_ev,
                ..Default::default()
            };
            let mut written = 0u32;
            let slice = &data[written_total..];
            // SAFETY: Overlapped write from valid remaining slice.
            let res = unsafe { WriteFile(pipe, Some(slice), Some(&mut written), Some(&mut ov)) };
            if res.is_err() {
                // SAFETY: Inspecting last error from `WriteFile`.
                let err = unsafe { GetLastError() };
                if err != ERROR_IO_PENDING {
                    return Err(());
                }
                let handles = [io_ev, shutdown_ev];
                // SAFETY: Waiting on valid event handles.
                let wait = unsafe { WaitForMultipleObjects(&handles, false, u32::MAX) };
                if wait != WAIT_OBJECT_0 {
                    // SAFETY: Cancel pending overlapped write and wait for kernel completion.
                    unsafe {
                        let _ = CancelIoEx(pipe, Some(&ov));
                        let mut _transferred = 0u32;
                        let _ = GetOverlappedResult(pipe, &ov, &mut _transferred, true);
                    }
                    return Err(());
                }
                // SAFETY: Event signaled; retrieve transferred byte count.
                if unsafe { GetOverlappedResult(pipe, &ov, &mut written, false) }.is_err() {
                    return Err(());
                }
            }
            if written == 0 {
                return Err(());
            }
            written_total += written as usize;
        }
        Ok(())
    }

    fn handle_request(
        req: IpcRequest,
        state: &Arc<AppSharedState>,
        focus_requested: &Arc<AtomicBool>,
    ) -> IpcResponse {
        let focus = focus_requested.swap(false, Ordering::AcqRel);
        match req {
            IpcRequest::PollDelta {
                since_event_id,
                last_store_version,
                min_severity,
                categories,
                session_id,
                search_text,
                hide_unresolved,
                force_full,
            } => {
                let h = state.health.lock().clone();
                let health = HealthSnapshotDto {
                    events_lost: h.events_lost,
                    buffers_lost: h.buffers_lost,
                    channel_dropped: h.channel_dropped,
                    decode_errors: h.decode_errors,
                    cmdline_missing_count: h.cmdline_missing_count,
                    working_set_bytes: h.working_set_bytes,
                    cpu_percent: h.cpu_percent,
                };
                let banner = state.banner.lock().clone().map(|b| BannerDto {
                    seq: b.seq,
                    message: b.message,
                    is_error: b.is_error,
                });
                let paused = state.is_paused();
                let active_wfp_cuts = state.active_wfp_blocks.lock().len();
                let active_sessions = state.tracker.lock().active_session_ids().len();

                let (raw_store_version, store_len, store_capacity) = {
                    let s = state.store.lock();
                    (s.version(), s.len(), s.capacity())
                };
                let session_ver = state.session_version.load(Ordering::Acquire);
                let store_version =
                    raw_store_version ^ session_ver.wrapping_mul(0x9E37_79B9_7F4A_7C15);

                if !force_full && store_version == last_store_version {
                    return IpcResponse::Unchanged {
                        store_version,
                        store_len,
                        store_capacity,
                        active_sessions,
                        active_wfp_cuts,
                        health,
                        banner,
                        paused,
                        focus_requested: focus,
                    };
                }

                let filter = EventFilter {
                    min_severity,
                    categories: if categories.is_empty() {
                        None
                    } else {
                        Some(categories)
                    },
                    session_id,
                    search_text: search_text.filter(|s| !s.trim().is_empty()),
                };
                let (mut queried, alert_count) = {
                    let s = state.store.lock();
                    let q = s.query(&filter, MAX_IPC_EVENTS_PER_BATCH);
                    let total_alerts = s.count_min_severity(Severity::High);
                    (q, total_alerts)
                };
                if hide_unresolved {
                    queried.retain(|ev| {
                        !matches!(
                            &ev.payload,
                            EventPayload::FileAccess {
                                unresolved_handle: true,
                                ..
                            }
                        )
                    });
                }

                let reset_rows = force_full || since_event_id == 0;
                let events = if reset_rows {
                    queried
                } else {
                    queried
                        .into_iter()
                        .filter(|e| e.id > since_event_id)
                        .collect()
                };

                let (sessions, nodes) = {
                    let tr = state.tracker.lock();
                    let raw_sessions = tr.sessions();
                    let s_dtos: Vec<AgentSessionDto> = raw_sessions
                        .iter()
                        .map(|s| AgentSessionDto {
                            session_id: s.session_id,
                            agent_name: s.agent_name.clone(),
                            status: s.status,
                            live_count: s.live_count,
                        })
                        .collect();
                    let mut n_dtos = Vec::new();
                    for s in raw_sessions {
                        for n in tr.nodes_for_session(s.session_id) {
                            n_dtos.push(ProcessNodeDto {
                                spid: n.spid,
                                session_id: n.session_id,
                                pid: n.pid,
                                exe_name: n.exe_name,
                                exe_path: n.exe_path,
                                depth: n.depth,
                                live: n.live,
                            });
                        }
                    }
                    (s_dtos, n_dtos)
                };

                IpcResponse::Delta {
                    reset_rows,
                    store_version,
                    store_len,
                    store_capacity,
                    alert_count,
                    active_sessions,
                    active_wfp_cuts,
                    sessions,
                    nodes,
                    health,
                    banner,
                    paused,
                    focus_requested: focus,
                    events,
                }
            }
            IpcRequest::GetConfigSummary => {
                let raw_cfg = state.raw_config.lock().clone();
                let config_version = state.config_version.load(Ordering::Acquire);
                let rules_path = state.rules_path.lock().as_ref().map(|p| {
                    std::fs::canonicalize(p)
                        .map(|c| c.to_string_lossy().trim_start_matches(r"\\?\").to_string())
                        .unwrap_or_else(|_| p.display().to_string())
                });
                let banner = state.banner.lock().clone().map(|b| BannerDto {
                    seq: b.seq,
                    message: b.message,
                    is_error: b.is_error,
                });
                IpcResponse::ConfigSummary(ConfigSummaryDto {
                    config_version,
                    rules_path,
                    agents: raw_cfg.agents,
                    rules: raw_cfg.rules,
                    active_wfp_blocks: state.active_wfp_blocks.lock().clone(),
                    banner,
                    paused: state.is_paused(),
                    hotkey_registered: state.hotkey_registered.load(Ordering::Relaxed),
                    mouse_hook_enabled: state.mouse_hook_enabled.load(Ordering::Relaxed),
                })
            }
            IpcRequest::Command(cmd) => {
                let send_res = match cmd {
                    IpcCommand::FreezeAll => state.send_cmd(UiCommand::FreezeAll),
                    IpcCommand::ResumeAll => state.send_cmd(UiCommand::ResumeAll),
                    IpcCommand::KillAll => state.send_cmd(UiCommand::KillAll),
                    IpcCommand::FreezeSession { session_id } => {
                        state.send_cmd(UiCommand::FreezeSession(session_id))
                    }
                    IpcCommand::ResumeSession { session_id } => {
                        state.send_cmd(UiCommand::ResumeSession(session_id))
                    }
                    IpcCommand::KillSession { session_id } => {
                        state.send_cmd(UiCommand::KillSession(session_id))
                    }
                    IpcCommand::CutExeNetwork { exe_path } => {
                        state.send_cmd(UiCommand::CutExeNetwork(exe_path))
                    }
                    IpcCommand::RestoreExeNetwork { exe_path } => {
                        state.send_cmd(UiCommand::RestoreExeNetwork(exe_path))
                    }
                    IpcCommand::RestoreAllNetworks => state.send_cmd(UiCommand::RestoreAllNetworks),
                    IpcCommand::TogglePause => state.send_cmd(UiCommand::TogglePause),
                    IpcCommand::ToggleMouseHook => state.send_cmd(UiCommand::ToggleMouseHook),
                    IpcCommand::ReloadRules => state.send_cmd(UiCommand::ReloadRules),
                    IpcCommand::SaveRules { agents, rules } => {
                        state.send_cmd(UiCommand::SaveRules { agents, rules })
                    }
                    IpcCommand::ClearExited => {
                        state.tracker.lock().clear_exited_sessions();
                        state.session_version.fetch_add(1, Ordering::Release);
                        Ok(())
                    }
                    IpcCommand::ClearView => {
                        state.store.lock().clear();
                        Ok(())
                    }
                    IpcCommand::DismissBanner => {
                        state.clear_banner();
                        Ok(())
                    }
                    IpcCommand::ExportJsonl { path } => {
                        state.send_cmd(UiCommand::ExportJsonl(PathBuf::from(path)))
                    }
                    IpcCommand::LaunchSelfTest => state.send_cmd(UiCommand::LaunchSelfTest),
                    IpcCommand::ExitDaemon => state.send_cmd(UiCommand::Exit),
                };
                match send_res {
                    Ok(()) => IpcResponse::Ack {
                        ok: true,
                        message: None,
                    },
                    Err(e) => IpcResponse::Ack {
                        ok: false,
                        message: Some(e),
                    },
                }
            }
        }
    }

    /// Synchronous named-pipe client used exclusively on the `--viewer` background polling thread.
    pub struct IpcClient {
        pipe: HANDLE,
        pending: Vec<u8>,
        chunk: [u8; 4096],
    }

    // SAFETY: `IpcClient` is owned exclusively by the dedicated viewer IPC thread.
    unsafe impl Send for IpcClient {}

    impl IpcClient {
        pub fn connect_with_retry(timeout: Duration) -> Result<Self, String> {
            let deadline = Instant::now() + timeout;
            loop {
                // SAFETY: Connecting to local named pipe `\\.\pipe\Ephem.IPC.v1`.
                let handle = unsafe {
                    CreateFileW(
                        w!(r"\\.\pipe\Ephem.IPC.v1"),
                        GENERIC_READ.0 | GENERIC_WRITE.0,
                        FILE_SHARE_NONE,
                        None,
                        OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL,
                        None,
                    )
                };
                if let Ok(pipe) = handle {
                    if pipe != INVALID_HANDLE_VALUE {
                        return Ok(Self {
                            pipe,
                            pending: Vec::new(),
                            chunk: [0u8; 4096],
                        });
                    }
                }
                // SAFETY: Reading last Win32 error after `CreateFileW`.
                let err = unsafe { GetLastError() };
                if Instant::now() >= deadline {
                    return Err(format!(
                        "Could not connect to Ephem daemon pipe ({}) [error {}]. Launch the daemon first.",
                        IPC_PIPE_NAME, err.0
                    ));
                }
                let sleep_ms = if err == ERROR_PIPE_BUSY { 50 } else { 100 };
                std::thread::sleep(Duration::from_millis(sleep_ms));
            }
        }

        pub fn request(&mut self, req: &IpcRequest) -> Result<IpcResponse, String> {
            let mut line = serde_json::to_vec(req).map_err(|e| e.to_string())?;
            line.push(b'\n');
            let mut sent = 0usize;
            while sent < line.len() {
                let mut written = 0u32;
                // SAFETY: Writing valid slice to connected pipe handle.
                unsafe {
                    WriteFile(
                        self.pipe,
                        Some(&line[sent..]),
                        Some(&mut written),
                        None,
                    )
                }
                .map_err(|e| format!("IPC write failed: {e}"))?;
                if written == 0 {
                    return Err("IPC pipe closed during write".into());
                }
                sent += written as usize;
            }

            loop {
                if let Some(pos) = self.pending.iter().position(|&b| b == b'\n') {
                    let line_bytes: Vec<u8> = self.pending.drain(..=pos).collect();
                    let resp: IpcResponse =
                        serde_json::from_slice(&line_bytes[..pos]).map_err(|e| e.to_string())?;
                    return Ok(resp);
                }
                let mut read = 0u32;
                // SAFETY: Reading from valid connected pipe handle into `self.chunk`.
                unsafe { ReadFile(self.pipe, Some(&mut self.chunk), Some(&mut read), None) }
                    .map_err(|e| format!("IPC read failed (daemon disconnected): {e}"))?;
                if read == 0 {
                    return Err("Daemon closed IPC pipe".into());
                }
                self.pending.extend_from_slice(&self.chunk[..read as usize]);
            }
        }
    }

    impl Drop for IpcClient {
        fn drop(&mut self) {
            if self.pipe != INVALID_HANDLE_VALUE && !self.pipe.0.is_null() {
                // SAFETY: Closing valid client pipe handle.
                unsafe {
                    let _ = CloseHandle(self.pipe);
                }
            }
        }
    }
}

