#![cfg_attr(all(windows, not(feature = "console")), windows_subsystem = "windows")]

mod app_state;
mod cli;
mod icon;
mod ipc_win;
mod tray;
mod viewer;
mod viewer_rules;

use agent_control::{PanicController, ShutdownCoordinator, WfpManager, WinProcessControl};
use agent_core::{export_snapshot_jsonl, AppConfig, DEFAULT_RULES_TOML};
use agent_etw::TelemetryPipeline;
use app_state::{AppSharedState, UiCommand};
use clap::Parser;
use crossbeam_channel::bounded;
use parking_lot::Mutex;
use std::collections::HashSet;
use std::path::PathBuf;
use std::process::Child;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, Parser)]
#[command(
    name = "ephem",
    version,
    about = "Ephem v0.1 — User-space AI Agent Monitor, Auditor & Panic Switch for Windows"
)]
struct Cli {
    /// Start headless CLI live tracer mode (prints indented process tree and events)
    #[arg(long)]
    cli: bool,

    /// Internal/on-demand remote viewer mode (connects to daemon named pipe; exits on close)
    #[arg(long)]
    viewer: bool,

    /// Launch the Timeline viewer child immediately on daemon startup (now the default)
    #[arg(long)]
    open: bool,

    /// Start hidden in the system tray without opening the Timeline window
    #[arg(long, alias = "minimized")]
    tray: bool,

    /// Path to rules.toml configuration file
    #[arg(long)]
    rules: Option<PathBuf>,

    /// Validate rules.toml and exit
    #[arg(long)]
    validate_rules: bool,

    /// Dump default rules.toml and sample JSONL v1 schema events
    #[arg(long)]
    dump_schema: bool,

    /// Replay and summarize a JSONL audit log file
    #[arg(long)]
    replay: Option<PathBuf>,

    /// Enable continuous JSONL recording to this file on startup
    #[arg(long)]
    export: Option<PathBuf>,

    /// Opt in to global WH_MOUSE_LL synthetic click detection
    #[arg(long)]
    enable_mouse_hook: bool,

    /// Hide pre-tracking `<unresolved:0x...>` file reads in `--cli` output (still logged to JSONL/store)
    #[arg(long)]
    hide_unresolved: bool,

    /// Launch safe %TEMP% self-test simulator
    #[arg(long)]
    self_test: bool,
}

fn main() {
    #[cfg(all(windows, not(feature = "console")))]
    maybe_attach_console_for_cli_flags();

    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .try_init();

    let args = Cli::parse();
    let rules_path = resolve_rules_path(args.rules.as_deref());

    // Utility flags run cleanly unelevated and bypass single-instance mutex
    if args.dump_schema {
        std::process::exit(cli::run_dump_schema());
    }
    if args.validate_rules {
        let p = rules_path.unwrap_or_else(|| PathBuf::from("rules.toml"));
        std::process::exit(cli::run_validate_rules(&p));
    }
    if let Some(replay_path) = &args.replay {
        std::process::exit(cli::run_replay(replay_path));
    }
    if args.self_test {
        std::process::exit(launch_self_test());
    }

    // Remote viewer child process: NO ETW, NO WFP, NO tray, NO single-instance mutex.
    if args.viewer {
        #[cfg(windows)]
        {
            let client = match ipc_win::win::IpcClient::connect_with_retry(Duration::from_secs(3)) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    std::process::exit(1);
                }
            };
            if let Err(e) = viewer::run_remote_viewer_loop(client) {
                eprintln!("Viewer error: {e}");
                std::process::exit(1);
            }
            std::process::exit(0);
        }
        #[cfg(not(windows))]
        {
            eprintln!("ERROR: --viewer IPC mode requires Windows 10/11");
            std::process::exit(1);
        }
    }

    let mut config = load_config_with_fallback(rules_path.as_deref());
    if args.enable_mouse_hook {
        config.general.enable_mouse_hook = true;
    }

    #[cfg(windows)]
    if !is_token_elevated() {
        eprintln!(
            "ERROR: Ephem requires Administrator privileges for real-time ETW sessions and dynamic WFP.\n\
             Run from an elevated terminal or use a manifested release build.\n\
             Utility flags (--help, --version, --validate-rules, --dump-schema, --replay) work unelevated."
        );
        std::process::exit(1);
    }

    if args.cli {
        std::process::exit(cli::run_cli_mode(config, args.export, args.hide_unresolved));
    }

    #[cfg(windows)]
    if !acquire_single_instance_or_signal_existing() {
        std::process::exit(0);
    }

    let open_viewer_on_start = args.open || !args.tray;
    std::process::exit(run_headless_daemon_mode(
        config,
        rules_path,
        open_viewer_on_start,
        args.export,
    ));
}

/// Manages the single on-demand `--viewer` child process (zero OpenGL in daemon!).
struct ViewerSupervisor {
    child: Option<Child>,
    expected_pid: Arc<AtomicU32>,
    focus_requested: Arc<AtomicBool>,
}

impl ViewerSupervisor {
    fn new(expected_pid: Arc<AtomicU32>, focus_requested: Arc<AtomicBool>) -> Self {
        Self {
            child: None,
            expected_pid,
            focus_requested,
        }
    }

    fn open_or_focus(&mut self) {
        if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(None) => {
                    // Viewer already alive: allow it to take foreground and request focus via IPC.
                    let pid = child.id();
                    #[cfg(windows)]
                    {
                        // SAFETY: Explicitly granting foreground permission to our spawned child viewer PID.
                        unsafe {
                            let _ = windows::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(pid);
                        }
                    }
                    self.focus_requested.store(true, Ordering::Release);
                    return;
                }
                _ => {
                    self.child = None;
                    self.expected_pid.store(0, Ordering::Release);
                }
            }
        }

        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        match std::process::Command::new(exe).arg("--viewer").spawn() {
            Ok(child) => {
                let pid = child.id();
                self.expected_pid.store(pid, Ordering::Release);
                self.child = Some(child);
            }
            Err(e) => {
                tracing::error!("Failed to spawn --viewer child process: {e}");
            }
        }
    }

    fn shutdown_child(&mut self) {
        if let Some(mut child) = self.child.take() {
            self.expected_pid.store(0, Ordering::Release);
            let deadline = Instant::now() + Duration::from_millis(800);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = child.try_wait() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn run_headless_daemon_mode(
    config: AppConfig,
    rules_path: Option<PathBuf>,
    open_viewer_on_start: bool,
    export_path: Option<PathBuf>,
) -> i32 {
    let shutdown = Arc::new(ShutdownCoordinator::new());
    ShutdownCoordinator::install_panic_hook(Arc::clone(&shutdown));

    let (cmd_tx, cmd_rx) = bounded::<UiCommand>(128);
    let auto_tracker: Arc<std::sync::OnceLock<Arc<Mutex<agent_core::ProcessTreeTracker>>>> =
        Arc::new(std::sync::OnceLock::new());
    let auto_shared: Arc<std::sync::OnceLock<Arc<AppSharedState>>> =
        Arc::new(std::sync::OnceLock::new());

    #[cfg(windows)]
    #[derive(Clone, Debug)]
    struct AutoActionContext {
        rule_id: String,
        agent_label: String,
        exe_name: String,
        pid: Option<u32>,
        target: String,
    }

    fn truncate_chars(text: &str, max_chars: usize) -> String {
        if text.chars().count() <= max_chars {
            return text.to_string();
        }
        let take = max_chars.saturating_sub(3);
        let prefix: String = text.chars().take(take).collect();
        format!("{prefix}...")
    }

    fn short_path_tail(path: &str, max_chars: usize) -> String {
        let count = path.chars().count();
        if count <= max_chars {
            return path.to_string();
        }
        let tail: String = path
            .chars()
            .skip(count.saturating_sub(max_chars.saturating_sub(3)))
            .collect();
        format!("...{tail}")
    }

    fn short_target_summary(ev: &agent_core::AgentEvent) -> Option<String> {
        match &ev.payload {
            agent_core::EventPayload::FileAccess {
                op,
                path,
                rename_to,
                ..
            } => {
                let verb = match op {
                    agent_core::FileOp::Read => "Read",
                    agent_core::FileOp::Write => "Wrote",
                    agent_core::FileOp::Create => "Created",
                    agent_core::FileOp::Delete => "Deleted",
                    agent_core::FileOp::Rename => "Renamed",
                    agent_core::FileOp::QueryInfo => "Queried",
                    agent_core::FileOp::SetInfo => "Modified",
                };
                if let Some(dst) = rename_to {
                    Some(format!(
                        "{verb} {} -> {}",
                        short_path_tail(path, 38),
                        short_path_tail(dst, 38)
                    ))
                } else {
                    Some(format!("{verb} {}", short_path_tail(path, 85)))
                }
            }
            agent_core::EventPayload::ProcessStart {
                exe_name, cmdline, ..
            } => match cmdline.as_deref() {
                Some(cmd) if !cmd.is_empty() => Some(format!("Started {}", truncate_chars(cmd, 85))),
                _ => Some(format!("Started {exe_name}")),
            },
            agent_core::EventPayload::NetConnect {
                remote_ip,
                remote_port,
                best_effort_domain,
                ..
            } => {
                if let Some(dom) = best_effort_domain {
                    Some(format!("Connected {remote_ip}:{remote_port} ({dom})"))
                } else {
                    Some(format!("Connected {remote_ip}:{remote_port}"))
                }
            }
            _ => None,
        }
    }

    let pending_auto_actions: Arc<Mutex<std::collections::HashMap<agent_core::SessionId, AutoActionContext>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));
    let pending_cut_actions: Arc<Mutex<std::collections::HashMap<String, AutoActionContext>>> =
        Arc::new(Mutex::new(std::collections::HashMap::new()));

    let sink_tx = cmd_tx.clone();
    let sink_tracker = Arc::clone(&auto_tracker);
    let sink_shared = Arc::clone(&auto_shared);
    let sink_pending_auto = Arc::clone(&pending_auto_actions);
    let sink_pending_cut = Arc::clone(&pending_cut_actions);
    let auto_action_sink: agent_etw::EventSink = {
        let last_balloon = Mutex::new(Instant::now() - Duration::from_secs(10));
        let recent_targets = Mutex::new(std::collections::VecDeque::<(u64, String)>::new());
        Arc::new(move |ev: &agent_core::AgentEvent| {
            let agent_core::EventPayload::Alert {
                rule_id,
                severity,
                description,
                action_taken,
                matched_pattern,
                triggering_event_id,
                ..
            } = &ev.payload
            else {
                if let Some(target) = short_target_summary(ev) {
                    let mut rt = recent_targets.lock();
                    if rt.len() >= 64 {
                        rt.pop_front();
                    }
                    rt.push_back((ev.id, target));
                }
                return;
            };

            let target = recent_targets
                .lock()
                .iter()
                .rev()
                .find(|(id, _)| *id == *triggering_event_id)
                .map(|(_, t)| t.clone())
                .or_else(|| matched_pattern.as_ref().map(|p| format!("Matched {p}")))
                .unwrap_or_else(|| truncate_chars(description, 90));

            let exe_name_str = ev.exe_name.clone().unwrap_or_else(|| "unknown".into());
            let agent_label = ev
                .session_id
                .and_then(|sid| {
                    sink_tracker
                        .get()
                        .and_then(|t| t.lock().session_agent_name(sid))
                })
                .unwrap_or_else(|| exe_name_str.clone());

            let exe_display = if let Some(p) = ev.pid {
                format!("{exe_name_str} (PID {p})")
            } else {
                exe_name_str.clone()
            };

            let is_auto_action = matches!(
                action_taken.as_str(),
                "suspend_tree" | "kill_tree" | "cut_network_and_alert"
            );

            // Rate-limited Critical balloon alert for non-auto-action rules.
            // Auto-action rules emit an outcome-accurate notification once the action completes.
            #[cfg(windows)]
            if *severity == agent_core::Severity::Critical && !is_auto_action {
                let mut lb = last_balloon.lock();
                if lb.elapsed() >= Duration::from_secs(3) {
                    *lb = Instant::now();
                    tray::win::queue_balloon_level(
                        truncate_chars(&format!("Ephem Critical: {agent_label}"), 63),
                        truncate_chars(
                            &format!(
                                "{exe_display} • {rule_id}\n{target}\nAction: Alert only"
                            ),
                            255,
                        ),
                        tray::win::BalloonLevel::Warning,
                    );
                }
            }
            if !is_auto_action {
                return;
            }
            let Some(sid) = ev.session_id else {
                return;
            };
            #[cfg(windows)]
            let ctx = AutoActionContext {
                rule_id: rule_id.clone(),
                agent_label: agent_label.clone(),
                exe_name: exe_name_str,
                pid: ev.pid,
                target: target.clone(),
            };
            match action_taken.as_str() {
                "suspend_tree" => {
                    // Skip if already Frozen so Windows' NtSuspendProcess count never stacks > 1.
                    let already_frozen = sink_tracker.get().is_some_and(|t| {
                        t.lock().session_status(sid) == Some(agent_core::SessionStatus::Frozen)
                    });
                    if already_frozen {
                        return;
                    }
                    #[cfg(windows)]
                    {
                        sink_pending_auto.lock().insert(sid, ctx);
                    }
                    let _ = sink_tx.try_send(UiCommand::FreezeSession(sid));
                    if let Some(sh) = sink_shared.get() {
                        sh.set_banner(
                            format!(
                                "Auto-action 'suspend_tree' triggered by rule '{rule_id}' ({sid})"
                            ),
                            true,
                        );
                    }
                }
                "kill_tree" => {
                    #[cfg(windows)]
                    {
                        sink_pending_auto.lock().insert(sid, ctx);
                    }
                    let _ = sink_tx.try_send(UiCommand::KillSession(sid));
                    if let Some(sh) = sink_shared.get() {
                        sh.set_banner(
                            format!(
                                "Auto-action 'kill_tree' triggered by rule '{rule_id}' ({sid})"
                            ),
                            true,
                        );
                    }
                }
                "cut_network_and_alert" => {
                    if let Some(tr_arc) = sink_tracker.get() {
                        let tr = tr_arc.lock();
                        let nodes = tr.nodes_for_session(sid);
                        let target_exe = ev
                            .pid
                            .and_then(|p| {
                                nodes
                                    .iter()
                                    .find(|n| n.pid == p)
                                    .map(|n| n.exe_path.clone())
                            })
                            .or_else(|| {
                                nodes
                                    .iter()
                                    .find(|n| n.depth == 0)
                                    .map(|n| n.exe_path.clone())
                            });
                        drop(tr);
                        if let Some(exe_path) = target_exe {
                            #[cfg(windows)]
                            {
                                let key = exe_path
                                    .trim_start_matches(r"\\?\")
                                    .to_lowercase();
                                sink_pending_cut.lock().insert(key, ctx);
                            }
                            let _ = sink_tx
                                .try_send(UiCommand::CutExeNetwork(PathBuf::from(&exe_path)));
                            if let Some(sh) = sink_shared.get() {
                                sh.set_banner(
                                    format!(
                                        "Auto-action 'cut_network_and_alert' triggered by rule '{rule_id}' ({exe_path})"
                                    ),
                                    true,
                                );
                            }
                        }
                    }
                }
                _ => {}
            }
        })
    };

    let pipeline = match TelemetryPipeline::start_live(
        config.clone(),
        Some(auto_action_sink),
        export_path,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("ERROR starting telemetry pipeline: {e}");
            return 1;
        }
    };
    let _ = auto_tracker.set(Arc::clone(&pipeline.tracker));

    let wfp: Option<Arc<dyn agent_core::IsolationBackend>> = match WfpManager::open() {
        Ok(m) => Some(Arc::new(m)),
        Err(e) => {
            tracing::warn!("WFP dynamic session unavailable: {e}");
            None
        }
    };
    let proc_ctrl = Arc::new(WinProcessControl::new(std::process::id()));
    let panic_ctrl = Arc::new(PanicController::new(proc_ctrl, wfp));

    let initial_raw = rules_path
        .as_deref()
        .and_then(|p| AppConfig::load_raw_from_path(p).ok())
        .unwrap_or_else(|| config.clone());

    let shared = Arc::new(AppSharedState {
        config: Mutex::new(config.clone()),
        raw_config: Mutex::new(initial_raw),
        config_version: std::sync::atomic::AtomicU64::new(1),
        session_version: std::sync::atomic::AtomicU64::new(1),
        banner_seq: std::sync::atomic::AtomicU64::new(0),
        rules_path: Mutex::new(rules_path),
        store: Arc::clone(&pipeline.store),
        tracker: Arc::clone(&pipeline.tracker),
        paused: AtomicBool::new(false),
        mouse_hook_enabled: AtomicBool::new(config.general.enable_mouse_hook),
        hotkey_registered: AtomicBool::new(false),
        banner: Mutex::new(None),
        active_wfp_blocks: Mutex::new(Vec::new()),
        health: Mutex::new(pipeline.health_snapshot()),
        cmd_tx: cmd_tx.clone(),
    });
    let _ = auto_shared.set(Arc::clone(&shared));

    let expected_viewer_pid = Arc::new(AtomicU32::new(0));
    let focus_requested = Arc::new(AtomicBool::new(false));
    let viewer_sup = Arc::new(Mutex::new(ViewerSupervisor::new(
        Arc::clone(&expected_viewer_pid),
        Arc::clone(&focus_requested),
    )));

    #[cfg(windows)]
    let mut ipc_server = match ipc_win::win::spawn_ipc_server(
        Arc::clone(&shared),
        Arc::clone(&shutdown),
        Arc::clone(&expected_viewer_pid),
        Arc::clone(&focus_requested),
    ) {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("ERROR starting IPC pipe server: {e}");
            None
        }
    };

    #[cfg(windows)]
    let _tray_handle = tray::win::spawn_tray_thread(Arc::clone(&shared), Arc::clone(&shutdown));

    // Create auto-reset wake event so launching a second instance opens/focuses `--viewer`.
    #[cfg(windows)]
    {
        let cmd_wake = cmd_tx.clone();
        let shutdown_wake = Arc::clone(&shutdown);
        let _ = std::thread::Builder::new()
            .name("ephem-wake".into())
            .spawn(move || {
                use windows::core::w;
                use windows::Win32::Foundation::WAIT_OBJECT_0;
                use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
                // SAFETY: Creating named auto-reset event for single-instance viewer wake.
                let Ok(ev) = (unsafe {
                    CreateEventW(None, false, false, w!(r"Local\Ephem.ShowTimeline.v1"))
                }) else {
                    return;
                };
                while !shutdown_wake.is_shutting_down() {
                    // SAFETY: Waiting briefly on valid event handle.
                    let res = unsafe { WaitForSingleObject(ev, 500) };
                    if res == WAIT_OBJECT_0 {
                        let _ = cmd_wake.try_send(UiCommand::OpenTimeline);
                    }
                }
                // SAFETY: Closing valid named wake event handle on thread exit.
                unsafe {
                    let _ = windows::Win32::Foundation::CloseHandle(ev);
                }
            });
    }

    let pipeline_arc = Arc::new(Mutex::new(Some(pipeline)));
    let pipe_for_shutdown = Arc::clone(&pipeline_arc);
    shutdown.register("stop ETW telemetry pipeline", move || {
        let opt = if std::thread::panicking() {
            pipe_for_shutdown.try_lock()
        } else {
            Some(pipe_for_shutdown.lock())
        };
        if let Some(mut guard) = opt {
            if let Some(mut p) = guard.take() {
                p.stop();
            }
        }
    });
    let ctrl_for_shutdown = Arc::clone(&panic_ctrl);
    shutdown.register("restore dynamic WFP blocks", move || {
        let _ = ctrl_for_shutdown.restore_all_networks();
    });
    let sup_for_shutdown = Arc::clone(&viewer_sup);
    shutdown.register("terminate viewer child", move || {
        let opt = if std::thread::panicking() {
            sup_for_shutdown.try_lock()
        } else {
            Some(sup_for_shutdown.lock())
        };
        if let Some(mut guard) = opt {
            guard.shutdown_child();
        }
    });

    // Helper closure to record ControlAction events with monotonic shared event IDs.
    let record_control = |action: agent_core::ControlActionKind,
                          target_session_id: Option<agent_core::SessionId>,
                          target_exe: Option<String>,
                          affected_pids: Vec<u32>,
                          failed_pids: Vec<(u32, String)>,
                          details: String| {
        let pipe_guard = pipeline_arc.lock();
        let id = pipe_guard
            .as_ref()
            .map(|p| p.next_event_id.fetch_add(1, Ordering::Relaxed))
            .unwrap_or(0);
        let ev = agent_core::AgentEvent::new(
            id,
            agent_core::now_filetime_100ns(),
            if failed_pids.is_empty() {
                agent_core::Severity::Info
            } else {
                agent_core::Severity::High
            },
            target_session_id,
            affected_pids.first().copied(),
            target_exe.as_deref().map(|p| {
                p.rsplit(['\\', '/']).next().unwrap_or(p).to_string()
            }),
            agent_core::AttributionQuality::Exact,
            agent_core::EventPayload::ControlAction {
                action,
                target_session_id,
                target_exe,
                affected_pids,
                failed_pids: failed_pids.into_iter().map(|(p, _)| p).collect(),
                details,
            },
        );
        if let Some(p) = pipe_guard.as_ref() {
            p.export_event(&ev);
        }
        shared.store.lock().push(ev);
    };

    if open_viewer_on_start {
        viewer_sup.lock().open_or_focus();
    }

    // Run control loop right on the main thread — NO OpenGL / NO winit EventLoop in daemon!
    while !shutdown.is_shutting_down() {
        match cmd_rx.recv_timeout(Duration::from_millis(500)) {
            Ok(UiCommand::OpenTimeline) => {
                viewer_sup.lock().open_or_focus();
            }
            Ok(UiCommand::FreezeAll) => {
                let sids = shared.tracker.lock().active_session_ids();
                let mut frozen_count = 0usize;
                let mut failed_sessions = 0usize;
                for sid in sids {
                    let (already_frozen, nodes) = {
                        let tr = shared.tracker.lock();
                        (
                            tr.session_status(sid) == Some(agent_core::SessionStatus::Frozen),
                            tr.subtree_live_nodes(sid),
                        )
                    };
                    if already_frozen || nodes.is_empty() {
                        continue;
                    }
                    match panic_ctrl.freeze_tree(&nodes) {
                        Ok(res) => {
                            let details = format!(
                                "affected={}, skipped={}, failed={}",
                                res.affected_pids.len(),
                                res.skipped_pids.len(),
                                res.failed_pids.len()
                            );
                            if !res.affected_pids.is_empty() && res.failed_pids.is_empty() {
                                shared
                                    .tracker
                                    .lock()
                                    .set_session_status(sid, agent_core::SessionStatus::Frozen);
                                frozen_count += 1;
                            } else if !res.failed_pids.is_empty() {
                                failed_sessions += 1;
                            }
                            record_control(
                                agent_core::ControlActionKind::FreezeTree,
                                Some(sid),
                                None,
                                res.affected_pids,
                                res.failed_pids,
                                details,
                            );
                        }
                        Err(e) => {
                            failed_sessions += 1;
                            shared.set_banner(format!("Freeze failed ({sid}): {e}"), true);
                        }
                    }
                }
                shared.session_version.fetch_add(1, Ordering::Release);
                if frozen_count > 0 && failed_sessions == 0 {
                    shared.set_banner(format!("Froze {frozen_count} active session(s)."), false);
                } else if failed_sessions > 0 {
                    shared.set_banner(
                        format!(
                            "Froze {frozen_count} session(s); {failed_sessions} failed (access denied or exited)."
                        ),
                        true,
                    );
                }
            }
            Ok(UiCommand::ResumeAll) => {
                let sids = shared.tracker.lock().frozen_session_ids();
                let mut resumed_count = 0usize;
                for sid in sids {
                    let nodes = shared.tracker.lock().subtree_live_nodes(sid);
                    if let Ok(res) = panic_ctrl.resume_tree(&nodes) {
                        if !res.affected_pids.is_empty() || res.failed_pids.is_empty() {
                            shared
                                .tracker
                                .lock()
                                .set_session_status(sid, agent_core::SessionStatus::Active);
                            resumed_count += 1;
                        }
                        record_control(
                            agent_core::ControlActionKind::ResumeTree,
                            Some(sid),
                            None,
                            res.affected_pids,
                            res.failed_pids,
                            "resume_all".into(),
                        );
                    }
                }
                shared.session_version.fetch_add(1, Ordering::Release);
                if resumed_count > 0 {
                    shared.set_banner(format!("Resumed {resumed_count} session(s)."), false);
                }
            }
            Ok(UiCommand::KillAll) => {
                let sids = shared.tracker.lock().active_session_ids();
                let mut killed_count = 0usize;
                let mut failed_sessions = 0usize;
                for sid in sids {
                    let nodes = shared.tracker.lock().subtree_live_nodes(sid);
                    match panic_ctrl.kill_tree(&nodes) {
                        Ok(res) => {
                            let details = format!(
                                "affected={}, skipped={}, failed={}",
                                res.affected_pids.len(),
                                res.skipped_pids.len(),
                                res.failed_pids.len()
                            );
                            if !res.affected_pids.is_empty() && res.failed_pids.is_empty() {
                                shared
                                    .tracker
                                    .lock()
                                    .set_session_status(sid, agent_core::SessionStatus::Killed);
                                killed_count += 1;
                            } else if !res.failed_pids.is_empty() {
                                failed_sessions += 1;
                            }
                            record_control(
                                agent_core::ControlActionKind::KillTree,
                                Some(sid),
                                None,
                                res.affected_pids,
                                res.failed_pids,
                                details,
                            );
                        }
                        Err(e) => {
                            failed_sessions += 1;
                            shared.set_banner(format!("Kill failed ({sid}): {e}"), true);
                        }
                    }
                }
                shared.session_version.fetch_add(1, Ordering::Release);
                if killed_count > 0 && failed_sessions == 0 {
                    shared.set_banner(format!("Killed {killed_count} active session(s)."), true);
                } else if failed_sessions > 0 {
                    shared.set_banner(
                        format!("Killed {killed_count} session(s); {failed_sessions} failed."),
                        true,
                    );
                } else {
                    shared.set_banner("0 active PIDs killed (already exited).", false);
                }
            }
            Ok(UiCommand::FreezeSession(sid)) => {
                let (already_frozen, nodes) = {
                    let tr = shared.tracker.lock();
                    (
                        tr.session_status(sid) == Some(agent_core::SessionStatus::Frozen),
                        tr.subtree_live_nodes(sid),
                    )
                };
                if !already_frozen && !nodes.is_empty() {
                    let auto_ctx = pending_auto_actions.lock().remove(&sid);
                    match panic_ctrl.freeze_tree(&nodes) {
                        Ok(res) => {
                            let aff = res.affected_pids.len();
                            let skp = res.skipped_pids.len();
                            let fld = res.failed_pids.len();
                            if aff > 0 && fld == 0 {
                                shared
                                    .tracker
                                    .lock()
                                    .set_session_status(sid, agent_core::SessionStatus::Frozen);
                                #[cfg(windows)]
                                if let Some(ctx) = auto_ctx {
                                    let who = ctx
                                        .pid
                                        .map_or_else(|| ctx.exe_name.clone(), |p| format!("{} (PID {p})", ctx.exe_name));
                                    tray::win::queue_balloon_level(
                                        truncate_chars(&format!("Ephem Froze {}", ctx.agent_label), 63),
                                        truncate_chars(
                                            &format!(
                                                "{who} • {}\n{}\nAction: Froze {aff} process(es). Open Ephem to resume.",
                                                ctx.rule_id, ctx.target
                                            ),
                                            255,
                                        ),
                                        tray::win::BalloonLevel::Warning,
                                    );
                                }
                            } else if fld > 0 {
                                shared.set_banner(
                                    format!(
                                        "Freeze partial/failed for {sid} (affected={aff}, skipped={skp}, failed={fld})."
                                    ),
                                    true,
                                );
                                #[cfg(windows)]
                                if let Some(ctx) = auto_ctx {
                                    let who = ctx
                                        .pid
                                        .map_or_else(|| ctx.exe_name.clone(), |p| format!("{} (PID {p})", ctx.exe_name));
                                    tray::win::queue_balloon_level(
                                        truncate_chars(&format!("Ephem Freeze Issue: {}", ctx.agent_label), 63),
                                        truncate_chars(
                                            &format!(
                                                "{who} • {}\n{}\nAction: Partial/failed (froze {aff}, skipped {skp}, failed {fld}).",
                                                ctx.rule_id, ctx.target
                                            ),
                                            255,
                                        ),
                                        tray::win::BalloonLevel::Error,
                                    );
                                }
                            } else if skp > 0 {
                                shared.set_banner(
                                    format!("0 active PIDs frozen for {sid} (already exited)."),
                                    false,
                                );
                                #[cfg(windows)]
                                if let Some(ctx) = auto_ctx {
                                    let who = ctx
                                        .pid
                                        .map_or_else(|| ctx.exe_name.clone(), |p| format!("{} (PID {p})", ctx.exe_name));
                                    tray::win::queue_balloon_level(
                                        truncate_chars(&format!("Ephem Alert: {}", ctx.agent_label), 63),
                                        truncate_chars(
                                            &format!(
                                                "{who} • {}\n{}\nAction: 0 active processes left to freeze.",
                                                ctx.rule_id, ctx.target
                                            ),
                                            255,
                                        ),
                                        tray::win::BalloonLevel::Warning,
                                    );
                                }
                            }
                            record_control(
                                agent_core::ControlActionKind::FreezeTree,
                                Some(sid),
                                None,
                                res.affected_pids,
                                res.failed_pids,
                                "freeze_session".into(),
                            );
                        }
                        Err(e) => {
                            shared.set_banner(format!("Freeze failed ({sid}): {e}"), true);
                            #[cfg(windows)]
                            if let Some(ctx) = auto_ctx {
                                let who = ctx
                                    .pid
                                    .map_or_else(|| ctx.exe_name.clone(), |p| format!("{} (PID {p})", ctx.exe_name));
                                tray::win::queue_balloon_level(
                                    truncate_chars(&format!("Ephem Freeze Failed: {}", ctx.agent_label), 63),
                                    truncate_chars(
                                        &format!("{who} • {}\n{}\nError: {e}", ctx.rule_id, ctx.target),
                                        255,
                                    ),
                                    tray::win::BalloonLevel::Error,
                                );
                            }
                        }
                    }
                    shared.session_version.fetch_add(1, Ordering::Release);
                }
            }
            Ok(UiCommand::ResumeSession(sid)) => {
                let nodes = shared.tracker.lock().subtree_live_nodes(sid);
                match panic_ctrl.resume_tree(&nodes) {
                    Ok(res) => {
                        if !res.affected_pids.is_empty() || res.failed_pids.is_empty() {
                            shared
                                .tracker
                                .lock()
                                .set_session_status(sid, agent_core::SessionStatus::Active);
                            shared.set_banner(format!("Resumed session {sid}."), false);
                        } else {
                            shared.set_banner(
                                format!("Resume failed for {sid} ({} errors).", res.failed_pids.len()),
                                true,
                            );
                        }
                        record_control(
                            agent_core::ControlActionKind::ResumeTree,
                            Some(sid),
                            None,
                            res.affected_pids,
                            res.failed_pids,
                            "resume_session".into(),
                        );
                    }
                    Err(e) => shared.set_banner(format!("Resume failed ({sid}): {e}"), true),
                }
                shared.session_version.fetch_add(1, Ordering::Release);
            }
            Ok(UiCommand::KillSession(sid)) => {
                let nodes = shared.tracker.lock().subtree_live_nodes(sid);
                match panic_ctrl.kill_tree(&nodes) {
                    Ok(res) => {
                        let auto_ctx = pending_auto_actions.lock().remove(&sid);
                        let aff = res.affected_pids.len();
                        let skp = res.skipped_pids.len();
                        let fld = res.failed_pids.len();
                        if aff > 0 && fld == 0 {
                            shared
                                .tracker
                                .lock()
                                .set_session_status(sid, agent_core::SessionStatus::Killed);
                            shared.set_banner(format!("Killed session {sid}."), true);
                            #[cfg(windows)]
                            if let Some(ctx) = auto_ctx {
                                let who = ctx
                                    .pid
                                    .map_or_else(|| ctx.exe_name.clone(), |p| format!("{} (PID {p})", ctx.exe_name));
                                tray::win::queue_balloon_level(
                                    truncate_chars(&format!("Ephem Killed {}", ctx.agent_label), 63),
                                    truncate_chars(
                                        &format!(
                                            "{who} • {}\n{}\nAction: Killed {aff} process(es).",
                                            ctx.rule_id, ctx.target
                                        ),
                                        255,
                                    ),
                                    tray::win::BalloonLevel::Error,
                                );
                            }
                        } else if fld > 0 {
                            shared.set_banner(
                                format!(
                                    "Kill partial/failed for {sid} (affected={aff}, skipped={skp}, failed={fld})."
                                ),
                                true,
                            );
                            #[cfg(windows)]
                            if let Some(ctx) = auto_ctx {
                                let who = ctx
                                    .pid
                                    .map_or_else(|| ctx.exe_name.clone(), |p| format!("{} (PID {p})", ctx.exe_name));
                                tray::win::queue_balloon_level(
                                    truncate_chars(&format!("Ephem Kill Issue: {}", ctx.agent_label), 63),
                                    truncate_chars(
                                        &format!(
                                            "{who} • {}\n{}\nAction: Partial/failed (killed {aff}, skipped {skp}, failed {fld}).",
                                            ctx.rule_id, ctx.target
                                        ),
                                        255,
                                    ),
                                    tray::win::BalloonLevel::Error,
                                );
                            }
                        } else if skp > 0 {
                            shared.set_banner(
                                format!("0 active PIDs killed for {sid} (already exited)."),
                                false,
                            );
                        }
                        record_control(
                            agent_core::ControlActionKind::KillTree,
                            Some(sid),
                            None,
                            res.affected_pids,
                            res.failed_pids,
                            "kill_session".into(),
                        );
                    }
                    Err(e) => {
                        pending_auto_actions.lock().remove(&sid);
                        shared.set_banner(format!("Kill failed ({sid}): {e}"), true);
                    }
                }
                shared.session_version.fetch_add(1, Ordering::Release);
            }
            Ok(UiCommand::CutExeNetwork(path)) => {
                let target_norm = path
                    .to_string_lossy()
                    .trim_start_matches(r"\\?\")
                    .to_lowercase();
                let mut reset_pids = HashSet::new();
                {
                    let tr = shared.tracker.lock();
                    for sid in tr.active_session_ids() {
                        for n in tr.nodes_for_session(sid) {
                            if n.live
                                && n.exe_path
                                    .trim_start_matches(r"\\?\")
                                    .to_lowercase()
                                    == target_norm
                            {
                                reset_pids.insert(n.pid);
                            }
                        }
                    }
                }
                let cut_ctx = pending_cut_actions.lock().remove(&target_norm);
                match panic_ctrl.cut_exe_network(&path, &reset_pids) {
                    Ok((entry, reset)) => {
                        *shared.active_wfp_blocks.lock() = panic_ctrl.active_blocks();
                        shared.session_version.fetch_add(1, Ordering::Release);
                        #[cfg(windows)]
                        if let Some(ctx) = cut_ctx {
                            let who = ctx
                                .pid
                                .map_or_else(|| ctx.exe_name.clone(), |p| format!("{} (PID {p})", ctx.exe_name));
                            tray::win::queue_balloon_level(
                                truncate_chars(&format!("Ephem Cut Network: {}", ctx.agent_label), 63),
                                truncate_chars(
                                    &format!(
                                        "{who} • {}\n{}\nAction: Outbound network blocked (exe-wide).",
                                        ctx.rule_id, ctx.target
                                    ),
                                    255,
                                ),
                                tray::win::BalloonLevel::Error,
                            );
                        }
                        let details = format!(
                            "wfp_v4={}, wfp_v6={}, tcp_reset={}, tcp_reset_failed={}",
                            entry.filter_id_v4,
                            entry.filter_id_v6,
                            reset.reset_count,
                            reset.failed_count
                        );
                        record_control(
                            agent_core::ControlActionKind::CutExeNetwork,
                            None,
                            Some(entry.exe_path),
                            reset_pids.into_iter().collect(),
                            Vec::new(),
                            details,
                        );
                    }
                    Err(e) => {
                        #[cfg(windows)]
                        if let Some(ctx) = cut_ctx {
                            let who = ctx
                                .pid
                                .map_or_else(|| ctx.exe_name.clone(), |p| format!("{} (PID {p})", ctx.exe_name));
                            tray::win::queue_balloon_level(
                                truncate_chars(&format!("Ephem Network Cut Failed: {}", ctx.agent_label), 63),
                                truncate_chars(
                                    &format!("{who} • {}\n{}\nError: {e}", ctx.rule_id, ctx.target),
                                    255,
                                ),
                                tray::win::BalloonLevel::Error,
                            );
                        }
                        shared.set_banner(e, true);
                    }
                }
            }
            Ok(UiCommand::RestoreExeNetwork(path)) => {
                match panic_ctrl.restore_exe_network(&path) {
                    Ok(removed) => {
                        *shared.active_wfp_blocks.lock() = panic_ctrl.active_blocks();
                        shared.session_version.fetch_add(1, Ordering::Release);
                        if removed {
                            record_control(
                                agent_core::ControlActionKind::RestoreExeNetwork,
                                None,
                                Some(path.display().to_string()),
                                Vec::new(),
                                Vec::new(),
                                "restored".into(),
                            );
                        }
                    }
                    Err(e) => shared.set_banner(format!("Restore failed: {e}"), true),
                }
            }
            Ok(UiCommand::RestoreAllNetworks) => {
                match panic_ctrl.restore_all_networks() {
                    Ok(count) => {
                        *shared.active_wfp_blocks.lock() = panic_ctrl.active_blocks();
                        shared.session_version.fetch_add(1, Ordering::Release);
                        if count > 0 {
                            record_control(
                                agent_core::ControlActionKind::RestoreAllNetworks,
                                None,
                                None,
                                Vec::new(),
                                Vec::new(),
                                format!("restored {count} exe block(s)"),
                            );
                        }
                    }
                    Err(e) => shared.set_banner(format!("Restore all failed: {e}"), true),
                }
            }
            Ok(UiCommand::TogglePause) => {
                let next = !shared.paused.load(Ordering::Relaxed);
                shared.paused.store(next, Ordering::Release);
                if let Some(p) = pipeline_arc.lock().as_ref() {
                    p.set_paused(next);
                }
                shared.set_banner(
                    if next {
                        "Monitoring paused (process tree & caches stay warm)."
                    } else {
                        "Monitoring resumed."
                    },
                    false,
                );
            }
            Ok(UiCommand::ToggleMouseHook) => {
                let next = !shared.mouse_hook_enabled.load(Ordering::Relaxed);
                let res = pipeline_arc
                    .lock()
                    .as_ref()
                    .map(|p| p.set_mouse_hook_enabled(next))
                    .unwrap_or(Ok(()));
                match res {
                    Ok(()) => {
                        shared.mouse_hook_enabled.store(next, Ordering::Release);
                        shared.set_banner(
                            if next {
                                "Synthetic mouse hook enabled (best-effort)."
                            } else {
                                "Synthetic mouse hook disabled."
                            },
                            false,
                        );
                    }
                    Err(e) => shared.set_banner(format!("Mouse hook toggle failed: {e}"), true),
                }
            }
            Ok(UiCommand::ReloadRules) => {
                let rules_path_opt = shared.rules_path.lock().clone();
                if let Some(p) = rules_path_opt {
                    match AppConfig::load_raw_from_path(&p)
                        .and_then(|raw| raw.expanded_clone().map(|exp| (raw, exp)))
                    {
                        Ok((raw_cfg, exp_cfg)) => {
                            let warns = exp_cfg.warnings();
                            *shared.raw_config.lock() = raw_cfg;
                            *shared.config.lock() = exp_cfg.clone();
                            if let Some(pipe) = pipeline_arc.lock().as_ref() {
                                pipe.update_config(exp_cfg);
                            }
                            shared.config_version.fetch_add(1, Ordering::Release);
                            #[cfg(windows)]
                            tray::win::request_hotkey_reload();
                            let msg = if warns.is_empty() {
                                "Reloaded rules.toml (live)".to_string()
                            } else {
                                format!("Reloaded rules.toml — {}", warns.join("; "))
                            };
                            shared.set_banner(msg, false);
                        }
                        Err(e) => shared.set_banner(format!("Reload failed: {e}"), true),
                    }
                } else {
                    shared.set_banner("No rules.toml path configured on disk.", true);
                }
            }
            Ok(UiCommand::SaveRules { agents, rules }) => {
                let target_path = shared
                    .rules_path
                    .lock()
                    .clone()
                    .unwrap_or_else(|| PathBuf::from("rules.toml"));
                let mut candidate_raw = shared.raw_config.lock().clone();
                candidate_raw.agents = agents;
                candidate_raw.rules = rules;
                match candidate_raw
                    .expanded_clone()
                    .and_then(|exp| candidate_raw.save_atomic(&target_path).map(|()| exp))
                {
                    Ok(exp_cfg) => {
                        let warns = exp_cfg.warnings();
                        *shared.rules_path.lock() = Some(target_path.clone());
                        *shared.raw_config.lock() = candidate_raw;
                        *shared.config.lock() = exp_cfg.clone();
                        if let Some(pipe) = pipeline_arc.lock().as_ref() {
                            pipe.update_config(exp_cfg);
                        }
                        shared.config_version.fetch_add(1, Ordering::Release);
                        #[cfg(windows)]
                        tray::win::request_hotkey_reload();
                        let msg = if warns.is_empty() {
                            format!("Saved & applied {} (live)", target_path.display())
                        } else {
                            format!(
                                "Saved & applied {} — {}",
                                target_path.display(),
                                warns.join("; ")
                            )
                        };
                        shared.set_banner(msg, false);
                    }
                    Err(e) => {
                        shared.set_banner(format!("Save failed (previous rules kept): {e}"), true);
                    }
                }
            }
            Ok(UiCommand::ExportJsonl(path)) => {
                let events = shared.store.lock().export_all();
                let redact = shared.config.lock().general.redact_sensitive_values;
                if let Err(e) = export_snapshot_jsonl(&path, &events, redact) {
                    shared.set_banner(format!("Export failed: {e}"), true);
                }
            }
            Ok(UiCommand::LaunchSelfTest) => {
                let st_shared = Arc::clone(&shared);
                let _ = std::thread::spawn(move || {
                    match resolve_self_test_script() {
                        Some(script_path) => {
                            st_shared.set_banner(
                                format!("Running self-test: {}", script_path.display()),
                                false,
                            );
                            match std::process::Command::new("python")
                                .arg(&script_path)
                                .status()
                            {
                                Ok(st) if st.success() => {
                                    st_shared.set_banner("Self-test completed (exit 0).", false);
                                }
                                Ok(st) => {
                                    st_shared.set_banner(
                                        format!(
                                            "Self-test exited with code {} ({})",
                                            st.code().unwrap_or(-1),
                                            script_path.display()
                                        ),
                                        true,
                                    );
                                }
                                Err(e) => {
                                    st_shared.set_banner(
                                        format!("Failed to launch python for self-test: {e}"),
                                        true,
                                    );
                                }
                            }
                        }
                        None => {
                            st_shared.set_banner(
                                "Self-test script not found (expected scripts\\self_test_agent.py next to ephem.exe or in repo root).",
                                true,
                            );
                        }
                    }
                });
            }
            Ok(UiCommand::ResumeAllAndExit) => {
                let sids = shared.tracker.lock().frozen_session_ids();
                let mut failed_sessions: Vec<String> = Vec::new();
                for sid in sids {
                    let nodes = shared.tracker.lock().subtree_live_nodes(sid);
                    match panic_ctrl.resume_tree(&nodes) {
                        Ok(res) => {
                            if !res.affected_pids.is_empty() || res.failed_pids.is_empty() {
                                shared
                                    .tracker
                                    .lock()
                                    .set_session_status(sid, agent_core::SessionStatus::Active);
                            }
                            if !res.failed_pids.is_empty() {
                                failed_sessions.push(format!(
                                    "{sid} ({} PID(s) failed to resume)",
                                    res.failed_pids.len()
                                ));
                            }
                            record_control(
                                agent_core::ControlActionKind::ResumeTree,
                                Some(sid),
                                None,
                                res.affected_pids,
                                res.failed_pids,
                                "resume_all_and_exit".into(),
                            );
                        }
                        Err(e) => {
                            failed_sessions.push(format!("{sid} ({e})"));
                        }
                    }
                }
                shared.session_version.fetch_add(1, Ordering::Release);
                #[cfg(windows)]
                if !failed_sessions.is_empty() {
                    use windows::core::{w, PCWSTR};
                    use windows::Win32::UI::WindowsAndMessaging::{
                        MessageBoxW, MB_ICONWARNING, MB_OK, MB_SETFOREGROUND,
                    };
                    let msg: Vec<u16> = format!(
                        "Ephem could not resume all frozen session(s) before exiting:\n\n{}\n\n\
                         Any still-frozen process will need to be resumed manually (e.g., Resource Monitor or System Informer) or ended in Task Manager.\0",
                        failed_sessions.join("\n")
                    )
                    .encode_utf16()
                    .collect();
                    // SAFETY: Valid UTF-16 warning message box before exiting.
                    unsafe {
                        let _ = MessageBoxW(
                            None,
                            PCWSTR(msg.as_ptr()),
                            w!("Ephem — Resume Warning"),
                            MB_OK | MB_ICONWARNING | MB_SETFOREGROUND,
                        );
                    }
                }
                shutdown.shutdown_once();
                break;
            }
            Ok(UiCommand::Exit) => {
                break;
            }
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                if let Some(p) = pipeline_arc.lock().as_ref() {
                    *shared.health.lock() = p.health_snapshot();
                }
            }
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
        }
    }

    #[cfg(windows)]
    if let Some(ref mut srv) = ipc_server {
        srv.stop();
    }
    viewer_sup.lock().shutdown_child();
    shutdown.shutdown_once();
    0
}

fn resolve_self_test_script() -> Option<PathBuf> {
    let cwd_candidate = PathBuf::from("scripts").join("self_test_agent.py");
    if cwd_candidate.exists() {
        return Some(cwd_candidate);
    }
    if let Ok(exe) = std::env::current_exe() {
        let mut dir = exe.parent();
        for _ in 0..4 {
            let Some(d) = dir else { break };
            let candidate = d.join("scripts").join("self_test_agent.py");
            if candidate.exists() {
                return Some(candidate);
            }
            dir = d.parent();
        }
    }
    None
}

fn launch_self_test() -> i32 {
    let Some(script) = resolve_self_test_script() else {
        eprintln!("Could not locate scripts/self_test_agent.py");
        return 2;
    };
    println!("Launching safe %TEMP% self-test simulator ({})...", script.display());
    match std::process::Command::new("python").arg(&script).status() {
        Ok(st) => st.code().unwrap_or(0),
        Err(e) => {
            eprintln!("Failed to launch python {}: {e}", script.display());
            1
        }
    }
}

fn resolve_rules_path(explicit: Option<&std::path::Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let adjacent = dir.join("rules.toml");
            if adjacent.exists() {
                return Some(adjacent);
            }
        }
    }
    let cwd = PathBuf::from("rules.toml");
    if cwd.exists() {
        return Some(cwd);
    }
    None
}

fn load_config_with_fallback(path: Option<&std::path::Path>) -> AppConfig {
    if let Some(p) = path {
        match AppConfig::load_from_path(p) {
            Ok(cfg) => return cfg,
            Err(err) => {
                eprintln!(
                    "WARN: Failed to load {}: {err}. Falling back to embedded default rules.",
                    p.display()
                );
            }
        }
    }
    AppConfig::parse_and_validate(DEFAULT_RULES_TOML)
        .expect("embedded default rules.toml must be valid")
}

#[cfg(windows)]
fn acquire_single_instance_or_signal_existing() -> bool {
    use windows::core::w;
    use windows::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows::Win32::System::Threading::{CreateMutexW, OpenEventW, SetEvent, EVENT_MODIFY_STATE};

    // SAFETY: Creating named single-instance mutex (`Global\` falling back to `Local\`).
    let mutex = unsafe { CreateMutexW(None, false, w!(r"Global\Ephem.SingleInstance.v1")) }
        .or_else(|_| unsafe {
            CreateMutexW(None, false, w!(r"Local\Ephem.SingleInstance.v1"))
        });

    if mutex.is_err() {
        return true;
    }
    // Leak mutex handle for process lifetime so OS holds lock until exit.
    let _ = mutex;

    // SAFETY: Checking whether named mutex already existed.
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        // SAFETY: Opening wake event to tell running daemon to open/focus `--viewer`.
        if let Ok(ev) =
            unsafe { OpenEventW(EVENT_MODIFY_STATE, false, w!(r"Local\Ephem.ShowTimeline.v1")) }
        {
            // SAFETY: Signaling valid event handle.
            unsafe {
                let _ = SetEvent(ev);
            }
        }
        return false;
    }
    true
}

#[cfg(all(windows, not(feature = "console")))]
fn maybe_attach_console_for_cli_flags() {
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Console::{
        AllocConsole, AttachConsole, GetStdHandle, ATTACH_PARENT_PROCESS, STD_OUTPUT_HANDLE,
    };

    let wants_cli = std::env::args().any(|a| {
        matches!(
            a.as_str(),
            "--cli"
                | "--help"
                | "-h"
                | "--version"
                | "-V"
                | "--validate-rules"
                | "--dump-schema"
                | "--replay"
                | "--self-test"
        )
    });
    if !wants_cli {
        return;
    }
    let explicit_cli = std::env::args().any(|a| a == "--cli");

    // Preserve redirected stdout pipes (e.g. `ephem.exe --dump-schema > schema.txt`).
    // SAFETY: Querying standard output handle.
    let stdout_handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) }.unwrap_or(HANDLE::default());
    if !stdout_handle.is_invalid() && !stdout_handle.0.is_null() {
        return;
    }

    // SAFETY: Attaching to parent console when invoked interactively under GUI subsystem.
    let attached = unsafe { AttachConsole(ATTACH_PARENT_PROCESS) }.is_ok();
    if !attached && explicit_cli {
        // SAFETY: Allocating a console when `--cli` was explicitly requested with no parent console.
        let _ = unsafe { AllocConsole() };
    }
}

#[cfg(windows)]
fn is_token_elevated() -> bool {
    use std::ffi::c_void;
    use std::mem::size_of;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token = HANDLE::default();
    // SAFETY: Querying current process token with read-only `TOKEN_QUERY` access.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION::default();
    let mut ret_len = 0u32;
    // SAFETY: `elevation` is valid for `size_of::<TOKEN_ELEVATION>()` bytes.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut TOKEN_ELEVATION as *mut c_void),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    }
    .is_ok();
    // SAFETY: Closing valid token handle.
    unsafe {
        let _ = CloseHandle(token);
    }
    ok && elevation.TokenIsElevated != 0
}
