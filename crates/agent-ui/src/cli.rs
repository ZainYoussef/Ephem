use agent_core::{
    load_jsonl_replay, sample_schema_output, AgentEvent, AppConfig, EventPayload,
};
use agent_etw::TelemetryPipeline;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub fn run_validate_rules(path: &Path) -> i32 {
    match AppConfig::load_from_path(path) {
        Ok(cfg) => {
            println!(
                "OK: {} valid ({} agent matchers, {} rules)",
                path.display(),
                cfg.agents.len(),
                cfg.rules.len()
            );
            for warn in cfg.warnings() {
                println!("WARN: {warn}");
            }
            0
        }
        Err(err) => {
            eprintln!("ERROR: {err}");
            1
        }
    }
}

pub fn run_dump_schema() -> i32 {
    print!("{}", sample_schema_output());
    0
}

pub fn run_replay(path: &Path) -> i32 {
    match load_jsonl_replay(path) {
        Ok(summary) => {
            println!(
                "Replay {}: {} events ({} malformed lines)",
                path.display(),
                summary.total_events,
                summary.malformed_lines
            );
            if !summary.alerts_by_severity.is_empty() {
                println!("Alerts by severity:");
                for (sev, count) in &summary.alerts_by_severity {
                    println!("  {:?}: {count}", sev);
                }
            }
            for ev in &summary.events {
                print_event_line(ev);
            }
            0
        }
        Err(err) => {
            eprintln!("ERROR reading replay file {}: {err}", path.display());
            1
        }
    }
}

pub fn run_cli_mode(
    config: AppConfig,
    export_path: Option<std::path::PathBuf>,
    hide_unresolved: bool,
) -> i32 {
    println!("Ephem v0.1 CLI Tracer (user-space detect/trace/isolate)");
    println!(
        "Loaded {} agent matchers, {} rules. Press Ctrl+C to stop.",
        config.agents.len(),
        config.rules.len()
    );
    if hide_unresolved {
        println!("Hiding pre-tracking <unresolved:0x...> file reads in console output (still kept in store/JSONL).");
    }
    if let Some(ref p) = export_path {
        println!("Continuous JSONL export enabled -> {}", p.display());
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    #[cfg(windows)]
    install_ctrl_handler(Arc::clone(&stop_flag));

    let unresolved_hidden = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let unresolved_hidden_sink = Arc::clone(&unresolved_hidden);
    let sink = Arc::new(move |ev: &AgentEvent| {
        if hide_unresolved {
            if let EventPayload::FileAccess {
                unresolved_handle: true,
                ..
            } = &ev.payload
            {
                unresolved_hidden_sink.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        print_event_line(ev);
    });

    let mut pipeline = match TelemetryPipeline::start_live(config, Some(sink), export_path) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("ERROR starting ETW telemetry pipeline: {err}");
            return 1;
        }
    };

    let mut last_stat = std::time::Instant::now();
    while !stop_flag.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(200));
        if last_stat.elapsed() >= Duration::from_secs(5) {
            let c = &pipeline.counters;
            let h = pipeline.health_snapshot();
            let hidden = unresolved_hidden.swap(0, Ordering::Relaxed);
            let hidden_note = if hide_unresolved && hidden > 0 {
                format!(" hidden_unresolved={hidden}")
            } else {
                String::new()
            };
            eprintln!(
                "[etw] cb={} proc={} (decoded={}) file={} net={} dns={} err={} drop={} lost={}{}",
                c.cb_total.load(Ordering::Relaxed),
                c.cb_proc.load(Ordering::Relaxed),
                c.cb_proc_decoded.load(Ordering::Relaxed),
                c.cb_file.load(Ordering::Relaxed),
                c.cb_net.load(Ordering::Relaxed),
                c.cb_dns.load(Ordering::Relaxed),
                c.decode_errors.load(Ordering::Relaxed),
                c.channel_dropped.load(Ordering::Relaxed),
                h.events_lost,
                hidden_note,
            );
            last_stat = std::time::Instant::now();
        }
    }

    println!("Shutting down Ephem ETW session...");
    pipeline.stop();
    0
}

fn print_event_line(ev: &AgentEvent) {
    let sid = ev
        .session_id
        .map(|s| s.to_string())
        .unwrap_or_else(|| "-".into());
    match &ev.payload {
        EventPayload::ProcessStart {
            depth,
            pid,
            exe_name,
            cmdline,
            agent_name,
            seeded,
            ..
        } => {
            let indent = "  ".repeat((*depth as usize).min(12));
            let tag = if *seeded { " [seeded]" } else { "" };
            let cmd = cmdline.as_deref().unwrap_or("<cmdline unavailable>");
            println!(
                "{} [{}] {indent}+- {exe_name} (pid={pid}) [{agent_name}{tag}] {cmd}",
                ev.timestamp_utc, sid
            );
        }
        EventPayload::ProcessExit {
            pid,
            exit_code,
            runtime_ms,
            ..
        } => {
            println!(
                "{} [{}]    exit pid={pid} code={exit_code} runtime={runtime_ms}ms",
                ev.timestamp_utc, sid
            );
        }
        EventPayload::Alert {
            rule_id,
            severity,
            description,
            suppressed_repeats,
            ..
        } => {
            let sup = if *suppressed_repeats > 0 {
                format!(" (+{suppressed_repeats} suppressed)")
            } else {
                String::new()
            };
            println!(
                "{} [{}] ALERT [{:?}] {rule_id}: {description}{sup}",
                ev.timestamp_utc, sid, severity
            );
        }
        _ => {
            println!(
                "{} [{}] {:?} {}",
                ev.timestamp_utc,
                sid,
                ev.category,
                ev.payload.summary()
            );
        }
    }
}

#[cfg(windows)]
fn install_ctrl_handler(stop_flag: Arc<AtomicBool>) {
    use std::sync::OnceLock;
    use windows::Win32::Foundation::BOOL;
    use windows::Win32::System::Console::SetConsoleCtrlHandler;

    static STOP_REF: OnceLock<Arc<AtomicBool>> = OnceLock::new();
    let _ = STOP_REF.set(stop_flag);

    unsafe extern "system" fn handler(_ctrl_type: u32) -> BOOL {
        if let Some(flag) = STOP_REF.get() {
            flag.store(true, Ordering::Release);
        }
        BOOL(1)
    }

    // SAFETY: Registering a static extern "system" console control handler callback.
    unsafe {
        let _ = SetConsoleCtrlHandler(Some(handler), true);
    }
}

