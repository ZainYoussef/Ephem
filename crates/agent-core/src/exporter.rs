use crate::event::{AgentEvent, EventPayload, Severity};
use crossbeam_channel::{bounded, Sender};
use regex::Regex;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

fn secret_regexes() -> &'static [Regex] {
    static RE: OnceLock<Vec<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        vec![
            Regex::new(r#"(?i)(Bearer\s+)[^\s"']+"#).expect("valid bearer regex"),
            Regex::new(r#"(?i)(--(?:api[-_]?key|token|secret|password)[=:\s]+)[^\s"']+"#)
                .expect("valid flag secret regex"),
            Regex::new(r#"(?i)\b([A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)=)[^\s"']+"#)
                .expect("valid env secret regex"),
        ]
    })
}

/// Redacts obvious inline secret values in command lines when `redact_sensitive_values = true`.
pub fn redact_cmdline(cmd: &str) -> String {
    let mut out = cmd.to_string();
    for re in secret_regexes() {
        out = re.replace_all(&out, "${1}[REDACTED]").into_owned();
    }
    out
}

pub fn prepare_event_for_export(ev: &AgentEvent, redact: bool) -> AgentEvent {
    if !redact {
        return ev.clone();
    }
    let mut cloned = ev.clone();
    if let EventPayload::ProcessStart { cmdline, .. } = &mut cloned.payload {
        if let Some(cmd) = cmdline {
            *cmd = redact_cmdline(cmd);
        }
    }
    cloned
}

/// Writes a snapshot of events to a single JSONL file.
pub fn export_snapshot_jsonl(
    path: &Path,
    events: &[AgentEvent],
    redact: bool,
) -> io::Result<usize> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let file = File::create(path)?;
    let mut writer = BufWriter::new(file);
    for ev in events {
        let prepared = prepare_event_for_export(ev, redact);
        serde_json::to_writer(&mut writer, &prepared)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        writer.write_all(b"\n")?;
    }
    writer.flush()?;
    Ok(events.len())
}

/// Background JSONL audit exporter with size-based file rotation and periodic flushing.
/// Uses `Option<Sender<AgentEvent>>` dropped before `join()` so shutting down while the
/// bounded channel is full can never deadlock.
pub struct JsonlExporter {
    tx: Option<Sender<AgentEvent>>,
    handle: Option<JoinHandle<()>>,
}

impl JsonlExporter {
    pub fn start(
        path: PathBuf,
        max_mb: u64,
        keep_files: usize,
        redact: bool,
    ) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let max_bytes = max_mb.max(1) * 1024 * 1024;
        let (tx, rx) = bounded::<AgentEvent>(4_096);
        let handle = std::thread::Builder::new()
            .name("ephem-exporter".into())
            .spawn(move || {
                let mut current_size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
                let mut writer = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                    .ok()
                    .map(BufWriter::new);
                let mut last_flush = Instant::now();

                loop {
                    match rx.recv_timeout(Duration::from_millis(500)) {
                        Ok(ev) => {
                            let is_critical = ev.severity >= Severity::Critical;
                            let prepared = prepare_event_for_export(&ev, redact);
                            if let Ok(mut line) = serde_json::to_vec(&prepared) {
                                line.push(b'\n');
                                if current_size + line.len() as u64 > max_bytes {
                                    if let Some(mut w) = writer.take() {
                                        let _ = w.flush();
                                    }
                                    rotate_files(&path, keep_files);
                                    current_size = 0;
                                    writer = OpenOptions::new()
                                        .create(true)
                                        .truncate(true)
                                        .write(true)
                                        .open(&path)
                                        .ok()
                                        .map(BufWriter::new);
                                }
                                if let Some(w) = writer.as_mut() {
                                    if w.write_all(&line).is_ok() {
                                        current_size += line.len() as u64;
                                    }
                                }
                            }
                            if is_critical {
                                // Flush & sync immediately on Critical events so instant shutdowns
                                // don't drop the final forensic entry.
                                if let Some(w) = writer.as_mut() {
                                    let _ = w.flush();
                                    let _ = w.get_ref().sync_data();
                                }
                                last_flush = Instant::now();
                            } else if last_flush.elapsed() >= Duration::from_secs(2) {
                                if let Some(w) = writer.as_mut() {
                                    let _ = w.flush();
                                }
                                last_flush = Instant::now();
                            }
                        }
                        Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                            if last_flush.elapsed() >= Duration::from_secs(2) {
                                if let Some(w) = writer.as_mut() {
                                    let _ = w.flush();
                                }
                                last_flush = Instant::now();
                            }
                        }
                        Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
                    }
                }
                if let Some(mut w) = writer {
                    let _ = w.flush();
                    let _ = w.get_ref().sync_data();
                }
            })?;

        Ok(Self {
            tx: Some(tx),
            handle: Some(handle),
        })
    }

    pub fn try_send(&self, event: AgentEvent) -> bool {
        self.tx
            .as_ref()
            .is_some_and(|tx| tx.try_send(event).is_ok())
    }

    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        // Dropping `tx` signals `Disconnected` after all queued events are drained.
        drop(self.tx.take());
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for JsonlExporter {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

fn rotate_files(base: &Path, keep_files: usize) {
    if keep_files == 0 {
        let _ = fs::remove_file(base);
        return;
    }
    let make_rotated = |idx: usize| PathBuf::from(format!("{}.{}", base.display(), idx));
    let _ = fs::remove_file(make_rotated(keep_files));
    for idx in (1..keep_files).rev() {
        let src = make_rotated(idx);
        let dst = make_rotated(idx + 1);
        if src.exists() {
            let _ = fs::rename(src, dst);
        }
    }
    if base.exists() {
        let _ = fs::rename(base, make_rotated(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::AttributionQuality;
    use crate::ids::SessionId;

    #[test]
    fn redacts_inline_secrets() {
        let raw = r#"curl -H "Authorization: Bearer sk-12345" --api-key abcdef OPENAI_API_KEY=xyz999 https://example.com"#;
        let red = redact_cmdline(raw);
        assert!(red.contains("Bearer [REDACTED]"));
        assert!(red.contains("--api-key [REDACTED]"));
        assert!(red.contains("OPENAI_API_KEY=[REDACTED]"));
        assert!(!red.contains("sk-12345"));
        assert!(!red.contains("abcdef"));
        assert!(!red.contains("xyz999"));
    }

    #[test]
    fn drop_never_deadlocks_when_channel_is_full() {
        let dir = std::env::temp_dir().join(format!("ephem_exp_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("out.jsonl");
        let exp = JsonlExporter::start(path.clone(), 50, 2, false).unwrap();
        for i in 0..5_000u64 {
            let ev = AgentEvent::new(
                i,
                134_000_000_000_000_000 + i,
                Severity::Info,
                Some(SessionId(1)),
                Some(100),
                Some("test.exe".into()),
                AttributionQuality::Exact,
                EventPayload::ControlAction {
                    action: crate::event::ControlActionKind::FreezeTree,
                    target_session_id: Some(SessionId(1)),
                    target_exe: None,
                    affected_pids: vec![100],
                    failed_pids: vec![],
                    details: "burst".into(),
                },
            );
            let _ = exp.try_send(ev);
        }
        // Must return promptly without deadlocking.
        exp.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }
}
