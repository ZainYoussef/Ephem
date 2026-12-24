use crate::event::{AgentEvent, EventPayload, Severity};
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::path::Path;

#[derive(Debug, Default)]
pub struct ReplaySummary {
    pub total_events: usize,
    pub malformed_lines: usize,
    pub alerts_by_severity: HashMap<Severity, usize>,
    pub events: Vec<AgentEvent>,
}

/// Reads a JSONL audit log line-by-line, counting malformed lines honestly.
pub fn load_jsonl_replay(path: &Path) -> io::Result<ReplaySummary> {
    let file = File::open(path)?;
    let reader = BufReader::new(file);
    let mut summary = ReplaySummary::default();

    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match serde_json::from_str::<AgentEvent>(trimmed) {
            Ok(ev) => {
                summary.total_events += 1;
                if let EventPayload::Alert { severity, .. } = &ev.payload {
                    *summary.alerts_by_severity.entry(*severity).or_insert(0) += 1;
                }
                summary.events.push(ev);
            }
            Err(_) => {
                summary.malformed_lines += 1;
            }
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{AttributionQuality, EventPayload};
    use crate::exporter::export_snapshot_jsonl;
    use crate::ids::SessionId;

    #[test]
    fn replay_roundtrip_and_malformed_line_count() {
        let tmp = std::env::temp_dir().join("ephem_replay_test.jsonl");
        let ev = AgentEvent::new(
            1,
            134_000_000_000_000_000,
            Severity::Critical,
            Some(SessionId(1)),
            Some(42),
            Some("python.exe".into()),
            AttributionQuality::Exact,
            EventPayload::Alert {
                rule_id: "test".into(),
                severity: Severity::Critical,
                description: "desc".into(),
                action_taken: "alert".into(),
                matched_pattern: Some("**/.env".into()),
                suppressed_repeats: 0,
                triggering_event_id: 0,
            },
        );
        export_snapshot_jsonl(&tmp, &[ev], true).unwrap();
        // Append one malformed line
        let mut s = std::fs::read_to_string(&tmp).unwrap();
        s.push_str("{not valid json\n");
        std::fs::write(&tmp, s).unwrap();

        let summary = load_jsonl_replay(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(summary.total_events, 1);
        assert_eq!(summary.malformed_lines, 1);
        assert_eq!(summary.alerts_by_severity.get(&Severity::Critical), Some(&1));
    }
}

