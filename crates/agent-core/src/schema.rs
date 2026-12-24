use crate::event::{
    AgentEvent, AttributionQuality, EventPayload, IpVersion, NetProtocol, Severity,
};
use crate::ids::{SessionId, SessionProcessId};

/// Canonical embedded default `rules.toml`.
pub const DEFAULT_RULES_TOML: &str = include_str!("../../../rules.toml");

/// Returns sample JSONL lines representing Schema v1 events for `--dump-schema`.
pub fn sample_schema_output() -> String {
    let ts = 134_424_945_012_040_000u64;
    let samples = vec![
        AgentEvent::new(
            1,
            ts,
            Severity::Info,
            Some(SessionId(1)),
            Some(18420),
            Some("python.exe".into()),
            AttributionQuality::Exact,
            EventPayload::ProcessStart {
                spid: SessionProcessId(1),
                session_id: SessionId(1),
                pid: 18420,
                ppid: 9112,
                parent_spid: None,
                start_time_100ns: ts,
                exe_path: r"C:\Python312\python.exe".into(),
                exe_name: "python.exe".into(),
                cmdline: Some(r"python scripts\self_test_agent.py".into()),
                agent_name: "Python Coding Agent".into(),
                seeded: false,
                depth: 0,
            },
        ),
        AgentEvent::new(
            2,
            ts + 8_070_000,
            Severity::Critical,
            Some(SessionId(1)),
            Some(18420),
            Some("python.exe".into()),
            AttributionQuality::Exact,
            EventPayload::Alert {
                rule_id: "sensitive-secrets-read".into(),
                severity: Severity::Critical,
                description: "Tracked agent read a likely secret, SSH key, or credential file"
                    .into(),
                action_taken: "alert".into(),
                matched_pattern: Some("**/.env".into()),
                suppressed_repeats: 0,
                triggering_event_id: 1,
            },
        ),
        AgentEvent::new(
            3,
            ts + 12_510_000,
            Severity::Info,
            Some(SessionId(1)),
            Some(18420),
            Some("python.exe".into()),
            AttributionQuality::BestEffortDnsCache,
            EventPayload::NetConnect {
                spid: SessionProcessId(1),
                session_id: SessionId(1),
                pid: 18420,
                protocol: NetProtocol::Tcp,
                ip_version: IpVersion::V4,
                local_ip: "192.168.1.14".into(),
                local_port: 54122,
                remote_ip: "93.184.215.14".into(),
                remote_port: 443,
                best_effort_domain: Some("example.com".into()),
                dns_attribution: Some(AttributionQuality::BestEffortDnsCache),
                hit_count: 1,
                seeded: false,
            },
        ),
    ];

    let mut out = String::from("# Ephem v0.1 Default rules.toml\n\n");
    out.push_str(DEFAULT_RULES_TOML);
    out.push_str("\n# Sample JSONL Audit Events (schema_version = 1)\n\n");
    for s in samples {
        if let Ok(line) = serde_json::to_string(&s) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

