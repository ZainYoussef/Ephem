use crate::ids::{format_filetime_iso8601, SessionId, SessionProcessId};
use serde::{Deserialize, Serialize};

/// Current JSONL event schema version.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Process,
    File,
    Network,
    Input,
    Control,
    Alert,
    System,
}

impl Category {
    pub fn as_str(&self) -> &'static str {
        match self {
            Category::Process => "process",
            Category::File => "file",
            Category::Network => "network",
            Category::Input => "input",
            Category::Control => "control",
            Category::Alert => "alert",
            Category::System => "system",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributionQuality {
    Exact,
    BestEffortDnsCache,
    BestEffortSyntheticInput,
    SeededSnapshot,
    UnresolvedHandle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOp {
    Read,
    Write,
    Create,
    Delete,
    Rename,
    QueryInfo,
    SetInfo,
}

impl FileOp {
    pub fn event_name(&self) -> &'static str {
        match self {
            FileOp::Read => "file_read",
            FileOp::Write => "file_write",
            FileOp::Create => "file_create",
            FileOp::Delete => "file_delete",
            FileOp::Rename => "file_rename",
            FileOp::QueryInfo => "file_query_info",
            FileOp::SetInfo => "file_set_info",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpVersion {
    V4,
    V6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlActionKind {
    FreezeTree,
    ResumeTree,
    KillTree,
    CutExeNetwork,
    RestoreExeNetwork,
    RestoreAllNetworks,
    PanicTriggered,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventPayload {
    ProcessStart {
        spid: SessionProcessId,
        session_id: SessionId,
        pid: u32,
        ppid: u32,
        parent_spid: Option<SessionProcessId>,
        start_time_100ns: u64,
        exe_path: String,
        exe_name: String,
        cmdline: Option<String>,
        agent_name: String,
        seeded: bool,
        depth: u16,
    },
    ProcessExit {
        spid: SessionProcessId,
        session_id: SessionId,
        pid: u32,
        exit_code: u32,
        runtime_ms: u64,
    },
    FileAccess {
        spid: SessionProcessId,
        session_id: SessionId,
        pid: u32,
        op: FileOp,
        path: String,
        raw_path: String,
        rename_to: Option<String>,
        bytes_approx: u64,
        unresolved_handle: bool,
    },
    NetConnect {
        spid: SessionProcessId,
        session_id: SessionId,
        pid: u32,
        protocol: NetProtocol,
        ip_version: IpVersion,
        local_ip: String,
        local_port: u16,
        remote_ip: String,
        remote_port: u16,
        best_effort_domain: Option<String>,
        dns_attribution: Option<AttributionQuality>,
        hit_count: u64,
        seeded: bool,
    },
    SyntheticInput {
        x: i32,
        y: i32,
        button: String,
        injected_flags: u32,
        target_hwnd: u64,
        target_pid: Option<u32>,
        target_exe: Option<String>,
        target_window_title: Option<String>,
        active_session_ids: Vec<SessionId>,
        attribution: AttributionQuality,
    },
    ControlAction {
        action: ControlActionKind,
        target_session_id: Option<SessionId>,
        target_exe: Option<String>,
        affected_pids: Vec<u32>,
        failed_pids: Vec<u32>,
        details: String,
    },
    Alert {
        rule_id: String,
        severity: Severity,
        description: String,
        action_taken: String,
        matched_pattern: Option<String>,
        suppressed_repeats: u64,
        triggering_event_id: u64,
    },
    SystemHealth {
        events_lost: u64,
        buffers_lost: u64,
        channel_dropped: u64,
        decode_errors: u64,
        cmdline_missing_count: u64,
        store_len: usize,
        store_capacity: usize,
        active_sessions: usize,
        tracked_pids: usize,
        active_wfp_blocks: usize,
        working_set_bytes: u64,
        cpu_percent: f32,
    },
}

impl EventPayload {
    pub fn category(&self) -> Category {
        match self {
            EventPayload::ProcessStart { .. } | EventPayload::ProcessExit { .. } => {
                Category::Process
            }
            EventPayload::FileAccess { .. } => Category::File,
            EventPayload::NetConnect { .. } => Category::Network,
            EventPayload::SyntheticInput { .. } => Category::Input,
            EventPayload::ControlAction { .. } => Category::Control,
            EventPayload::Alert { .. } => Category::Alert,
            EventPayload::SystemHealth { .. } => Category::System,
        }
    }

    pub fn summary(&self) -> String {
        match self {
            EventPayload::ProcessStart {
                exe_name,
                cmdline,
                agent_name,
                seeded,
                ..
            } => {
                let tag = if *seeded { " [seeded]" } else { "" };
                match cmdline.as_deref() {
                    Some(cmd) if !cmd.is_empty() => format!("{agent_name}{tag}: {cmd}"),
                    _ => format!("{agent_name}{tag}: {exe_name} (cmdline unavailable)"),
                }
            }
            EventPayload::ProcessExit {
                pid,
                exit_code,
                runtime_ms,
                ..
            } => format!("exit pid={pid} code={exit_code} runtime={runtime_ms}ms"),
            EventPayload::FileAccess {
                op,
                path,
                rename_to,
                bytes_approx,
                unresolved_handle,
                ..
            } => {
                let flag = if *unresolved_handle {
                    " [unresolved]"
                } else {
                    ""
                };
                match rename_to {
                    Some(dst) => format!("{op:?} {path} -> {dst}{flag}"),
                    None if *bytes_approx > 0 => format!("{op:?} {path} ({bytes_approx}B){flag}"),
                    None => format!("{op:?} {path}{flag}"),
                }
            }
            EventPayload::NetConnect {
                protocol,
                remote_ip,
                remote_port,
                best_effort_domain,
                hit_count,
                seeded,
                ..
            } => {
                let proto = match protocol {
                    NetProtocol::Tcp => "TCP",
                    NetProtocol::Udp => "UDP",
                };
                let dom = best_effort_domain
                    .as_deref()
                    .map(|d| format!(" ({d}?)"))
                    .unwrap_or_default();
                let seed = if *seeded { " [seeded]" } else { "" };
                let hits = if *hit_count > 1 {
                    format!(" x{hit_count}")
                } else {
                    String::new()
                };
                format!("{proto} -> {remote_ip}:{remote_port}{dom}{hits}{seed}")
            }
            EventPayload::SyntheticInput {
                x,
                y,
                button,
                target_exe,
                ..
            } => {
                let tgt = target_exe.as_deref().unwrap_or("unknown");
                format!("injected {button} at ({x}, {y}) -> {tgt} [best-effort]")
            }
            EventPayload::ControlAction {
                action, details, ..
            } => format!("{action:?}: {details}"),
            EventPayload::Alert {
                rule_id,
                description,
                suppressed_repeats,
                ..
            } => {
                if *suppressed_repeats > 0 {
                    format!("[{rule_id}] {description} (+{suppressed_repeats} suppressed)")
                } else {
                    format!("[{rule_id}] {description}")
                }
            }
            EventPayload::SystemHealth {
                events_lost,
                channel_dropped,
                active_sessions,
                working_set_bytes,
                ..
            } => format!(
                "sessions={active_sessions} lost={events_lost} drop={channel_dropped} rss={:.1}MB",
                (*working_set_bytes as f64) / (1024.0 * 1024.0)
            ),
        }
    }

    /// Rough heap byte footprint estimate used by `BoundedEventStore`.
    pub fn approx_bytes(&self) -> usize {
        let base = std::mem::size_of::<AgentEvent>();
        let extra = match self {
            EventPayload::ProcessStart {
                exe_path,
                exe_name,
                cmdline,
                agent_name,
                ..
            } => {
                exe_path.len()
                    + exe_name.len()
                    + agent_name.len()
                    + cmdline.as_ref().map_or(0, String::len)
            }
            EventPayload::FileAccess {
                path,
                raw_path,
                rename_to,
                ..
            } => path.len() + raw_path.len() + rename_to.as_ref().map_or(0, String::len),
            EventPayload::NetConnect {
                local_ip,
                remote_ip,
                best_effort_domain,
                ..
            } => {
                local_ip.len()
                    + remote_ip.len()
                    + best_effort_domain.as_ref().map_or(0, String::len)
            }
            EventPayload::SyntheticInput {
                button,
                target_exe,
                target_window_title,
                active_session_ids,
                ..
            } => {
                button.len()
                    + target_exe.as_ref().map_or(0, String::len)
                    + target_window_title.as_ref().map_or(0, String::len)
                    + active_session_ids.len() * std::mem::size_of::<SessionId>()
            }
            EventPayload::ControlAction {
                target_exe,
                affected_pids,
                failed_pids,
                details,
                ..
            } => {
                details.len()
                    + target_exe.as_ref().map_or(0, String::len)
                    + (affected_pids.len() + failed_pids.len()) * 4
            }
            EventPayload::Alert {
                rule_id,
                description,
                action_taken,
                matched_pattern,
                ..
            } => {
                rule_id.len()
                    + description.len()
                    + action_taken.len()
                    + matched_pattern.as_ref().map_or(0, String::len)
            }
            EventPayload::ProcessExit { .. } | EventPayload::SystemHealth { .. } => 0,
        };
        base + extra + 32
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentEvent {
    pub schema_version: u32,
    pub id: u64,
    pub timestamp_utc: String,
    pub timestamp_100ns: u64,
    pub severity: Severity,
    pub category: Category,
    pub session_id: Option<SessionId>,
    pub pid: Option<u32>,
    pub exe_name: Option<String>,
    pub attribution: AttributionQuality,
    pub payload: EventPayload,
}

impl AgentEvent {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: u64,
        timestamp_100ns: u64,
        severity: Severity,
        session_id: Option<SessionId>,
        pid: Option<u32>,
        exe_name: Option<String>,
        attribution: AttributionQuality,
        payload: EventPayload,
    ) -> Self {
        let category = payload.category();
        Self {
            schema_version: SCHEMA_VERSION,
            id,
            timestamp_utc: format_filetime_iso8601(timestamp_100ns),
            timestamp_100ns,
            severity,
            category,
            session_id,
            pid,
            exe_name,
            attribution,
            payload,
        }
    }

    pub fn approx_bytes(&self) -> usize {
        self.payload.approx_bytes()
            + self.timestamp_utc.len()
            + self.exe_name.as_ref().map_or(0, String::len)
    }

    pub fn matches_search(&self, needle_lower: &str) -> bool {
        if let Some(exe) = &self.exe_name {
            if exe.to_lowercase().contains(needle_lower) {
                return true;
            }
        }
        match &self.payload {
            EventPayload::ProcessStart {
                exe_path,
                exe_name,
                cmdline,
                agent_name,
                ..
            } => {
                exe_path.to_lowercase().contains(needle_lower)
                    || exe_name.to_lowercase().contains(needle_lower)
                    || agent_name.to_lowercase().contains(needle_lower)
                    || cmdline
                        .as_deref()
                        .is_some_and(|c| c.to_lowercase().contains(needle_lower))
            }
            EventPayload::FileAccess {
                path,
                raw_path,
                rename_to,
                ..
            } => {
                path.to_lowercase().contains(needle_lower)
                    || raw_path.to_lowercase().contains(needle_lower)
                    || rename_to
                        .as_deref()
                        .is_some_and(|r| r.to_lowercase().contains(needle_lower))
            }
            EventPayload::NetConnect {
                remote_ip,
                best_effort_domain,
                ..
            } => {
                remote_ip.to_lowercase().contains(needle_lower)
                    || best_effort_domain
                        .as_deref()
                        .is_some_and(|d| d.to_lowercase().contains(needle_lower))
            }
            EventPayload::Alert {
                rule_id,
                description,
                matched_pattern,
                ..
            } => {
                rule_id.to_lowercase().contains(needle_lower)
                    || description.to_lowercase().contains(needle_lower)
                    || matched_pattern
                        .as_deref()
                        .is_some_and(|p| p.to_lowercase().contains(needle_lower))
            }
            EventPayload::SyntheticInput {
                target_exe,
                target_window_title,
                ..
            } => {
                target_exe
                    .as_deref()
                    .is_some_and(|e| e.to_lowercase().contains(needle_lower))
                    || target_window_title
                        .as_deref()
                        .is_some_and(|t| t.to_lowercase().contains(needle_lower))
            }
            EventPayload::ControlAction {
                target_exe,
                details,
                ..
            } => {
                details.to_lowercase().contains(needle_lower)
                    || target_exe
                        .as_deref()
                        .is_some_and(|e| e.to_lowercase().contains(needle_lower))
            }
            EventPayload::ProcessExit { .. } | EventPayload::SystemHealth { .. } => false,
        }
    }
}

