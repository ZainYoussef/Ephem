//! Pure-Rust serializable IPC protocol (Option B: lean tray daemon <-> `--viewer` child).
//! Uses newline-delimited JSON with bounded line size and delta event fetching.

use crate::config::{AgentMatcher, Rule};
use crate::event::{AgentEvent, Category, Severity};
use crate::ids::{SessionId, SessionProcessId};
use crate::process_tree::SessionStatus;
use crate::traits::WfpBlockEntry;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;

pub const IPC_VERSION: u32 = 1;
pub const IPC_PIPE_NAME: &str = r"\\.\pipe\Ephem.IPC.v1";
/// Maximum allowed incoming JSON-line frame size (64 KB).
pub const MAX_IPC_LINE_BYTES: usize = 64 * 1024;
/// Maximum number of events returned per snapshot/delta response to keep frames bounded.
pub const MAX_IPC_EVENTS_PER_BATCH: usize = 2_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSessionDto {
    pub session_id: SessionId,
    pub agent_name: String,
    pub status: SessionStatus,
    pub live_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessNodeDto {
    pub spid: SessionProcessId,
    pub session_id: SessionId,
    pub pid: u32,
    pub exe_name: String,
    pub exe_path: String,
    pub depth: u16,
    pub live: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HealthSnapshotDto {
    pub events_lost: u64,
    pub buffers_lost: u64,
    pub channel_dropped: u64,
    pub decode_errors: u64,
    pub cmdline_missing_count: u64,
    pub working_set_bytes: u64,
    pub cpu_percent: f32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BannerDto {
    pub seq: u64,
    pub message: String,
    pub is_error: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConfigSummaryDto {
    pub config_version: u64,
    pub rules_path: Option<String>,
    pub agents: Vec<AgentMatcher>,
    pub rules: Vec<Rule>,
    pub active_wfp_blocks: Vec<WfpBlockEntry>,
    pub banner: Option<BannerDto>,
    pub paused: bool,
    pub hotkey_registered: bool,
    pub mouse_hook_enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum IpcCommand {
    FreezeAll,
    ResumeAll,
    KillAll,
    FreezeSession { session_id: SessionId },
    ResumeSession { session_id: SessionId },
    KillSession { session_id: SessionId },
    CutExeNetwork { exe_path: PathBuf },
    RestoreExeNetwork { exe_path: PathBuf },
    RestoreAllNetworks,
    TogglePause,
    ToggleMouseHook,
    ReloadRules,
    SaveRules {
        agents: Vec<AgentMatcher>,
        rules: Vec<Rule>,
    },
    ClearExited,
    ClearView,
    DismissBanner,
    ExportJsonl { path: PathBuf },
    LaunchSelfTest,
    ExitDaemon,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "req", rename_all = "snake_case")]
pub enum IpcRequest {
    PollDelta {
        since_event_id: u64,
        last_store_version: u64,
        min_severity: Option<Severity>,
        categories: HashSet<Category>,
        session_id: Option<SessionId>,
        search_text: Option<String>,
        hide_unresolved: bool,
        force_full: bool,
    },
    GetConfigSummary,
    Command(IpcCommand),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "resp", rename_all = "snake_case")]
pub enum IpcResponse {
    Unchanged {
        store_version: u64,
        store_len: usize,
        store_capacity: usize,
        active_sessions: usize,
        active_wfp_cuts: usize,
        health: HealthSnapshotDto,
        banner: Option<BannerDto>,
        paused: bool,
        focus_requested: bool,
    },
    Delta {
        reset_rows: bool,
        store_version: u64,
        store_len: usize,
        store_capacity: usize,
        alert_count: usize,
        active_sessions: usize,
        active_wfp_cuts: usize,
        sessions: Vec<AgentSessionDto>,
        nodes: Vec<ProcessNodeDto>,
        health: HealthSnapshotDto,
        banner: Option<BannerDto>,
        paused: bool,
        focus_requested: bool,
        events: Vec<AgentEvent>,
    },
    ConfigSummary(ConfigSummaryDto),
    Ack {
        ok: bool,
        message: Option<String>,
    },
    Error(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_request_and_response_roundtrip() {
        let req = IpcRequest::PollDelta {
            since_event_id: 42,
            last_store_version: 100,
            min_severity: Some(Severity::High),
            categories: HashSet::from([Category::File, Category::Alert]),
            session_id: Some(SessionId(1)),
            search_text: Some(".env".into()),
            hide_unresolved: true,
            force_full: false,
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.len() < MAX_IPC_LINE_BYTES);
        let decoded: IpcRequest = serde_json::from_str(&json).unwrap();
        match decoded {
            IpcRequest::PollDelta {
                since_event_id,
                hide_unresolved,
                ..
            } => {
                assert_eq!(since_event_id, 42);
                assert!(hide_unresolved);
            }
            _ => panic!("unexpected variant"),
        }

        let cmd = IpcRequest::Command(IpcCommand::ExportJsonl {
            path: PathBuf::from(r"C:\Temp\out.jsonl"),
        });
        let c_json = serde_json::to_string(&cmd).unwrap();
        let _c_dec: IpcRequest = serde_json::from_str(&c_json).unwrap();
    }
}

