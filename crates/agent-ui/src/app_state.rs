use agent_core::{
    AgentMatcher, AppConfig, BoundedEventStore, ProcessTreeTracker, Rule, SessionId, WfpBlockEntry,
};
use agent_etw::HealthSnapshot;
use parking_lot::Mutex;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

#[derive(Debug, Clone)]
pub enum UiCommand {
    OpenTimeline,
    FreezeAll,
    ResumeAll,
    KillAll,
    FreezeSession(SessionId),
    ResumeSession(SessionId),
    KillSession(SessionId),
    CutExeNetwork(PathBuf),
    RestoreExeNetwork(PathBuf),
    RestoreAllNetworks,
    TogglePause,
    ToggleMouseHook,
    ReloadRules,
    SaveRules {
        agents: Vec<AgentMatcher>,
        rules: Vec<Rule>,
    },
    ExportJsonl(PathBuf),
    LaunchSelfTest,
    Exit,
    ResumeAllAndExit,
}

#[derive(Debug, Clone, Default)]
pub struct AppStatusBanner {
    pub seq: u64,
    pub message: String,
    pub is_error: bool,
}

pub struct AppSharedState {
    pub config: Mutex<AppConfig>,
    pub raw_config: Mutex<AppConfig>,
    pub config_version: AtomicU64,
    pub session_version: AtomicU64,
    pub banner_seq: AtomicU64,
    pub rules_path: Mutex<Option<PathBuf>>,
    pub store: Arc<Mutex<BoundedEventStore>>,
    pub tracker: Arc<Mutex<ProcessTreeTracker>>,
    pub paused: AtomicBool,
    pub mouse_hook_enabled: AtomicBool,
    pub hotkey_registered: AtomicBool,
    pub banner: Mutex<Option<AppStatusBanner>>,
    pub active_wfp_blocks: Mutex<Vec<WfpBlockEntry>>,
    pub health: Mutex<HealthSnapshot>,
    pub cmd_tx: crossbeam_channel::Sender<UiCommand>,
}

impl AppSharedState {
    pub fn set_banner(&self, message: impl Into<String>, is_error: bool) {
        let seq = self.banner_seq.fetch_add(1, Ordering::AcqRel) + 1;
        *self.banner.lock() = Some(AppStatusBanner {
            seq,
            message: message.into(),
            is_error,
        });
    }

    pub fn clear_banner(&self) {
        *self.banner.lock() = None;
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    pub fn send_cmd(&self, cmd: UiCommand) -> Result<(), String> {
        self.cmd_tx
            .try_send(cmd)
            .map_err(|e| format!("daemon command queue rejected request: {e}"))
    }
}
