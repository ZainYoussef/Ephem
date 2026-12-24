use crate::ids::ProcessKey;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ControlResult {
    pub affected_pids: Vec<u32>,
    pub skipped_pids: Vec<u32>,
    pub failed_pids: Vec<(u32, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WfpBlockEntry {
    pub exe_path: String,
    pub filter_id_v4: u64,
    pub filter_id_v6: u64,
    pub added_at_utc: String,
}

pub trait ProcessControlBackend: Send + Sync {
    fn freeze_tree(&self, roots: &[ProcessKey]) -> Result<ControlResult, String>;
    fn resume_tree(&self, roots: &[ProcessKey]) -> Result<ControlResult, String>;
    fn kill_tree(&self, roots: &[ProcessKey]) -> Result<ControlResult, String>;
}

pub trait IsolationBackend: Send + Sync {
    fn block_exe(&self, exe_path: &Path) -> Result<WfpBlockEntry, String>;
    fn unblock_exe(&self, exe_path: &Path) -> Result<bool, String>;
    fn unblock_all(&self) -> Result<usize, String>;
    fn active_blocks(&self) -> Vec<WfpBlockEntry>;
}

pub trait TelemetrySource: Send {
    fn stop(&mut self);
}

