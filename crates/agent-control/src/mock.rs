//! In-memory mock backends for unit testing `PanicController` and safety guardrails.

use crate::guards::{check_exe_block_allowed, is_protected_pid};
use agent_core::{ControlResult, IsolationBackend, ProcessControlBackend, ProcessKey, WfpBlockEntry};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::path::Path;

#[derive(Default)]
pub struct MockProcessControl {
    pub self_pid: u32,
    pub calls: Mutex<Vec<String>>,
    pub frozen_pids: Mutex<Vec<u32>>,
    pub killed_pids: Mutex<Vec<u32>>,
}

impl MockProcessControl {
    pub fn new(self_pid: u32) -> Self {
        Self {
            self_pid,
            calls: Mutex::new(Vec::new()),
            frozen_pids: Mutex::new(Vec::new()),
            killed_pids: Mutex::new(Vec::new()),
        }
    }
}

impl ProcessControlBackend for MockProcessControl {
    fn freeze_tree(&self, roots: &[ProcessKey]) -> Result<ControlResult, String> {
        let mut res = ControlResult::default();
        self.calls.lock().push("freeze_tree".into());
        for r in roots {
            if is_protected_pid(r.pid, self.self_pid) {
                res.skipped_pids.push(r.pid);
            } else {
                res.affected_pids.push(r.pid);
                self.frozen_pids.lock().push(r.pid);
            }
        }
        Ok(res)
    }

    fn resume_tree(&self, roots: &[ProcessKey]) -> Result<ControlResult, String> {
        let mut res = ControlResult::default();
        self.calls.lock().push("resume_tree".into());
        for r in roots {
            if is_protected_pid(r.pid, self.self_pid) {
                res.skipped_pids.push(r.pid);
            } else {
                res.affected_pids.push(r.pid);
            }
        }
        Ok(res)
    }

    fn kill_tree(&self, roots: &[ProcessKey]) -> Result<ControlResult, String> {
        let mut res = ControlResult::default();
        // Record freeze-first order explicitly in mock
        self.calls.lock().push("freeze_tree".into());
        self.calls.lock().push("kill_tree".into());
        for r in roots {
            if is_protected_pid(r.pid, self.self_pid) {
                res.skipped_pids.push(r.pid);
            } else {
                res.affected_pids.push(r.pid);
                self.killed_pids.lock().push(r.pid);
            }
        }
        Ok(res)
    }
}

#[derive(Default)]
pub struct MockIsolationBackend {
    pub self_exe: Option<std::path::PathBuf>,
    blocks: Mutex<HashMap<String, WfpBlockEntry>>,
    next_id: Mutex<u64>,
}

impl IsolationBackend for MockIsolationBackend {
    fn block_exe(&self, exe_path: &Path) -> Result<WfpBlockEntry, String> {
        check_exe_block_allowed(exe_path, self.self_exe.as_deref())?;
        let key = exe_path.to_string_lossy().to_lowercase();
        let mut id = self.next_id.lock();
        *id += 1;
        let v4 = *id;
        *id += 1;
        let v6 = *id;
        let entry = WfpBlockEntry {
            exe_path: exe_path.to_string_lossy().to_string(),
            filter_id_v4: v4,
            filter_id_v6: v6,
            added_at_utc: "2026-12-23T10:00:00.000Z".into(),
        };
        self.blocks.lock().insert(key, entry.clone());
        Ok(entry)
    }

    fn unblock_exe(&self, exe_path: &Path) -> Result<bool, String> {
        let key = exe_path.to_string_lossy().to_lowercase();
        Ok(self.blocks.lock().remove(&key).is_some())
    }

    fn unblock_all(&self) -> Result<usize, String> {
        let mut g = self.blocks.lock();
        let n = g.len();
        g.clear();
        Ok(n)
    }

    fn active_blocks(&self) -> Vec<WfpBlockEntry> {
        self.blocks.lock().values().cloned().collect()
    }
}

