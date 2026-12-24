pub mod guards;
pub mod hotkey;
pub mod mock;
pub mod ntdll;
pub mod process_control;
pub mod shutdown;
pub mod tcp_reset;
pub mod wfp;

pub use guards::{
    check_exe_block_allowed, is_critical_os_exe, is_protected_pid, is_shared_runtime_exe,
    verify_start_time, CRITICAL_OS_EXES, SHARED_RUNTIME_EXES,
};
pub use hotkey::{parse_hotkey, ParsedHotkey};
pub use mock::{MockIsolationBackend, MockProcessControl};
pub use process_control::WinProcessControl;
pub use shutdown::ShutdownCoordinator;
pub use tcp_reset::{reset_established_for_pids, TcpResetResult};
pub use wfp::win::WfpManager;

use agent_core::{ControlResult, IsolationBackend, ProcessControlBackend, ProcessKey, WfpBlockEntry};
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

/// High-level panic switch orchestrator combining process control and dynamic WFP isolation.
pub struct PanicController {
    proc_ctrl: Arc<dyn ProcessControlBackend>,
    isolation: Option<Arc<dyn IsolationBackend>>,
}

impl PanicController {
    pub fn new(
        proc_ctrl: Arc<dyn ProcessControlBackend>,
        isolation: Option<Arc<dyn IsolationBackend>>,
    ) -> Self {
        Self {
            proc_ctrl,
            isolation,
        }
    }

    pub fn freeze_tree(&self, roots: &[ProcessKey]) -> Result<ControlResult, String> {
        self.proc_ctrl.freeze_tree(roots)
    }

    pub fn resume_tree(&self, roots: &[ProcessKey]) -> Result<ControlResult, String> {
        self.proc_ctrl.resume_tree(roots)
    }

    pub fn kill_tree(&self, roots: &[ProcessKey]) -> Result<ControlResult, String> {
        self.proc_ctrl.kill_tree(roots)
    }

    pub fn cut_exe_network(
        &self,
        exe_path: &Path,
        reset_pids: &HashSet<u32>,
    ) -> Result<(WfpBlockEntry, TcpResetResult), String> {
        let iso = self
            .isolation
            .as_ref()
            .ok_or_else(|| "Dynamic WFP isolation backend is unavailable".to_string())?;
        let entry = iso.block_exe(exe_path)?;
        // Fail-soft active IPv4 TCP socket reset after WFP block is installed.
        let reset = reset_established_for_pids(reset_pids);
        Ok((entry, reset))
    }

    pub fn restore_exe_network(&self, exe_path: &Path) -> Result<bool, String> {
        let iso = self
            .isolation
            .as_ref()
            .ok_or_else(|| "Dynamic WFP isolation backend is unavailable".to_string())?;
        iso.unblock_exe(exe_path)
    }

    pub fn restore_all_networks(&self) -> Result<usize, String> {
        let iso = self
            .isolation
            .as_ref()
            .ok_or_else(|| "Dynamic WFP isolation backend is unavailable".to_string())?;
        iso.unblock_all()
    }

    pub fn active_blocks(&self) -> Vec<WfpBlockEntry> {
        self.isolation
            .as_ref()
            .map(|i| i.active_blocks())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_self_and_critical_os_processes() {
        assert!(is_protected_pid(0, 1234));
        assert!(is_protected_pid(4, 1234));
        assert!(is_protected_pid(1234, 1234));
        assert!(!is_protected_pid(5678, 1234));
        assert!(is_critical_os_exe("LSASS.EXE"));
        assert!(!is_critical_os_exe("python.exe"));
        assert!(is_shared_runtime_exe("node.exe"));
    }

    #[test]
    fn hotkey_parser_rejects_reserved_and_parses_valid() {
        assert!(parse_hotkey("Ctrl+Shift+Esc").is_err());
        assert!(parse_hotkey("Ctrl+Alt+Del").is_err());
        assert!(parse_hotkey("Win+L").is_err());
        let ok = parse_hotkey("Ctrl+Alt+Shift+K").unwrap();
        assert_eq!(ok.vk, b'K' as u32);
        assert!(ok.modifiers & hotkey::MOD_NOREPEAT_FLAG != 0);
        let f12 = parse_hotkey("Ctrl+Alt+F12").unwrap();
        assert_eq!(f12.vk, 0x7B);
    }

    #[test]
    fn panic_controller_freeze_first_and_guard_denylist() {
        let proc_mock = Arc::new(MockProcessControl::new(9999));
        let iso_mock = Arc::new(MockIsolationBackend::default());
        let ctrl = PanicController::new(proc_mock.clone(), Some(iso_mock));

        let res = ctrl
            .kill_tree(&[
                ProcessKey::new(4, 100),
                ProcessKey::new(9999, 100),
                ProcessKey::new(4200, 200),
            ])
            .unwrap();
        assert_eq!(res.skipped_pids, vec![4, 9999]);
        assert_eq!(res.affected_pids, vec![4200]);
        assert_eq!(*proc_mock.calls.lock(), vec!["freeze_tree", "kill_tree"]);

        // Critical OS exe cannot be WFP-blocked
        assert!(ctrl
            .cut_exe_network(Path::new(r"C:\Windows\System32\lsass.exe"), &HashSet::new())
            .is_err());

        // Normal exe blocks and restores cleanly
        let (entry, _) = ctrl
            .cut_exe_network(Path::new(r"C:\Python312\python.exe"), &HashSet::new())
            .unwrap();
        assert_eq!(entry.filter_id_v4, 1);
        assert_eq!(ctrl.active_blocks().len(), 1);
        assert_eq!(ctrl.restore_all_networks().unwrap(), 1);
        assert!(ctrl.active_blocks().is_empty());
    }
}
