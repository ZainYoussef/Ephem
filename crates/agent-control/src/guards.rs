//! Unconditional safety guardrails preventing Ephem from targeting itself or critical OS processes.

pub use agent_core::{is_critical_os_exe, CRITICAL_OS_EXES};
use std::path::Path;

pub const SHARED_RUNTIME_EXES: &[&str] = &[
    "explorer.exe",
    "svchost.exe",
    "node.exe",
    "python.exe",
    "python3.exe",
    "powershell.exe",
    "pwsh.exe",
];

/// Returns `true` if the PID is unconditionally protected from suspend/kill/WFP-block.
pub fn is_protected_pid(pid: u32, self_pid: u32) -> bool {
    pid == 0 || pid == 4 || pid == self_pid
}

/// Returns `true` if blocking this executable exe-wide affects a shared runtime.
pub fn is_shared_runtime_exe(exe_name: &str) -> bool {
    let lower = exe_name.to_lowercase();
    SHARED_RUNTIME_EXES.iter().any(|&c| c == lower)
}

/// Validates that an executable path is safe to WFP-block (not self exe, not critical OS exe).
pub fn check_exe_block_allowed(exe_path: &Path, self_exe: Option<&Path>) -> Result<(), String> {
    let file_name = exe_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    if is_critical_os_exe(file_name) {
        return Err(format!(
            "refusing to block critical Windows executable '{file_name}'"
        ));
    }
    if let Some(me) = self_exe {
        let a = exe_path
            .to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_lowercase();
        let b = me
            .to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_lowercase();
        if a == b {
            return Err("refusing to block Ephem's own executable".into());
        }
    }
    Ok(())
}

/// Verifies `actual_start_100ns` strictly matches `expected_start_100ns`.
/// Rejects unknown (`0`) timestamps so unverified processes can never bypass PID-reuse protection.
pub fn verify_start_time(expected_start_100ns: u64, actual_start_100ns: u64) -> bool {
    expected_start_100ns > 0
        && actual_start_100ns > 0
        && expected_start_100ns == actual_start_100ns
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_exe_block_allowed_strips_extended_prefix_on_both() {
        let a = Path::new(r"\\?\C:\Program Files\Ephem\ephem.exe");
        let b = Path::new(r"C:\Program Files\Ephem\ephem.exe");
        assert!(check_exe_block_allowed(a, Some(b)).is_err());
        assert!(check_exe_block_allowed(b, Some(a)).is_err());
    }

    #[test]
    fn verify_start_time_rejects_zero() {
        assert!(!verify_start_time(0, 12345));
        assert!(!verify_start_time(12345, 0));
        assert!(!verify_start_time(0, 0));
        assert!(verify_start_time(12345, 12345));
        assert!(!verify_start_time(12345, 12346));
    }
}

