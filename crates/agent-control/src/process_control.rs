//! Freeze-first process-tree convergence loop with mandatory `start_time_100ns` verification,
//! live handle executable-identity guardrail, `NtSuspendProcess`/`NtResumeProcess` + checked
//! thread fallback, and bottom-up termination.

use agent_core::{ControlResult, ProcessControlBackend, ProcessKey};

#[cfg(windows)]
pub struct WinProcessControl {
    self_pid: u32,
    self_exe_lower: Option<String>,
    /// Exact `ProcessKey`s successfully suspended by Ephem itself, keyed by PID.
    /// Guarantees `resume_tree` never decrements another tool's suspend count and retains
    /// failed entries for safe retry.
    suspended_by_ephem: parking_lot::Mutex<std::collections::HashMap<u32, ProcessKey>>,
}

#[cfg(windows)]
impl WinProcessControl {
    pub fn new(self_pid: u32) -> Self {
        let self_exe_lower = std::env::current_exe().ok().map(|p| {
            p.to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_lowercase()
        });
        Self {
            self_pid,
            self_exe_lower,
            suspended_by_ephem: parking_lot::Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn collect_and_freeze(
        &self,
        roots: &[ProcessKey],
        result: &mut ControlResult,
    ) -> Vec<(u16, ProcessKey)> {
        use crate::guards::is_protected_pid;
        use std::collections::{HashMap, HashSet};

        let mut working: HashMap<u32, (u16, ProcessKey)> = HashMap::new();
        let mut frozen: HashSet<u32> = HashSet::new();

        for root in roots {
            if is_protected_pid(root.pid, self.self_pid) || root.start_time_100ns == 0 {
                result.skipped_pids.push(root.pid);
                continue;
            }
            working.entry(root.pid).or_insert((0, *root));
        }

        // Freeze-first convergence loop (up to 6 passes, stopping early when 0 new children appear).
        for _pass in 0..6 {
            let to_freeze: Vec<ProcessKey> = working
                .values()
                .filter(|(_, k)| !frozen.contains(&k.pid))
                .map(|(_, k)| *k)
                .collect();

            for key in to_freeze {
                match suspend_single_verified(key, self.self_pid, self.self_exe_lower.as_deref()) {
                    Ok(true) => {
                        frozen.insert(key.pid);
                        self.suspended_by_ephem.lock().insert(key.pid, key);
                        result.affected_pids.push(key.pid);
                    }
                    Ok(false) => {
                        // PID reused, unverified, protected, or already exited: remove from `working`
                        // so we never adopt children of a recycled PID on the next snapshot pass.
                        working.remove(&key.pid);
                        result.skipped_pids.push(key.pid);
                    }
                    Err(e) => {
                        result.failed_pids.push((key.pid, e));
                        frozen.insert(key.pid);
                    }
                }
            }

            // Re-scan snapshot for living children of any PID in `working`
            let mut added = 0usize;
            for (child_pid, parent_pid, child_start, exe_name) in snapshot_processes() {
                if working.contains_key(&child_pid) {
                    continue;
                }
                if is_protected_pid(child_pid, self.self_pid)
                    || crate::guards::is_critical_os_exe(&exe_name)
                {
                    continue;
                }
                if let Some(&(parent_depth, parent_key)) = working.get(&parent_pid) {
                    if parent_key.start_time_100ns > 0
                        && child_start > 0
                        && child_start >= parent_key.start_time_100ns
                    {
                        working.insert(
                            child_pid,
                            (
                                parent_depth.saturating_add(1),
                                ProcessKey::new(child_pid, child_start),
                            ),
                        );
                        added += 1;
                    }
                }
            }

            if added == 0 {
                break;
            }
        }

        working.into_values().collect()
    }
}

#[cfg(windows)]
impl ProcessControlBackend for WinProcessControl {
    fn freeze_tree(&self, roots: &[ProcessKey]) -> Result<ControlResult, String> {
        let mut result = ControlResult::default();
        let _ = self.collect_and_freeze(roots, &mut result);
        Ok(result)
    }

    fn resume_tree(&self, roots: &[ProcessKey]) -> Result<ControlResult, String> {
        use crate::guards::is_protected_pid;
        let mut result = ControlResult::default();
        let root_pids: std::collections::HashSet<u32> = roots.iter().map(|r| r.pid).collect();

        // ONLY resume processes that Ephem itself actually suspended!
        let to_resume: Vec<ProcessKey> = {
            let guard = self.suspended_by_ephem.lock();
            guard
                .values()
                .filter(|k| root_pids.contains(&k.pid))
                .copied()
                .collect()
        };

        for key in to_resume {
            if is_protected_pid(key.pid, self.self_pid) {
                result.skipped_pids.push(key.pid);
                continue;
            }
            match resume_single_verified(key, self.self_pid, self.self_exe_lower.as_deref()) {
                Ok(true) => {
                    self.suspended_by_ephem.lock().remove(&key.pid);
                    result.affected_pids.push(key.pid);
                }
                Ok(false) => {
                    // Already exited or PID reused: prune stale record.
                    self.suspended_by_ephem.lock().remove(&key.pid);
                    result.skipped_pids.push(key.pid);
                }
                Err(e) => {
                    // Retain failed record so user can retry resuming safely.
                    result.failed_pids.push((key.pid, e));
                }
            }
        }
        Ok(result)
    }

    fn kill_tree(&self, roots: &[ProcessKey]) -> Result<ControlResult, String> {
        let mut result = ControlResult::default();
        let mut tree = self.collect_and_freeze(roots, &mut result);
        // Bottom-up kill: deepest depth first, root last.
        tree.sort_by(|a, b| b.0.cmp(&a.0));
        result.affected_pids.clear();

        for (_, key) in tree {
            match terminate_single_verified(key, self.self_pid, self.self_exe_lower.as_deref()) {
                Ok(true) => {
                    self.suspended_by_ephem.lock().remove(&key.pid);
                    result.affected_pids.push(key.pid);
                }
                Ok(false) => {
                    self.suspended_by_ephem.lock().remove(&key.pid);
                    if !result.skipped_pids.contains(&key.pid) {
                        result.skipped_pids.push(key.pid);
                    }
                }
                Err(e) => {
                    if !result.failed_pids.iter().any(|(p, _)| *p == key.pid) {
                        result.failed_pids.push((key.pid, e));
                    }
                }
            }
        }
        Ok(result)
    }
}

#[cfg(windows)]
fn query_exe_path_from_handle(handle: windows::Win32::Foundation::HANDLE) -> Option<String> {
    use windows::core::PWSTR;
    use windows::Win32::System::Threading::{QueryFullProcessImageNameW, PROCESS_NAME_WIN32};
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    // SAFETY: Querying Win32 image path on an open valid process handle.
    if unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
    }
    .is_ok()
        && len > 0
    {
        Some(String::from_utf16_lossy(&buf[..len as usize]))
    } else {
        None
    }
}

#[cfg(windows)]
fn open_verified_handle(
    key: ProcessKey,
    access: windows::Win32::System::Threading::PROCESS_ACCESS_RIGHTS,
    self_pid: u32,
    self_exe_lower: Option<&str>,
) -> Result<Option<windows::Win32::Foundation::HANDLE>, String> {
    use crate::guards::{is_critical_os_exe, is_protected_pid, verify_start_time};
    use windows::Win32::Foundation::{CloseHandle, FILETIME};
    use windows::Win32::System::Threading::{GetProcessTimes, OpenProcess};

    if is_protected_pid(key.pid, self_pid) || key.start_time_100ns == 0 {
        return Ok(None);
    }

    // SAFETY: Opening process handle with caller-requested rights.
    let handle = unsafe { OpenProcess(access, false, key.pid) }
        .map_err(|e| format!("OpenProcess({}) failed: {e}", key.pid))?;

    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: Valid handle and output FILETIME pointers.
    let ok = unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) }
        .is_ok();
    if !ok {
        // SAFETY: Closing valid handle.
        unsafe {
            let _ = CloseHandle(handle);
        }
        return Err(format!("GetProcessTimes({}) failed", key.pid));
    }
    let actual_start = ((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64);
    if !verify_start_time(key.start_time_100ns, actual_start) {
        // PID reused or unverified! Abort unconditionally.
        // SAFETY: Closing valid handle.
        unsafe {
            let _ = CloseHandle(handle);
        }
        return Ok(None);
    }

    // Final control-boundary check: verify actual executable identity on the live handle.
    if let Some(exe_path) = query_exe_path_from_handle(handle) {
        let exe_lower = exe_path.trim_start_matches(r"\\?\").to_lowercase();
        let exe_name = exe_lower.rsplit(['\\', '/']).next().unwrap_or(&exe_lower);
        let is_self_exe = self_exe_lower.is_some_and(|me| me == exe_lower);
        if is_critical_os_exe(exe_name) || is_self_exe {
            // SAFETY: Closing valid handle before aborting control operation on protected exe.
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Ok(None);
        }
    }
    Ok(Some(handle))
}

#[cfg(windows)]
fn suspend_single_verified(
    key: ProcessKey,
    self_pid: u32,
    self_exe_lower: Option<&str>,
) -> Result<bool, String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME,
    };

    let Some(handle) = open_verified_handle(
        key,
        PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
        self_pid,
        self_exe_lower,
    )?
    else {
        return Ok(false);
    };

    let status = if let Some(nt_suspend) = crate::ntdll::nt_suspend_process() {
        // SAFETY: Valid verified process handle with `PROCESS_SUSPEND_RESUME`.
        let st = unsafe { nt_suspend(handle) };
        if st >= 0 {
            Ok(true)
        } else {
            Err(format!("NtSuspendProcess({}) NTSTATUS=0x{st:08x}", key.pid))
        }
    } else {
        suspend_or_resume_threads_fallback(key.pid, true)
    };

    // SAFETY: Closing valid handle.
    unsafe {
        let _ = CloseHandle(handle);
    }
    status
}

#[cfg(windows)]
fn resume_single_verified(
    key: ProcessKey,
    self_pid: u32,
    self_exe_lower: Option<&str>,
) -> Result<bool, String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME,
    };

    let Some(handle) = open_verified_handle(
        key,
        PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
        self_pid,
        self_exe_lower,
    )?
    else {
        return Ok(false);
    };

    let status = if let Some(nt_resume) = crate::ntdll::nt_resume_process() {
        // SAFETY: Valid verified process handle with `PROCESS_SUSPEND_RESUME`.
        let st = unsafe { nt_resume(handle) };
        if st >= 0 {
            Ok(true)
        } else {
            Err(format!("NtResumeProcess({}) NTSTATUS=0x{st:08x}", key.pid))
        }
    } else {
        suspend_or_resume_threads_fallback(key.pid, false)
    };

    // SAFETY: Closing valid handle.
    unsafe {
        let _ = CloseHandle(handle);
    }
    status
}

#[cfg(windows)]
fn terminate_single_verified(
    key: ProcessKey,
    self_pid: u32,
    self_exe_lower: Option<&str>,
) -> Result<bool, String> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        TerminateProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };

    let Some(handle) = open_verified_handle(
        key,
        PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
        self_pid,
        self_exe_lower,
    )?
    else {
        return Ok(false);
    };

    // SAFETY: Valid verified handle with `PROCESS_TERMINATE`.
    let res = unsafe { TerminateProcess(handle, 1) }
        .map(|_| true)
        .map_err(|e| format!("TerminateProcess({}) failed: {e}", key.pid));
    if res.is_ok() {
        // Brief bounded wait (100ms per process) so handles clean up cleanly.
        // SAFETY: Valid handle.
        unsafe {
            let _ = WaitForSingleObject(handle, 100);
        }
    }
    // SAFETY: Closing valid handle.
    unsafe {
        let _ = CloseHandle(handle);
    }
    res
}

#[cfg(windows)]
fn suspend_or_resume_threads_fallback(pid: u32, suspend: bool) -> Result<bool, String> {
    use std::mem::size_of;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows::Win32::System::Threading::{
        OpenThread, ResumeThread, SuspendThread, THREAD_SUSPEND_RESUME,
    };

    // SAFETY: Taking thread snapshot.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }
        .map_err(|e| format!("CreateToolhelp32Snapshot(THREAD) failed: {e}"))?;
    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    // SAFETY: Valid snapshot handle and initialized `dwSize`.
    let mut ok = unsafe { Thread32First(snap, &mut entry) }.is_ok();
    while ok {
        if entry.th32OwnerProcessID == pid {
            // SAFETY: Opening thread with `THREAD_SUSPEND_RESUME`.
            match unsafe { OpenThread(THREAD_SUSPEND_RESUME, false, entry.th32ThreadID) } {
                Ok(th) => {
                    // SAFETY: Valid thread handle.
                    let prev_count = unsafe {
                        let c = if suspend {
                            SuspendThread(th)
                        } else {
                            ResumeThread(th)
                        };
                        let _ = CloseHandle(th);
                        c
                    };
                    if prev_count == u32::MAX {
                        failed += 1;
                    } else {
                        succeeded += 1;
                    }
                }
                Err(_) => failed += 1,
            }
        }
        // SAFETY: Advancing iteration with valid snapshot handle.
        ok = unsafe { Thread32Next(snap, &mut entry) }.is_ok();
    }
    // SAFETY: Closing valid snapshot handle.
    unsafe {
        let _ = CloseHandle(snap);
    }
    if succeeded == 0 && failed > 0 {
        Err(format!(
            "thread fallback {} failed for all {failed} thread(s) of PID {pid}",
            if suspend { "suspend" } else { "resume" }
        ))
    } else if succeeded == 0 {
        Ok(false)
    } else {
        Ok(true)
    }
}

#[cfg(windows)]
fn snapshot_processes() -> Vec<(u32, u32, u64, String)> {
    use std::mem::size_of;
    use windows::Win32::Foundation::{CloseHandle, FILETIME};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut out = Vec::new();
    // SAFETY: Taking process snapshot.
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return out;
    };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: Valid snapshot handle and initialized `dwSize`.
    let mut ok = unsafe { Process32FirstW(snap, &mut entry) }.is_ok();
    while ok {
        let pid = entry.th32ProcessID;
        let ppid = entry.th32ParentProcessID;
        let end = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let exe_name = String::from_utf16_lossy(&entry.szExeFile[..end]);
        let mut start = 0u64;
        // SAFETY: Minimal query right.
        if let Ok(h) = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
            let mut c = FILETIME::default();
            let mut e = FILETIME::default();
            let mut k = FILETIME::default();
            let mut u = FILETIME::default();
            // SAFETY: Valid handle and output pointers.
            if unsafe { GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) }.is_ok() {
                start = ((c.dwHighDateTime as u64) << 32) | (c.dwLowDateTime as u64);
            }
            // SAFETY: Closing valid handle.
            unsafe {
                let _ = CloseHandle(h);
            }
        }
        out.push((pid, ppid, start, exe_name));
        // SAFETY: Advancing iteration.
        ok = unsafe { Process32NextW(snap, &mut entry) }.is_ok();
    }
    // SAFETY: Closing valid snapshot handle.
    unsafe {
        let _ = CloseHandle(snap);
    }
    out
}

#[cfg(not(windows))]
pub struct WinProcessControl;

#[cfg(not(windows))]
impl WinProcessControl {
    pub fn new(_self_pid: u32) -> Self {
        Self
    }
}

#[cfg(not(windows))]
impl ProcessControlBackend for WinProcessControl {
    fn freeze_tree(&self, _roots: &[ProcessKey]) -> Result<ControlResult, String> {
        Err("WinProcessControl requires Windows".into())
    }
    fn resume_tree(&self, _roots: &[ProcessKey]) -> Result<ControlResult, String> {
        Err("WinProcessControl requires Windows".into())
    }
    fn kill_tree(&self, _roots: &[ProcessKey]) -> Result<ControlResult, String> {
        Err("WinProcessControl requires Windows".into())
    }
}
