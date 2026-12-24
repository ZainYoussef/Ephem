//! Dynamic `GetProcAddress` loader for `NtSuspendProcess` and `NtResumeProcess` from `ntdll.dll`.

#[cfg(windows)]
use std::sync::OnceLock;
#[cfg(windows)]
use windows::core::{s, w};
#[cfg(windows)]
use windows::Win32::Foundation::HANDLE;
#[cfg(windows)]
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

#[cfg(windows)]
pub type NtSuspendResumeFn = unsafe extern "system" fn(process_handle: HANDLE) -> i32;

#[cfg(windows)]
pub fn nt_suspend_process() -> Option<NtSuspendResumeFn> {
    static FN: OnceLock<Option<NtSuspendResumeFn>> = OnceLock::new();
    *FN.get_or_init(|| {
        // SAFETY: Querying already-loaded system module `ntdll.dll`.
        let ntdll = unsafe { GetModuleHandleW(w!("ntdll.dll")) }.ok()?;
        // SAFETY: `NtSuspendProcess` is a well-known ntdll export.
        let addr = unsafe { GetProcAddress(ntdll, s!("NtSuspendProcess")) }?;
        // SAFETY: Signature matches `NTSTATUS NtSuspendProcess(HANDLE)`.
        let func: NtSuspendResumeFn = unsafe { std::mem::transmute(addr) };
        Some(func)
    })
}

#[cfg(windows)]
pub fn nt_resume_process() -> Option<NtSuspendResumeFn> {
    static FN: OnceLock<Option<NtSuspendResumeFn>> = OnceLock::new();
    *FN.get_or_init(|| {
        // SAFETY: Querying already-loaded system module `ntdll.dll`.
        let ntdll = unsafe { GetModuleHandleW(w!("ntdll.dll")) }.ok()?;
        // SAFETY: `NtResumeProcess` is a well-known ntdll export.
        let addr = unsafe { GetProcAddress(ntdll, s!("NtResumeProcess")) }?;
        // SAFETY: Signature matches `NTSTATUS NtResumeProcess(HANDLE)`.
        let func: NtSuspendResumeFn = unsafe { std::mem::transmute(addr) };
        Some(func)
    })
}

