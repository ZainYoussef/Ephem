//! Crash-safe dynamic Windows Filtering Platform (WFP) outbound network isolation.
//! Uses `FWPM_SESSION_FLAG_DYNAMIC` so the kernel removes the sublayer and all filters
//! automatically on process exit, crash, or `taskkill /F`.
//!
//! NOTE: `ALE_APP_ID` rules apply **exe-wide** (not per-PID).

use agent_core::{IsolationBackend, WfpBlockEntry};
use std::path::Path;

#[cfg(windows)]
pub mod win {
    use super::*;
    use crate::guards::check_exe_block_allowed;
    use agent_core::{format_filetime_iso8601, now_filetime_100ns};
    use parking_lot::Mutex;
    use std::collections::HashMap;
    use std::ffi::c_void;
    use windows::core::{GUID, PWSTR};
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
        FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FwpmTransactionAbort0, FwpmTransactionBegin0,
        FwpmTransactionCommit0, FWP_ACTION_BLOCK, FWP_BYTE_BLOB, FWP_MATCH_EQUAL,
        FWPM_CONDITION_ALE_APP_ID, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
        FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_SESSION0,
        FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0,
    };
    use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

    // Deterministic sublayer UUID dedicated to Ephem v0.1.
    const EPHEM_SUBLAYER_GUID: GUID =
        GUID::from_u128(0xA7E5_1E72_4B01_4C9D_9F20_5A1E_0B01_2026);

    struct FwpBlobGuard(*mut FWP_BYTE_BLOB);

    impl Drop for FwpBlobGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Pointer returned by `FwpmGetAppIdFromFileName0` must be freed via `FwpmFreeMemory0`.
                unsafe {
                    FwpmFreeMemory0(&mut (self.0 as *mut c_void));
                }
            }
        }
    }

    pub struct WfpManager {
        engine: HANDLE,
        self_exe: Option<std::path::PathBuf>,
        blocks: Mutex<HashMap<String, WfpBlockEntry>>,
    }

    // SAFETY: WFP engine handle operations are synchronized via WFP transactions and `blocks` mutex.
    unsafe impl Send for WfpManager {}
    // SAFETY: WFP engine handle operations are synchronized via WFP transactions and `blocks` mutex.
    unsafe impl Sync for WfpManager {}

    impl WfpManager {
        pub fn open() -> Result<Self, String> {
            let mut name_utf16: Vec<u16> = "Ephem Dynamic Isolation\0".encode_utf16().collect();
            let session = FWPM_SESSION0 {
                flags: FWPM_SESSION_FLAG_DYNAMIC,
                displayData: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_DISPLAY_DATA0 {
                    name: PWSTR(name_utf16.as_mut_ptr()),
                    description: PWSTR::null(),
                },
                ..Default::default()
            };

            let mut engine = HANDLE::default();
            // SAFETY: Valid `FWPM_SESSION0` and output engine handle pointer.
            let err = unsafe {
                FwpmEngineOpen0(
                    None,
                    RPC_C_AUTHN_WINNT,
                    None,
                    Some(&session),
                    &mut engine,
                )
            };
            if err != 0 {
                return Err(format!("FwpmEngineOpen0 failed with code 0x{err:08x}"));
            }

            let mut sl_name: Vec<u16> = "Ephem Sublayer\0".encode_utf16().collect();
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: EPHEM_SUBLAYER_GUID,
                displayData: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_DISPLAY_DATA0 {
                    name: PWSTR(sl_name.as_mut_ptr()),
                    description: PWSTR::null(),
                },
                weight: 0x8000,
                ..Default::default()
            };
            // SAFETY: Valid active dynamic WFP engine handle and initialized sublayer struct.
            let sl_err = unsafe { FwpmSubLayerAdd0(engine, &sublayer, None) };
            if sl_err != 0 {
                // SAFETY: Clean up engine handle on sublayer registration failure.
                unsafe {
                    let _ = FwpmEngineClose0(engine);
                }
                return Err(format!("FwpmSubLayerAdd0 failed with code 0x{sl_err:08x}"));
            }

            let self_exe = std::env::current_exe().ok();
            Ok(Self {
                engine,
                self_exe,
                blocks: Mutex::new(HashMap::new()),
            })
        }

        fn add_block_filter(
            &self,
            layer_key: GUID,
            app_id_blob: *mut FWP_BYTE_BLOB,
            label: &str,
        ) -> Result<u64, String> {
            let mut name_utf16: Vec<u16> = format!("Ephem Block ({label})\0")
                .encode_utf16()
                .collect();
            let condition = FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_ALE_APP_ID,
                matchType: FWP_MATCH_EQUAL,
                conditionValue: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0 {
                    r#type: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_BYTE_BLOB_TYPE,
                    Anonymous: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_CONDITION_VALUE0_0 {
                        byteBlob: app_id_blob,
                    },
                },
            };

            let filter = FWPM_FILTER0 {
                displayData: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_DISPLAY_DATA0 {
                    name: PWSTR(name_utf16.as_mut_ptr()),
                    description: PWSTR::null(),
                },
                layerKey: layer_key,
                subLayerKey: EPHEM_SUBLAYER_GUID,
                numFilterConditions: 1,
                filterCondition: &condition as *const _ as *mut _,
                action: windows::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_ACTION0 {
                    r#type: FWP_ACTION_BLOCK,
                    ..Default::default()
                },
                ..Default::default()
            };

            let mut filter_id = 0u64;
            // SAFETY: Valid engine handle, filter descriptor, and output filter ID inside active transaction.
            let err = unsafe { FwpmFilterAdd0(self.engine, &filter, None, Some(&mut filter_id)) };
            if err != 0 {
                return Err(format!("FwpmFilterAdd0({label}) failed with code 0x{err:08x}"));
            }
            Ok(filter_id)
        }
    }

    impl IsolationBackend for WfpManager {
        fn block_exe(&self, exe_path: &Path) -> Result<WfpBlockEntry, String> {
            if !exe_path.exists() {
                return Err(format!("executable path does not exist: {}", exe_path.display()));
            }
            let canonical = std::fs::canonicalize(exe_path)
                .map_err(|e| format!("failed to canonicalize {}: {e}", exe_path.display()))?;
            let clean_str = canonical
                .to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_string();
            let clean_path = Path::new(&clean_str);
            check_exe_block_allowed(clean_path, self.self_exe.as_deref())?;

            let key = clean_str.to_lowercase();
            if let Some(existing) = self.blocks.lock().get(&key) {
                return Ok(existing.clone());
            }

            let mut wide_path: Vec<u16> = clean_str.encode_utf16().collect();
            wide_path.push(0);
            let mut app_id_blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
            // SAFETY: `wide_path` is NUL-terminated; returned blob is wrapped in `FwpBlobGuard`.
            let app_err = unsafe {
                FwpmGetAppIdFromFileName0(
                    windows::core::PCWSTR(wide_path.as_ptr()),
                    &mut app_id_blob,
                )
            };
            if app_err != 0 || app_id_blob.is_null() {
                return Err(format!(
                    "FwpmGetAppIdFromFileName0({clean_str}) failed with code 0x{app_err:08x}"
                ));
            }
            let _blob_guard = FwpBlobGuard(app_id_blob);

            // SAFETY: Begin transactional WFP filter insertion.
            let tx_err = unsafe { FwpmTransactionBegin0(self.engine, 0) };
            if tx_err != 0 {
                return Err(format!("FwpmTransactionBegin0 failed with code 0x{tx_err:08x}"));
            }

            let v4_res = self.add_block_filter(FWPM_LAYER_ALE_AUTH_CONNECT_V4, app_id_blob, "V4");
            let v6_res = v4_res.as_ref().ok().map(|_| {
                self.add_block_filter(FWPM_LAYER_ALE_AUTH_CONNECT_V6, app_id_blob, "V6")
            });

            match (v4_res, v6_res) {
                (Ok(id_v4), Some(Ok(id_v6))) => {
                    // SAFETY: Commit active WFP transaction.
                    let commit_err = unsafe { FwpmTransactionCommit0(self.engine) };
                    if commit_err != 0 {
                        // SAFETY: Abort transaction if commit failed.
                        unsafe {
                            let _ = FwpmTransactionAbort0(self.engine);
                        }
                        return Err(format!(
                            "FwpmTransactionCommit0 failed with code 0x{commit_err:08x}"
                        ));
                    }
                    let entry = WfpBlockEntry {
                        exe_path: clean_str,
                        filter_id_v4: id_v4,
                        filter_id_v6: id_v6,
                        added_at_utc: format_filetime_iso8601(now_filetime_100ns()),
                    };
                    self.blocks.lock().insert(key, entry.clone());
                    Ok(entry)
                }
                (Err(e), _) | (_, Some(Err(e))) => {
                    // SAFETY: Abort failed WFP transaction to leave no half-applied filters.
                    unsafe {
                        let _ = FwpmTransactionAbort0(self.engine);
                    }
                    Err(e)
                }
                (Ok(_), None) => {
                    // SAFETY: Unreachable since `v6_res` is `Some` when `v4_res` is `Ok`; abort defensively.
                    unsafe {
                        let _ = FwpmTransactionAbort0(self.engine);
                    }
                    Err("unexpected missing V6 WFP filter result".to_string())
                }
            }
        }

        fn unblock_exe(&self, exe_path: &Path) -> Result<bool, String> {
            const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
            // Canonicalize first to match symlinks/8.3 paths; fall back to stripped path if deleted/moved.
            let canon_key = std::fs::canonicalize(exe_path)
                .ok()
                .map(|p| {
                    p.to_string_lossy()
                        .trim_start_matches(r"\\?\")
                        .to_lowercase()
                });
            let fallback_key = exe_path
                .to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_lowercase();

            let (matched_key, entry) = {
                let guard = self.blocks.lock();
                if let Some(ref ck) = canon_key {
                    if let Some(e) = guard.get(ck) {
                        (ck.clone(), e.clone())
                    } else if let Some(e) = guard.get(&fallback_key) {
                        (fallback_key, e.clone())
                    } else {
                        return Ok(false);
                    }
                } else if let Some(e) = guard.get(&fallback_key) {
                    (fallback_key, e.clone())
                } else {
                    return Ok(false);
                }
            };

            // SAFETY: Deleting dynamic filters owned by this engine session inside a transaction.
            let (err_v4, err_v6, commit_err) = unsafe {
                let tx_err = FwpmTransactionBegin0(self.engine, 0);
                if tx_err != 0 {
                    return Err(format!("FwpmTransactionBegin0 failed with code 0x{tx_err:08x}"));
                }
                let e4 = FwpmFilterDeleteById0(self.engine, entry.filter_id_v4);
                let e6 = FwpmFilterDeleteById0(self.engine, entry.filter_id_v6);
                let ok4 = e4 == 0 || e4 == FWP_E_FILTER_NOT_FOUND;
                let ok6 = e6 == 0 || e6 == FWP_E_FILTER_NOT_FOUND;
                if ok4 && ok6 {
                    let c = FwpmTransactionCommit0(self.engine);
                    if c != 0 {
                        let _ = FwpmTransactionAbort0(self.engine);
                    }
                    (e4, e6, c)
                } else {
                    let _ = FwpmTransactionAbort0(self.engine);
                    (e4, e6, 0)
                }
            };
            let ok4 = err_v4 == 0 || err_v4 == FWP_E_FILTER_NOT_FOUND;
            let ok6 = err_v6 == 0 || err_v6 == FWP_E_FILTER_NOT_FOUND;
            if !ok4 || !ok6 {
                return Err(format!(
                    "FwpmFilterDeleteById0 failed (v4=0x{err_v4:08x}, v6=0x{err_v6:08x})"
                ));
            }
            if commit_err != 0 {
                return Err(format!(
                    "FwpmTransactionCommit0(unblock) failed with code 0x{commit_err:08x}"
                ));
            }
            self.blocks.lock().remove(&matched_key);
            Ok(true)
        }

        fn unblock_all(&self) -> Result<usize, String> {
            // One small transaction per executable so a single stubborn filter
            // never keeps every other executable isolated.
            let keys: Vec<String> = self.blocks.lock().keys().cloned().collect();
            let mut removed = 0usize;
            let mut errors = Vec::new();
            for key in keys {
                let path = self
                    .blocks
                    .lock()
                    .get(&key)
                    .map(|e| std::path::PathBuf::from(&e.exe_path));
                if let Some(p) = path {
                    match self.unblock_exe(&p) {
                        Ok(true) => removed += 1,
                        Ok(false) => {}
                        Err(e) => errors.push(format!("{}: {e}", p.display())),
                    }
                }
            }
            if errors.is_empty() {
                Ok(removed)
            } else {
                Err(format!(
                    "Restored {removed} block(s), {} failed: {}",
                    errors.len(),
                    errors.join("; ")
                ))
            }
        }

        fn active_blocks(&self) -> Vec<WfpBlockEntry> {
            self.blocks.lock().values().cloned().collect()
        }
    }

    impl Drop for WfpManager {
        fn drop(&mut self) {
            if !self.engine.is_invalid() && !self.engine.0.is_null() {
                // Closing the dynamic session engine handle automatically removes the sublayer and all filters.
                // SAFETY: Valid engine handle created by `FwpmEngineOpen0`.
                unsafe {
                    let _ = FwpmEngineClose0(self.engine);
                }
            }
        }
    }
}

#[cfg(not(windows))]
pub mod win {
    use super::*;

    pub struct WfpManager;

    impl WfpManager {
        pub fn open() -> Result<Self, String> {
            Err("Dynamic WFP requires Windows 10/11".into())
        }
    }

    impl IsolationBackend for WfpManager {
        fn block_exe(&self, _exe_path: &Path) -> Result<WfpBlockEntry, String> {
            Err("Dynamic WFP requires Windows 10/11".into())
        }
        fn unblock_exe(&self, _exe_path: &Path) -> Result<bool, String> {
            Ok(false)
        }
        fn unblock_all(&self) -> Result<usize, String> {
            Ok(0)
        }
        fn active_blocks(&self) -> Vec<WfpBlockEntry> {
            Vec::new()
        }
    }
}

