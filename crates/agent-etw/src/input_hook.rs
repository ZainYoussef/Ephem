//! Opt-in dedicated-thread `WH_MOUSE_LL` synthetic/injected mouse-click detector.
//!
//! Disabled by default (`enable_mouse_hook = false`).
//! Zero allocations and zero `WindowFromPoint` calls occur inside `hook_proc`.

use crate::decoder::RawTelemetryEvent;
use crossbeam_channel::Sender;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

#[cfg(windows)]
mod win {
    use super::*;
    use agent_core::now_filetime_100ns;
    use std::sync::OnceLock;
    use windows::Win32::Foundation::{LPARAM, LRESULT, WPARAM};
    use windows::Win32::System::Threading::GetCurrentThreadId;
    use windows::Win32::UI::WindowsAndMessaging::{
        CallNextHookEx, DispatchMessageW, GetMessageW, PostThreadMessageW, SetWindowsHookExW,
        TranslateMessage, UnhookWindowsHookEx, HC_ACTION, HHOOK, LLMHF_INJECTED,
        LLMHF_LOWER_IL_INJECTED, MSG, MSLLHOOKSTRUCT, WH_MOUSE_LL, WM_LBUTTONDOWN, WM_MBUTTONDOWN,
        WM_QUIT, WM_RBUTTONDOWN, WM_XBUTTONDOWN,
    };

    struct HookShared {
        raw_tx: Sender<RawTelemetryEvent>,
        enabled: AtomicBool,
    }

    static HOOK_SHARED: OnceLock<arc_swap::ArcSwap<HookShared>> = OnceLock::new();

    unsafe extern "system" fn hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        if code == HC_ACTION as i32 {
            let msg = wparam.0 as u32;
            let button = match msg {
                WM_LBUTTONDOWN => Some("left"),
                WM_RBUTTONDOWN => Some("right"),
                WM_MBUTTONDOWN => Some("middle"),
                WM_XBUTTONDOWN => Some("xbutton"),
                _ => None,
            };
            if let Some(btn) = button {
                if let Some(swap) = HOOK_SHARED.get() {
                    let shared = swap.load();
                    if shared.enabled.load(Ordering::Relaxed) && lparam.0 != 0 {
                        // SAFETY: Windows guarantees `lparam` points to `MSLLHOOKSTRUCT` when `code == HC_ACTION`.
                        let info = unsafe { &*(lparam.0 as *const MSLLHOOKSTRUCT) };
                        let injected_mask = LLMHF_INJECTED | LLMHF_LOWER_IL_INJECTED;
                        if (info.flags & injected_mask) != 0 {
                            let _ = shared.raw_tx.try_send(RawTelemetryEvent::SyntheticInput {
                                x: info.pt.x,
                                y: info.pt.y,
                                button: btn.to_string(),
                                injected_flags: info.flags,
                                timestamp_100ns: now_filetime_100ns(),
                            });
                        }
                    }
                }
            }
        }
        // SAFETY: Always pass through to next hook in chain.
        unsafe { CallNextHookEx(HHOOK::default(), code, wparam, lparam) }
    }

    pub struct MouseHookHandle {
        thread_id: u32,
        shared: Arc<HookShared>,
        thread: Option<JoinHandle<()>>,
    }

    impl MouseHookHandle {
        pub fn start(raw_tx: Sender<RawTelemetryEvent>) -> Result<Self, String> {
            let shared = Arc::new(HookShared {
                raw_tx,
                enabled: AtomicBool::new(true),
            });
            let swap = HOOK_SHARED.get_or_init(|| arc_swap::ArcSwap::from(Arc::clone(&shared)));
            swap.store(Arc::clone(&shared));

            let (tid_tx, tid_rx) = crossbeam_channel::bounded::<Result<u32, String>>(1);
            let thread = std::thread::Builder::new()
                .name("ephem-mouse-hook".into())
                .spawn(move || {
                    // SAFETY: Querying calling thread ID.
                    let tid = unsafe { GetCurrentThreadId() };
                    // SAFETY: Installing low-level mouse hook with valid callback and null module handle.
                    let hook = match unsafe { SetWindowsHookExW(WH_MOUSE_LL, Some(hook_proc), None, 0) } {
                        Ok(h) => h,
                        Err(e) => {
                            let _ = tid_tx.send(Err(format!("SetWindowsHookExW failed: {e}")));
                            return;
                        }
                    };
                    let _ = tid_tx.send(Ok(tid));

                    let mut msg = MSG::default();
                    // SAFETY: Standard Win32 message pump required for `WH_MOUSE_LL`.
                    while unsafe { GetMessageW(&mut msg, None, 0, 0) }.as_bool() {
                        // SAFETY: Translating and dispatching message retrieved by `GetMessageW`.
                        unsafe {
                            let _ = TranslateMessage(&msg);
                            DispatchMessageW(&msg);
                        }
                    }
                    // SAFETY: Unhooking valid hook handle before thread exits.
                    unsafe {
                        let _ = UnhookWindowsHookEx(hook);
                    }
                })
                .map_err(|e| format!("failed to spawn mouse hook thread: {e}"))?;

            let thread_id = tid_rx
                .recv()
                .map_err(|_| "mouse hook thread exited unexpectedly".to_string())??;

            Ok(Self {
                thread_id,
                shared,
                thread: Some(thread),
            })
        }

        pub fn stop(&mut self) {
            self.shared.enabled.store(false, Ordering::Release);
            if self.thread_id != 0 {
                // SAFETY: Posting `WM_QUIT` to stop the dedicated hook message loop cleanly.
                unsafe {
                    let _ = PostThreadMessageW(self.thread_id, WM_QUIT, WPARAM(0), LPARAM(0));
                }
                self.thread_id = 0;
            }
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    impl Drop for MouseHookHandle {
        fn drop(&mut self) {
            self.stop();
        }
    }
}

#[cfg(windows)]
pub use win::MouseHookHandle;

#[cfg(not(windows))]
pub struct MouseHookHandle;

#[cfg(not(windows))]
impl MouseHookHandle {
    pub fn start(_raw_tx: Sender<RawTelemetryEvent>) -> Result<Self, String> {
        Err("Synthetic mouse hook requires Windows 10/11".into())
    }
    pub fn stop(&mut self) {}
}

