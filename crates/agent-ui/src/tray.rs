//! Pure Win32 hidden message-pump window managing `Shell_NotifyIconW`,
//! popup context menu, balloon alerts, `RegisterHotKey`, and `WM_QUERYENDSESSION`.

#[cfg(windows)]
pub mod win {
    use crate::app_state::{AppSharedState, UiCommand};
    use crate::icon::{create_status_icon, TrayIconState};
    use agent_control::hotkey::parse_hotkey;
    use agent_control::hotkey::win::{register_panic_hotkey, unregister_panic_hotkey, PANIC_HOTKEY_ID};
    use agent_control::ShutdownCoordinator;
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, OnceLock};
    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_ERROR, NIIF_INFO,
        NIIF_WARNING, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu,
        DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, KillTimer, MessageBoxW,
        PostQuitMessage, RegisterClassW, SetForegroundWindow, SetMenuDefaultItem, SetTimer,
        TrackPopupMenu, TranslateMessage, HICON, IDCANCEL, IDNO, IDYES, MB_ICONWARNING,
        MB_SETFOREGROUND, MB_YESNOCANCEL, MF_CHECKED, MF_GRAYED, MF_SEPARATOR, MF_STRING,
        MF_UNCHECKED, MSG, TPM_BOTTOMALIGN, TPM_LEFTALIGN, WM_APP, WM_COMMAND, WM_DESTROY,
        WM_ENDSESSION, WM_HOTKEY, WM_LBUTTONUP, WM_QUERYENDSESSION, WM_RBUTTONUP, WM_TIMER,
        WNDCLASSW,
    };

    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    const WM_RELOAD_HOTKEY: u32 = WM_APP + 2;
    const TRAY_ICON_ID: u32 = 1;
    const STATUS_TIMER_ID: usize = 1;
    #[derive(Clone, Copy, Debug)]
    pub enum BalloonLevel {
        Info,
        Warning,
        Error,
    }

    static TRAY_HWND: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    static PENDING_BALLOONS: std::sync::Mutex<std::collections::VecDeque<(String, String, BalloonLevel)>> =
        std::sync::Mutex::new(std::collections::VecDeque::new());

    /// Queues a tray balloon notification from any thread (drained on tray timer).
    pub fn queue_balloon_level(
        title: impl Into<String>,
        body: impl Into<String>,
        level: BalloonLevel,
    ) {
        if let Ok(mut g) = PENDING_BALLOONS.lock() {
            while g.len() >= 4 {
                g.pop_front();
            }
            g.push_back((title.into(), body.into(), level));
        }
    }

    /// Queues an informational/warning tray balloon notification from any thread.
    #[allow(dead_code)]
    pub fn queue_balloon(title: impl Into<String>, body: impl Into<String>) {
        queue_balloon_level(title, body, BalloonLevel::Warning);
    }

    /// Requests global panic hotkey re-registration after `rules.toml` save/reload.
    pub fn request_hotkey_reload() {
        let raw = TRAY_HWND.load(Ordering::Acquire);
        if raw != 0 {
            // SAFETY: Posting custom message to live hidden tray window handle.
            unsafe {
                let _ = windows::Win32::UI::WindowsAndMessaging::PostMessageW(
                    HWND(raw as *mut std::ffi::c_void),
                    WM_RELOAD_HOTKEY,
                    WPARAM(0),
                    LPARAM(0),
                );
            }
        }
    }

    const CMD_OPEN_TIMELINE: usize = 1001;
    const CMD_FREEZE_ALL: usize = 1002;
    const CMD_KILL_ALL: usize = 1003;
    const CMD_RESTORE_ALL: usize = 1004;
    const CMD_TOGGLE_PAUSE: usize = 1005;
    const CMD_TOGGLE_MOUSE_HOOK: usize = 1006;
    const CMD_RELOAD_RULES: usize = 1007;
    const CMD_EXPORT_JSONL: usize = 1008;
    const CMD_SELF_TEST: usize = 1009;
    const CMD_EXIT: usize = 1010;
    const CMD_RESUME_ALL: usize = 1011;

    struct TrayContext {
        state: Arc<AppSharedState>,
        shutdown: Arc<ShutdownCoordinator>,
        last_visual: std::sync::Mutex<(Option<TrayIconState>, usize, usize, usize)>,
        current_hicon: std::sync::Mutex<Option<isize>>,
    }

    static TRAY_CTX: OnceLock<TrayContext> = OnceLock::new();

    fn compute_tray_state(state: &AppSharedState) -> (TrayIconState, usize, usize, usize) {
        let (active_count, frozen_count) = {
            let tr = state.tracker.lock();
            (tr.active_session_ids().len(), tr.frozen_session_ids().len())
        };
        let cut_count = state.active_wfp_blocks.lock().len();
        let icon_state = if state.is_paused() {
            TrayIconState::Paused
        } else if frozen_count > 0 || cut_count > 0 {
            TrayIconState::AlertOrCut
        } else if active_count > 0 {
            TrayIconState::Active
        } else {
            TrayIconState::Idle
        };
        (icon_state, active_count, frozen_count, cut_count)
    }

    fn refresh_tray_icon(hwnd: HWND, add: bool) {
        let Some(ctx) = TRAY_CTX.get() else {
            return;
        };
        let (icon_state, active_count, frozen_count, cut_count) = compute_tray_state(&ctx.state);
        if !add {
            let last = ctx.last_visual.lock().ok().map(|g| *g);
            if last == Some((Some(icon_state), active_count, frozen_count, cut_count)) {
                return;
            }
        }
        let icon = create_status_icon(icon_state);
        let tip = icon_state.tooltip(active_count, frozen_count, cut_count);
        add_or_modify_icon(hwnd, icon, &tip, add);
        if let Some(new_hicon) = icon {
            if let Ok(mut guard) = ctx.current_hicon.lock() {
                if let Some(old_raw) = guard.replace(new_hicon.0 as isize) {
                    // SAFETY: Destroying superseded icon handle after `Shell_NotifyIconW` copied/replaced it.
                    unsafe {
                        let _ = DestroyIcon(HICON(old_raw as *mut std::ffi::c_void));
                    }
                }
            }
        }
        if let Ok(mut last) = ctx.last_visual.lock() {
            *last = (Some(icon_state), active_count, frozen_count, cut_count);
        }
    }

    fn copy_wide_fixed(dst: &mut [u16], text: &str) {
        dst.fill(0);
        for (i, unit) in text.encode_utf16().take(dst.len().saturating_sub(1)).enumerate() {
            dst[i] = unit;
        }
    }

    fn add_or_modify_icon(hwnd: HWND, icon: Option<HICON>, tip: &str, add: bool) {
        let mut nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: TRAY_ICON_ID,
            uFlags: NIF_MESSAGE | NIF_TIP | if icon.is_some() { NIF_ICON } else { NIF_MESSAGE },
            uCallbackMessage: WM_TRAY_CALLBACK,
            hIcon: icon.unwrap_or_default(),
            ..Default::default()
        };
        copy_wide_fixed(&mut nid.szTip, tip);
        // SAFETY: Valid initialized `NOTIFYICONDATAW` bound to message-pump `hwnd`.
        unsafe {
            let _ = Shell_NotifyIconW(if add { NIM_ADD } else { NIM_MODIFY }, &nid);
        }
    }

    pub fn show_balloon(hwnd: HWND, title: &str, body: &str) {
        show_balloon_level(hwnd, title, body, BalloonLevel::Info);
    }

    pub fn show_balloon_level(hwnd: HWND, title: &str, body: &str, level: BalloonLevel) {
        let info_flags = match level {
            BalloonLevel::Info => NIIF_INFO,
            BalloonLevel::Warning => NIIF_WARNING,
            BalloonLevel::Error => NIIF_ERROR,
        };
        let mut nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: TRAY_ICON_ID,
            uFlags: NIF_INFO,
            dwInfoFlags: info_flags,
            ..Default::default()
        };
        copy_wide_fixed(&mut nid.szInfoTitle, title);
        copy_wide_fixed(&mut nid.szInfo, body);
        // SAFETY: Valid `NOTIFYICONDATAW` for balloon notification.
        unsafe {
            let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TRAY_CALLBACK => {
                let mouse_msg = lparam.0 as u32;
                if mouse_msg == WM_LBUTTONUP {
                    if let Some(ctx) = TRAY_CTX.get() {
                        if let Err(e) = ctx.state.send_cmd(UiCommand::OpenTimeline) {
                            ctx.state.set_banner(e, true);
                        }
                    }
                } else if mouse_msg == WM_RBUTTONUP {
                    show_context_menu(hwnd);
                }
                LRESULT(0)
            }
            WM_COMMAND => {
                let id = (wparam.0 & 0xFFFF) as usize;
                if let Some(ctx) = TRAY_CTX.get() {
                    let cmd_res = match id {
                        CMD_OPEN_TIMELINE => Some(ctx.state.send_cmd(UiCommand::OpenTimeline)),
                        CMD_FREEZE_ALL => Some(ctx.state.send_cmd(UiCommand::FreezeAll)),
                        CMD_RESUME_ALL => Some(ctx.state.send_cmd(UiCommand::ResumeAll)),
                        CMD_KILL_ALL => Some(ctx.state.send_cmd(UiCommand::KillAll)),
                        CMD_RESTORE_ALL => Some(ctx.state.send_cmd(UiCommand::RestoreAllNetworks)),
                        CMD_TOGGLE_PAUSE => Some(ctx.state.send_cmd(UiCommand::TogglePause)),
                        CMD_TOGGLE_MOUSE_HOOK => Some(ctx.state.send_cmd(UiCommand::ToggleMouseHook)),
                        CMD_RELOAD_RULES => Some(ctx.state.send_cmd(UiCommand::ReloadRules)),
                        CMD_EXPORT_JSONL => rfd::FileDialog::new()
                            .set_file_name("ephem-session.jsonl")
                            .add_filter("JSONL", &["jsonl"])
                            .save_file()
                            .map(|p| ctx.state.send_cmd(UiCommand::ExportJsonl(p))),
                        CMD_SELF_TEST => Some(ctx.state.send_cmd(UiCommand::LaunchSelfTest)),
                        CMD_EXIT => {
                            let frozen_count = ctx.state.tracker.lock().frozen_session_ids().len();
                            if frozen_count > 0 {
                                let text: Vec<u16> = format!(
                                    "{frozen_count} agent session(s) are currently frozen.\n\n\
                                     If you exit without resuming, a restarted Ephem will NOT remember which PIDs it froze—you would need to resume them manually (e.g., via Resource Monitor or System Informer) or kill them in Task Manager.\n\n\
                                     Yes = Resume all and exit\n\
                                     No = Exit leaving them frozen\n\
                                     Cancel = Stay open\0"
                                )
                                .encode_utf16()
                                .collect();
                                // SAFETY: Valid UTF-16 message box parented to tray window.
                                let choice = unsafe {
                                    MessageBoxW(
                                        hwnd,
                                        PCWSTR(text.as_ptr()),
                                        w!("Ephem — Frozen Agent(s)"),
                                        MB_YESNOCANCEL | MB_ICONWARNING | MB_SETFOREGROUND,
                                    )
                                };
                                if choice == IDCANCEL {
                                    None
                                } else if choice == IDYES {
                                    let res = ctx.state.send_cmd(UiCommand::ResumeAllAndExit);
                                    // SAFETY: Closing tray window terminates message pump.
                                    unsafe {
                                        let _ = DestroyWindow(hwnd);
                                    }
                                    Some(res)
                                } else if choice == IDNO {
                                    let res = ctx.state.send_cmd(UiCommand::Exit);
                                    ctx.shutdown.shutdown_once();
                                    // SAFETY: Closing tray window terminates message pump.
                                    unsafe {
                                        let _ = DestroyWindow(hwnd);
                                    }
                                    Some(res)
                                } else {
                                    None
                                }
                            } else {
                                let res = ctx.state.send_cmd(UiCommand::Exit);
                                ctx.shutdown.shutdown_once();
                                // SAFETY: Closing tray window terminates message pump.
                                unsafe {
                                    let _ = DestroyWindow(hwnd);
                                }
                                Some(res)
                            }
                        }
                        _ => None,
                    };
                    if let Some(Err(e)) = cmd_res {
                        ctx.state.set_banner(e.clone(), true);
                        show_balloon(hwnd, "Ephem Command Error", &e);
                    }
                }
                LRESULT(0)
            }
            WM_HOTKEY => {
                if wparam.0 as i32 == PANIC_HOTKEY_ID {
                    if let Some(ctx) = TRAY_CTX.get() {
                        let action = ctx.state.config.lock().general.panic_action;
                        match action {
                            agent_core::PanicAction::KillAll => {
                                if let Err(e) = ctx.state.send_cmd(UiCommand::KillAll) {
                                    ctx.state.set_banner(e.clone(), true);
                                    show_balloon(hwnd, "Ephem Panic Switch Error", &e);
                                } else {
                                    show_balloon(
                                        hwnd,
                                        "Ephem Panic Switch",
                                        "Kill All triggered via global hotkey.",
                                    );
                                }
                            }
                            agent_core::PanicAction::FreezeAll => {
                                if let Err(e) = ctx.state.send_cmd(UiCommand::FreezeAll) {
                                    ctx.state.set_banner(e.clone(), true);
                                    show_balloon(hwnd, "Ephem Panic Switch Error", &e);
                                } else {
                                    show_balloon(
                                        hwnd,
                                        "Ephem Panic Switch",
                                        "Freeze All triggered via global hotkey.",
                                    );
                                }
                            }
                        }
                    }
                }
                LRESULT(0)
            }
            WM_RELOAD_HOTKEY => {
                if let Some(ctx) = TRAY_CTX.get() {
                    unregister_panic_hotkey(hwnd);
                    let hotkey_spec = ctx.state.config.lock().general.panic_hotkey.clone();
                    match parse_hotkey(&hotkey_spec) {
                        Ok(parsed) => match register_panic_hotkey(hwnd, parsed) {
                            Ok(()) => {
                                ctx.state.hotkey_registered.store(true, Ordering::Release);
                            }
                            Err(e) => {
                                ctx.state.hotkey_registered.store(false, Ordering::Release);
                                ctx.state.set_banner(e.clone(), true);
                                show_balloon(hwnd, "Ephem Hotkey Warning", &e);
                            }
                        },
                        Err(e) => {
                            ctx.state.hotkey_registered.store(false, Ordering::Release);
                            ctx.state.set_banner(e, true);
                        }
                    }
                }
                LRESULT(0)
            }
            WM_TIMER => {
                if wparam.0 == STATUS_TIMER_ID {
                    refresh_tray_icon(hwnd, false);
                    if let Ok(mut g) = PENDING_BALLOONS.lock() {
                        if let Some((title, body, level)) = g.pop_front() {
                            show_balloon_level(hwnd, &title, &body, level);
                        }
                    }
                }
                LRESULT(0)
            }
            WM_QUERYENDSESSION => LRESULT(1),
            WM_ENDSESSION => {
                if wparam.0 != 0 {
                    if let Some(ctx) = TRAY_CTX.get() {
                        ctx.shutdown.shutdown_once();
                    }
                }
                LRESULT(0)
            }
            WM_DESTROY => {
                // SAFETY: Canceling tray status polling timer.
                unsafe {
                    let _ = KillTimer(hwnd, STATUS_TIMER_ID);
                }
                TRAY_HWND.store(0, Ordering::Release);
                unregister_panic_hotkey(hwnd);
                if let Some(ctx) = TRAY_CTX.get() {
                    if let Ok(mut guard) = ctx.current_hicon.lock() {
                        if let Some(raw) = guard.take() {
                            // SAFETY: Releasing active tray HICON on shutdown.
                            unsafe {
                                let _ = DestroyIcon(HICON(raw as *mut std::ffi::c_void));
                            }
                        }
                    }
                }
                let nid = NOTIFYICONDATAW {
                    cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                    hWnd: hwnd,
                    uID: TRAY_ICON_ID,
                    ..Default::default()
                };
                // SAFETY: Removing tray icon cleanly.
                unsafe {
                    let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
                    PostQuitMessage(0);
                }
                LRESULT(0)
            }
            // SAFETY: Default Win32 window procedure for unhandled messages.
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    fn escape_win32_mnemonic(text: &str) -> String {
        text.replace('&', "&&")
    }

    fn show_context_menu(hwnd: HWND) {
        let Some(ctx) = TRAY_CTX.get() else {
            return;
        };
        let (active_count, frozen_count) = {
            let tr = ctx.state.tracker.lock();
            (tr.active_session_ids().len(), tr.frozen_session_ids().len())
        };
        let paused = ctx.state.is_paused();
        let hook_on = ctx.state.mouse_hook_enabled.load(Ordering::Relaxed);
        let hotkey_str = escape_win32_mnemonic(&ctx.state.config.lock().general.panic_hotkey);

        // SAFETY: Creating popup menu and appending UTF-16 entries.
        unsafe {
            let Ok(menu) = CreatePopupMenu() else {
                return;
            };
            let status_text = if frozen_count > 0 {
                format!("Ephem v0.1 — {active_count} active, {frozen_count} frozen\0")
            } else {
                format!("Ephem v0.1 — {active_count} active session(s)\0")
            };
            let status_line: Vec<u16> = status_text.encode_utf16().collect();
            let _ = AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, PCWSTR(status_line.as_ptr()));
            let _ = AppendMenuW(menu, MF_STRING, CMD_OPEN_TIMELINE, w!("Open Timeline"));
            let _ = SetMenuDefaultItem(menu, CMD_OPEN_TIMELINE as u32, 0);
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());

            if frozen_count > 0 {
                let resume_label: Vec<u16> =
                    format!("Resume All Frozen ({frozen_count})\0").encode_utf16().collect();
                let _ = AppendMenuW(menu, MF_STRING, CMD_RESUME_ALL, PCWSTR(resume_label.as_ptr()));
            }
            let freeze_label: Vec<u16> = format!("Freeze All ({hotkey_str})\0")
                .encode_utf16()
                .collect();
            let _ = AppendMenuW(menu, MF_STRING, CMD_FREEZE_ALL, PCWSTR(freeze_label.as_ptr()));
            let _ = AppendMenuW(menu, MF_STRING, CMD_KILL_ALL, w!("Kill All Agents"));
            let _ = AppendMenuW(menu, MF_STRING, CMD_RESTORE_ALL, w!("Restore All Networks"));
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());

            let pause_flag = if paused { MF_CHECKED } else { MF_UNCHECKED };
            let pause_label = if paused {
                w!("Resume Monitoring")
            } else {
                w!("Pause Monitoring")
            };
            let _ = AppendMenuW(menu, MF_STRING | pause_flag, CMD_TOGGLE_PAUSE, pause_label);
            let hook_flag = if hook_on { MF_CHECKED } else { MF_UNCHECKED };
            let _ = AppendMenuW(
                menu,
                MF_STRING | hook_flag,
                CMD_TOGGLE_MOUSE_HOOK,
                w!("Synthetic Input Hook (Opt-In)"),
            );
            let _ = AppendMenuW(menu, MF_STRING, CMD_RELOAD_RULES, w!("Reload rules.toml"));
            let _ = AppendMenuW(menu, MF_STRING, CMD_EXPORT_JSONL, w!("Export Session JSONL..."));
            let _ = AppendMenuW(menu, MF_STRING, CMD_SELF_TEST, w!("Run Safe Self-Test..."));
            let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
            let _ = AppendMenuW(menu, MF_STRING, CMD_EXIT, w!("Exit Ephem"));

            let mut pt = POINT::default();
            let _ = GetCursorPos(&mut pt);
            let _ = SetForegroundWindow(hwnd);
            let _ = TrackPopupMenu(menu, TPM_LEFTALIGN | TPM_BOTTOMALIGN, pt.x, pt.y, 0, hwnd, None);
            let _ = DestroyMenu(menu);
        }
    }

    pub fn spawn_tray_thread(
        state: Arc<AppSharedState>,
        shutdown: Arc<ShutdownCoordinator>,
    ) -> std::io::Result<std::thread::JoinHandle<()>> {
        let _ = TRAY_CTX.set(TrayContext {
            state: Arc::clone(&state),
            shutdown: Arc::clone(&shutdown),
            last_visual: std::sync::Mutex::new((None, 0, 0, 0)),
            current_hicon: std::sync::Mutex::new(None),
        });

        std::thread::Builder::new()
            .name("ephem-tray".into())
            .spawn(move || {
                // SAFETY: Registering hidden message-only window class and running Win32 message loop.
                unsafe {
                    let Ok(hmodule) = GetModuleHandleW(None) else {
                        return;
                    };
                    let hinst = HINSTANCE(hmodule.0);
                    let class_name = w!("EphemTrayWnd");
                    let wc = WNDCLASSW {
                        lpfnWndProc: Some(wnd_proc),
                        hInstance: hinst,
                        lpszClassName: class_name,
                        ..Default::default()
                    };
                    let _ = RegisterClassW(&wc);

                    let Ok(hwnd) = CreateWindowExW(
                        Default::default(),
                        class_name,
                        w!("Ephem Tray"),
                        Default::default(),
                        0,
                        0,
                        0,
                        0,
                        None,
                        None,
                        hinst,
                        None,
                    ) else {
                        return;
                    };

                    TRAY_HWND.store(hwnd.0 as usize, Ordering::Release);
                    refresh_tray_icon(hwnd, true);
                    let _ = SetTimer(hwnd, STATUS_TIMER_ID, 500, None);

                    let hotkey_spec = state.config.lock().general.panic_hotkey.clone();
                    match parse_hotkey(&hotkey_spec) {
                        Ok(parsed) => match register_panic_hotkey(hwnd, parsed) {
                            Ok(()) => {
                                state.hotkey_registered.store(true, Ordering::Release);
                            }
                            Err(e) => {
                                state.hotkey_registered.store(false, Ordering::Release);
                                state.set_banner(e.clone(), true);
                                show_balloon(hwnd, "Ephem Hotkey Warning", &e);
                            }
                        },
                        Err(e) => {
                            state.set_banner(e, true);
                        }
                    }

                    let mut msg = MSG::default();
                    while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                        let _ = TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }
            })
    }
}

