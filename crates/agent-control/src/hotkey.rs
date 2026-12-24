//! Global panic hotkey parser, validator, and Win32 `RegisterHotKey` helper.

use agent_core::config::validate_hotkey_not_reserved;

pub const MOD_ALT_FLAG: u32 = 0x0001;
pub const MOD_CONTROL_FLAG: u32 = 0x0002;
pub const MOD_SHIFT_FLAG: u32 = 0x0004;
pub const MOD_WIN_FLAG: u32 = 0x0008;
pub const MOD_NOREPEAT_FLAG: u32 = 0x4000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedHotkey {
    pub modifiers: u32,
    pub vk: u32,
}

/// Parses hotkey strings such as `"Ctrl+Alt+Shift+K"` or `"Ctrl+Alt+F12"`.
/// Rejects reserved OS hotkeys (`Ctrl+Shift+Esc`, `Ctrl+Alt+Del`, `Win+L`).
pub fn parse_hotkey(spec: &str) -> Result<ParsedHotkey, String> {
    validate_hotkey_not_reserved(spec).map_err(|e| e.to_string())?;

    let mut modifiers = MOD_NOREPEAT_FLAG;
    let mut vk: Option<u32> = None;

    for raw_part in spec.split('+') {
        let part = raw_part.trim().to_ascii_uppercase();
        if part.is_empty() {
            continue;
        }
        match part.as_str() {
            "CTRL" | "CONTROL" => modifiers |= MOD_CONTROL_FLAG,
            "ALT" => modifiers |= MOD_ALT_FLAG,
            "SHIFT" => modifiers |= MOD_SHIFT_FLAG,
            "WIN" | "WINDOWS" | "SUPER" => modifiers |= MOD_WIN_FLAG,
            "PAUSE" => {
                if vk.is_some() {
                    return Err(format!("hotkey '{spec}' specifies more than one main key"));
                }
                vk = Some(0x13);
            }
            "SCROLLLOCK" | "SCROLL" => {
                if vk.is_some() {
                    return Err(format!("hotkey '{spec}' specifies more than one main key"));
                }
                vk = Some(0x91);
            }
            other => {
                if let Some(parsed) = parse_vk(other) {
                    if vk.is_some() {
                        return Err(format!("hotkey '{spec}' specifies more than one main key"));
                    }
                    vk = Some(parsed);
                } else {
                    return Err(format!("unsupported hotkey token '{other}' in '{spec}'"));
                }
            }
        }
    }

    let Some(vk_code) = vk else {
        return Err(format!("hotkey '{spec}' is missing a main key (e.g. K or F12)"));
    };
    if (modifiers & !MOD_NOREPEAT_FLAG) == 0 {
        return Err(format!(
            "hotkey '{spec}' should include at least one modifier (Ctrl/Alt/Shift/Win)"
        ));
    }

    Ok(ParsedHotkey {
        modifiers,
        vk: vk_code,
    })
}

fn parse_vk(upper: &str) -> Option<u32> {
    if upper.len() == 1 {
        let b = upper.as_bytes()[0];
        if b.is_ascii_uppercase() || b.is_ascii_digit() {
            return Some(b as u32);
        }
    }
    if let Some(rest) = upper.strip_prefix('F') {
        if let Ok(n) = rest.parse::<u32>() {
            if (1..=24).contains(&n) {
                return Some(0x70 + (n - 1));
            }
        }
    }
    None
}

#[cfg(windows)]
pub mod win {
    use super::ParsedHotkey;
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        RegisterHotKey, UnregisterHotKey, HOT_KEY_MODIFIERS,
    };

    pub const PANIC_HOTKEY_ID: i32 = 0x5A01;

    pub fn register_panic_hotkey(hwnd: HWND, parsed: ParsedHotkey) -> Result<(), String> {
        // SAFETY: Registering global hotkey on the calling thread's message-pump HWND.
        unsafe {
            RegisterHotKey(
                hwnd,
                PANIC_HOTKEY_ID,
                HOT_KEY_MODIFIERS(parsed.modifiers),
                parsed.vk,
            )
        }
        .map_err(|e| format!("RegisterHotKey failed (possibly already registered): {e}"))
    }

    pub fn unregister_panic_hotkey(hwnd: HWND) {
        // SAFETY: Unregistering previously registered hotkey ID on owning HWND.
        unsafe {
            let _ = UnregisterHotKey(hwnd, PANIC_HOTKEY_ID);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_main_key_including_pause() {
        assert!(parse_hotkey("Ctrl+Pause+K").is_err());
        assert!(parse_hotkey("Ctrl+ScrollLock+Pause").is_err());
        assert!(parse_hotkey("Ctrl+Alt+Pause").is_ok());
    }
}

