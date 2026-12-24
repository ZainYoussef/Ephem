//! Procedural GDI `HICON` generator for Ephem system tray status indicators.
//! Modern Windows-Defender-inspired 32x32 anti-aliased shield (4x4 supersampled)
//! with a crisp bottom-right circular status badge:
//! - Idle (Monitoring / Resumed): Green badge with white checkmark
//! - Active: Amber badge with white inner pulse dot
//! - AlertOrCut: Crimson badge with white `!`
//! - Paused: Slate-gray badge with white pause bars (`||`)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayIconState {
    Idle,
    Active,
    AlertOrCut,
    Paused,
}

impl TrayIconState {
    /// Returns badge `(R, G, B)` color.
    pub fn badge_rgb(self) -> (f32, f32, f32) {
        match self {
            TrayIconState::Idle => (22.0, 163.0, 74.0),       // Crisp Emerald (#16A34A)
            TrayIconState::Active => (234, 152, 20).into_f(), // Warm Amber
            TrayIconState::AlertOrCut => (220.0, 38.0, 38.0), // Crimson (#DC2626)
            TrayIconState::Paused => (100.0, 116.0, 139.0),   // Slate (#64748B)
        }
    }

    pub fn tooltip(self, active_count: usize, frozen_count: usize, cut_count: usize) -> String {
        match self {
            TrayIconState::Paused => {
                if frozen_count > 0 {
                    format!("Ephem v0.1 — Paused ({frozen_count} frozen)")
                } else {
                    "Ephem v0.1 — Paused".to_string()
                }
            }
            TrayIconState::AlertOrCut => {
                if frozen_count > 0 && cut_count > 0 {
                    format!("Ephem v0.1 — {frozen_count} Frozen, {cut_count} Network Cut")
                } else if frozen_count > 0 {
                    format!("Ephem v0.1 — {frozen_count} Frozen (Right-click to resume)")
                } else if cut_count > 0 {
                    format!("Ephem v0.1 — Network Cut Active ({cut_count} exe)")
                } else {
                    format!("Ephem v0.1 — Alert ({active_count} active)")
                }
            }
            TrayIconState::Active => format!("Ephem v0.1 — Monitoring ({active_count} active)"),
            TrayIconState::Idle => "Ephem v0.1 — Monitoring (Idle)".to_string(),
        }
    }
}

trait IntoF32 {
    fn into_f(self) -> (f32, f32, f32);
}

impl IntoF32 for (u8, u8, u8) {
    fn into_f(self) -> (f32, f32, f32) {
        (self.0 as f32, self.1 as f32, self.2 as f32)
    }
}

/// Evaluates whether normalized point `(nx, ny)` in `[-1, 1]` lies inside the modern shield.
/// Shield is shifted slightly left/up so the bottom-right status badge sits cleanly in frame.
fn inside_shield(nx: f32, ny: f32) -> bool {
    let sx = nx + 0.14; // shift left slightly
    let sy = ny + 0.08; // shift up slightly
    if !(-0.84..=0.84).contains(&sy) {
        return false;
    }
    let ax = sx.abs();
    // Subtle arched top edge (Windows Defender style)
    let top_y = -0.82 + 0.12 * (ax / 0.68).powi(2);
    if sy < top_y {
        return false;
    }
    let max_x = if sy <= -0.05 {
        0.68
    } else {
        let t = ((sy + 0.05) / 0.89).clamp(0.0, 1.0);
        0.68 * (1.0 - t.powf(1.55))
    };
    ax <= max_x
}

/// Distance from a point to line segment `(x1, y1) -> (x2, y2)`.
fn dist_to_segment(px: f32, py: f32, x1: f32, y1: f32, x2: f32, y2: f32) -> f32 {
    let vx = x2 - x1;
    let vy = y2 - y1;
    let wx = px - x1;
    let wy = py - y1;
    let c1 = wx * vx + wy * vy;
    if c1 <= 0.0 {
        return (wx * wx + wy * wy).sqrt();
    }
    let c2 = vx * vx + vy * vy;
    if c2 <= c1 {
        let dx = px - x2;
        let dy = py - y2;
        return (dx * dx + dy * dy).sqrt();
    }
    let t = c1 / c2;
    let bx = x1 + t * vx;
    let by = y1 + t * vy;
    let dx = px - bx;
    let dy = py - by;
    (dx * dx + dy * dy).sqrt()
}

/// Returns true when `(lx, ly)` (badge-local coordinates in `[-1, 1]`) draws the white glyph.
fn inside_badge_glyph(state: TrayIconState, lx: f32, ly: f32) -> bool {
    match state {
        TrayIconState::Idle => {
            // Crisp checkmark
            let d1 = dist_to_segment(lx, ly, -0.44, 0.02, -0.12, 0.34);
            let d2 = dist_to_segment(lx, ly, -0.12, 0.34, 0.46, -0.32);
            d1 <= 0.14 || d2 <= 0.14
        }
        TrayIconState::Active => {
            // Solid inner activity dot / diamond
            (lx * lx + ly * ly).sqrt() <= 0.32
        }
        TrayIconState::AlertOrCut => {
            // Crisp exclamation mark `!`
            let bar = lx.abs() <= 0.13 && (-0.48..=0.14).contains(&ly);
            let dot = (lx * lx + (ly - 0.38).powi(2)).sqrt() <= 0.14;
            bar || dot
        }
        TrayIconState::Paused => {
            // Crisp pause bars `||`
            let in_y = (-0.40..=0.40).contains(&ly);
            let left = (-0.34..=-0.10).contains(&lx);
            let right = (0.10..=0.34).contains(&lx);
            in_y && (left || right)
        }
    }
}

/// Samples a single subpixel in normalized coordinates `[-1, 1]`, returning premultiplied RGBA `[0..255]`.
fn sample_icon_rgba(state: TrayIconState, nx: f32, ny: f32) -> (f32, f32, f32, f32) {
    // Bottom-right circular badge center & radius
    const BCX: f32 = 0.42;
    const BCY: f32 = 0.42;
    const BR: f32 = 0.48;
    const RING_R: f32 = 0.56;

    let bdx = nx - BCX;
    let bdy = ny - BCY;
    let bdist = (bdx * bdx + bdy * bdy).sqrt();

    if bdist <= BR {
        let lx = bdx / BR;
        let ly = bdy / BR;
        if inside_badge_glyph(state, lx, ly) {
            return (255.0, 255.0, 255.0, 255.0);
        }
        let (r, g, b) = state.badge_rgb();
        // Subtle vertical gradient sheen on badge
        let shade = 1.0 - (ly * 0.14);
        return (
            (r * shade).clamp(0.0, 255.0),
            (g * shade).clamp(0.0, 255.0),
            (b * shade).clamp(0.0, 255.0),
            255.0,
        );
    }

    // Crisp transparent cutout gap around badge for clean Windows 11 silhouette
    if bdist <= RING_R {
        return (0.0, 0.0, 0.0, 0.0);
    }

    if inside_shield(nx, ny) {
        // Dual-tone diagonal Windows-Defender-inspired modern blue/slate gradient
        let sx = nx + 0.14;
        let sy = ny + 0.08;
        let v = ((sy + 0.82) / 1.66).clamp(0.0, 1.0);
        let is_right_half = sx > 0.0;

        let (r, g, b) = if is_right_half {
            // Deeper steel-indigo right facet for modern 3D fold
            (
                22.0 * (1.0 - v) + 15.0 * v,
                118.0 * (1.0 - v) + 64.0 * v,
                198.0 * (1.0 - v) + 148.0 * v,
            )
        } else {
            // Bright crisp azure-cyan left facet
            (
                56.0 * (1.0 - v) + 28.0 * v,
                189.0 * (1.0 - v) + 126.0 * v,
                248.0 * (1.0 - v) + 214.0 * v,
            )
        };
        return (r, g, b, 255.0);
    }

    (0.0, 0.0, 0.0, 0.0)
}

#[cfg(windows)]
pub fn create_status_icon(
    state: TrayIconState,
) -> Option<windows::Win32::UI::WindowsAndMessaging::HICON> {
    use std::ffi::c_void;
    use std::mem::size_of;
    use windows::Win32::Graphics::Gdi::{
        CreateBitmap, CreateDIBSection, DeleteObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB,
        DIB_RGB_COLORS,
    };
    use windows::Win32::UI::WindowsAndMessaging::{CreateIconIndirect, ICONINFO};

    const SIZE: i32 = 32;
    const SS: i32 = 4; // 4x4 supersampling for crisp anti-aliased edges
    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: SIZE,
            biHeight: -SIZE, // top-down
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };

    let mut bits: *mut c_void = std::ptr::null_mut();
    // SAFETY: Creating a 32x32 32-bpp top-down DIB section in memory.
    let color_bmp =
        unsafe { CreateDIBSection(None, &bmi, DIB_RGB_COLORS, &mut bits, None, 0) }.ok()?;
    if bits.is_null() {
        // SAFETY: Freeing valid GDI bitmap object.
        unsafe {
            let _ = DeleteObject(color_bmp);
        }
        return None;
    }

    // SAFETY: `CreateDIBSection` succeeded with a non-null `bits` buffer sized for `SIZE * SIZE * 4` bytes.
    let pixels =
        unsafe { std::slice::from_raw_parts_mut(bits as *mut u8, (SIZE * SIZE * 4) as usize) };

    let ss_total = (SS * SS) as f32;
    for y in 0..SIZE {
        for x in 0..SIZE {
            let mut sum_r = 0.0f32;
            let mut sum_g = 0.0f32;
            let mut sum_b = 0.0f32;
            let mut sum_a = 0.0f32;

            for sy in 0..SS {
                for sx in 0..SS {
                    let fx = (x as f32 + (sx as f32 + 0.5) / SS as f32) / SIZE as f32;
                    let fy = (y as f32 + (sy as f32 + 0.5) / SS as f32) / SIZE as f32;
                    let nx = fx * 2.0 - 1.0;
                    let ny = fy * 2.0 - 1.0;
                    let (r, g, b, a) = sample_icon_rgba(state, nx, ny);
                    let af = a / 255.0;
                    sum_r += r * af;
                    sum_g += g * af;
                    sum_b += b * af;
                    sum_a += a;
                }
            }

            let avg_a = (sum_a / ss_total).clamp(0.0, 255.0);
            let idx = ((y * SIZE + x) * 4) as usize;
            if avg_a > 0.5 {
                let weight = sum_a / 255.0;
                let r = (sum_r / weight).clamp(0.0, 255.0) as u8;
                let g = (sum_g / weight).clamp(0.0, 255.0) as u8;
                let b = (sum_b / weight).clamp(0.0, 255.0) as u8;
                // BGRA order for 32-bpp DIB
                pixels[idx] = b;
                pixels[idx + 1] = g;
                pixels[idx + 2] = r;
                pixels[idx + 3] = avg_a as u8;
            } else {
                pixels[idx] = 0;
                pixels[idx + 1] = 0;
                pixels[idx + 2] = 0;
                pixels[idx + 3] = 0;
            }
        }
    }

    let mask_bytes = [0u8; 128]; // 32 rows * 4 bytes per row (1-bpp)
    // SAFETY: Creating 1-bpp monochrome mask bitmap matching 32x32 color DIB.
    let mask_bmp =
        unsafe { CreateBitmap(SIZE, SIZE, 1, 1, Some(mask_bytes.as_ptr() as *const c_void)) };
    let info = ICONINFO {
        fIcon: true.into(),
        xHotspot: 0,
        yHotspot: 0,
        hbmMask: mask_bmp,
        hbmColor: color_bmp,
    };
    // SAFETY: Valid `ICONINFO` pointing to freshly created color and mask bitmaps.
    let hicon = unsafe { CreateIconIndirect(&info) }.ok();
    // SAFETY: Releasing temporary GDI bitmaps after `CreateIconIndirect` copied them.
    unsafe {
        let _ = DeleteObject(color_bmp);
        let _ = DeleteObject(mask_bmp);
    }
    hicon
}
