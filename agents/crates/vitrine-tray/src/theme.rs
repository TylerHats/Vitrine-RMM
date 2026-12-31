//! Light/Dark theme palette matching `vitrine-common.hpp` (`getWinThemePalette`)
//! and `vitrine-tray.cpp` (`resolveContrastSafeAccent`).

/// Win32 COLORREF layout (`0x00BBGGRR`).
#[must_use]
pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

#[must_use]
pub const fn get_r(c: u32) -> u8 {
    (c & 0xFF) as u8
}

#[must_use]
pub const fn get_g(c: u32) -> u8 {
    ((c >> 8) & 0xFF) as u8
}

#[must_use]
pub const fn get_b(c: u32) -> u8 {
    ((c >> 16) & 0xFF) as u8
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinThemePalette {
    pub bg: u32,
    pub surface: u32,
    pub input_bg: u32,
    pub border: u32,
    pub text: u32,
    pub muted: u32,
    pub accent: u32,
    pub accent_text: u32,
    pub danger: u32,
    pub btn_bg: u32,
    pub btn_border: u32,
    pub btn_hover: u32,
    pub menu_bg: u32,
    pub menu_hover: u32,
    pub menu_sep: u32,
}

#[must_use]
pub const fn get_win_theme_palette(dark: bool) -> WinThemePalette {
    if dark {
        WinThemePalette {
            bg: rgb(15, 23, 42),
            surface: rgb(30, 41, 59),
            input_bg: rgb(17, 24, 39),
            border: rgb(51, 65, 85),
            text: rgb(241, 245, 249),
            muted: rgb(148, 163, 184),
            accent: rgb(56, 189, 248),
            accent_text: rgb(15, 23, 42),
            danger: rgb(239, 68, 68),
            btn_bg: rgb(51, 65, 85),
            btn_border: rgb(71, 85, 105),
            btn_hover: rgb(71, 85, 105),
            menu_bg: rgb(30, 41, 59),
            menu_hover: rgb(51, 65, 85),
            menu_sep: rgb(71, 85, 105),
        }
    } else {
        WinThemePalette {
            bg: rgb(248, 250, 252),
            surface: rgb(255, 255, 255),
            input_bg: rgb(255, 255, 255),
            border: rgb(203, 213, 225),
            text: rgb(15, 23, 42),
            muted: rgb(100, 116, 139),
            accent: rgb(2, 132, 199),
            accent_text: rgb(255, 255, 255),
            danger: rgb(220, 38, 38),
            btn_bg: rgb(226, 232, 240),
            btn_border: rgb(203, 213, 225),
            btn_hover: rgb(203, 213, 225),
            menu_bg: rgb(255, 255, 255),
            menu_hover: rgb(226, 232, 240),
            menu_sep: rgb(203, 213, 225),
        }
    }
}

/// Resolves whether dark mode should be active given `theme_mode` (`"dark"`, `"light"`,
/// or `"system"`) and the Windows system/app preference boolean.
#[must_use]
pub fn resolve_use_dark_theme(theme_mode: &str, os_prefers_dark: bool) -> bool {
    match theme_mode.trim().to_ascii_lowercase().as_str() {
        "dark" => true,
        "light" => false,
        _ => os_prefers_dark,
    }
}

/// Parses strict `#RRGGBB` hex colors into Win32 COLORREF.
#[must_use]
pub fn parse_hex_rgb_strict(hex: &str) -> Option<u32> {
    let h = hex.trim();
    if h.len() != 7 || !h.starts_with('#') {
        return None;
    }
    let val = u32::from_str_radix(&h[1..], 16).ok()?;
    let r = ((val >> 16) & 0xFF) as u8;
    let g = ((val >> 8) & 0xFF) as u8;
    let b = (val & 0xFF) as u8;
    Some(rgb(r, g, b))
}

fn channel_luminance(c: u8) -> f64 {
    let u = (c as f64) / 255.0;
    if u <= 0.03928 {
        u / 12.92
    } else {
        ((u + 0.055) / 1.055).powf(2.4)
    }
}

#[must_use]
pub fn relative_luminance_rgb(color: u32) -> f64 {
    0.2126 * channel_luminance(get_r(color))
        + 0.7152 * channel_luminance(get_g(color))
        + 0.0722 * channel_luminance(get_b(color))
}

#[must_use]
pub fn contrast_ratio_rgb(a: u32, b: u32) -> f64 {
    let la = relative_luminance_rgb(a);
    let lb = relative_luminance_rgb(b);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

/// Resolves an accent color guaranteed to maintain >= 4.2 contrast against `pal.bg`.
#[must_use]
pub fn resolve_contrast_safe_accent(
    hex_override: &str,
    is_reboot: bool,
    is_dark: bool,
    pal: &WinThemePalette,
) -> u32 {
    if let Some(parsed) = parse_hex_rgb_strict(hex_override) {
        if contrast_ratio_rgb(parsed, pal.bg) >= 4.2 {
            return parsed;
        }
        let mut r = get_r(parsed) as i32;
        let mut g = get_g(parsed) as i32;
        let mut b = get_b(parsed) as i32;
        for _ in 0..12 {
            if !is_dark {
                r = (r * 80) / 100;
                g = (g * 80) / 100;
                b = (b * 80) / 100;
            } else {
                r += ((255 - r) * 20) / 100;
                g += ((255 - g) * 20) / 100;
                b += ((255 - b) * 20) / 100;
            }
            let cand = rgb(r.clamp(0, 255) as u8, g.clamp(0, 255) as u8, b.clamp(0, 255) as u8);
            if contrast_ratio_rgb(cand, pal.bg) >= 4.2 {
                return cand;
            }
        }
        return if is_dark {
            rgb(56, 189, 248)
        } else {
            rgb(2, 132, 199)
        };
    }
    if is_reboot {
        if is_dark {
            rgb(248, 113, 113)
        } else {
            rgb(220, 38, 38)
        }
    } else if is_dark {
        rgb(56, 189, 248)
    } else {
        rgb(2, 132, 199)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_dark_light_and_system_modes() {
        assert!(resolve_use_dark_theme("dark", false));
        assert!(!resolve_use_dark_theme("light", true));
        assert!(resolve_use_dark_theme("system", true));
        assert!(!resolve_use_dark_theme("system", false));
    }

    #[test]
    fn contrast_safe_accent_adjusts_low_contrast_colors() {
        let light = get_win_theme_palette(false);
        let dark = get_win_theme_palette(true);
        let safe_on_light = resolve_contrast_safe_accent("#FFFFFF", false, false, &light);
        assert!(contrast_ratio_rgb(safe_on_light, light.bg) >= 4.2);

        let safe_on_dark = resolve_contrast_safe_accent("#0F172A", false, true, &dark);
        assert!(contrast_ratio_rgb(safe_on_dark, dark.bg) >= 4.2);
    }
}
