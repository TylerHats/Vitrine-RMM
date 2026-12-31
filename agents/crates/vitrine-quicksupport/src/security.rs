//! QuickSupport CLI parsing, `--qs-dir` syntactic safety checks, installer path
//! containment, elevation argument builders, and docked toolbar geometry clamping.

/// Parsed execution role for `vitrine-quicksupport-template.exe`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QsCliOptions {
    pub want_ui: bool,
    pub want_promote: bool,
    pub want_companion: bool,
    pub want_consent_elevate: bool,
    pub qs_dir: Option<String>,
}

/// Parses Windows/POSIX CLI args matching `wWinMain` in `vitrine-quicksupport.cpp`.
#[must_use]
pub fn parse_qs_cli_args(args: &[String]) -> QsCliOptions {
    let mut opts = QsCliOptions::default();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a.eq_ignore_ascii_case("--qs-dir") && i + 1 < args.len() {
            opts.qs_dir = Some(args[i + 1].clone());
            i += 2;
            continue;
        } else if a.eq_ignore_ascii_case("--qs-ui") {
            opts.want_ui = true;
        } else if a.eq_ignore_ascii_case("--install-service") {
            opts.want_promote = true;
        } else if a.eq_ignore_ascii_case("--consent-elevate") {
            opts.want_consent_elevate = true;
        } else if [
            "--user-mode",
            "--check-elevation",
            "--media-helper",
            "--uninstall",
            "--remove-companion-only",
        ]
        .iter()
        .any(|flag| a.eq_ignore_ascii_case(flag))
        {
            opts.want_companion = true;
        }
        i += 1;
    }
    opts
}

/// Validates `--qs-dir` syntactically before UAC elevation (`CommandLineToArgvW` safe,
/// no UNC paths, no `..`, no trailing backslash escaping the closing quote, drive-rooted).
#[must_use]
pub fn is_syntactically_safe_qs_dir_arg(dir: &str) -> bool {
    if dir.is_empty() || dir.len() >= 260 {
        return false;
    }
    if dir
        .chars()
        .any(|ch| matches!(ch, '"' | '|' | '<' | '>' | '*' | '?') || (ch as u32) < 0x20)
    {
        return false;
    }
    if dir.starts_with(r"\\") || dir.contains("..") {
        return false;
    }
    let bytes = dir.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return false;
    }
    if bytes[2] != b'\\' && bytes[2] != b'/' {
        return false;
    }
    if dir.ends_with('\\') {
        return false;
    }
    true
}

/// Builds parameters for `ShellExecuteExW("runas")` UAC elevation relay.
pub fn build_consent_elevate_params(
    want_promote: bool,
    want_companion: bool,
    qs_dir: Option<&str>,
) -> Result<String, &'static str> {
    let mut parts = Vec::new();
    if want_promote {
        parts.push("--install-service".to_string());
    }
    if want_companion && !want_promote {
        parts.push("--user-mode".to_string());
    }
    if let Some(dir) = qs_dir.filter(|d| !d.is_empty()) {
        if !is_syntactically_safe_qs_dir_arg(dir) {
            return Err("unsafe --qs-dir argument rejected before elevation");
        }
        parts.push(format!(r#"--qs-dir "{dir}""#));
    }
    Ok(parts.join(" "))
}

/// Validates the server-supplied relative installer download path during `--install-service`.
#[must_use]
pub fn is_safe_installer_path(path: &str) -> bool {
    !path.is_empty() && path.starts_with('/') && !path.starts_with("//") && !path.contains("..")
}

/// Axis-aligned pixel rectangle for toolbar clamping/docking.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BarRect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl BarRect {
    #[must_use]
    pub const fn width(self) -> i32 {
        self.right - self.left
    }

    #[must_use]
    pub const fn height(self) -> i32 {
        self.bottom - self.top
    }
}

/// Clamps `bar` inside `work_area` so it can never be stranded off-screen.
#[must_use]
pub fn clamp_bar_rect(bar: BarRect, work_area: BarRect) -> BarRect {
    let w = bar.width().min(work_area.width().max(0));
    let h = bar.height().min(work_area.height().max(0));
    let mut x = bar.left;
    let mut y = bar.top;
    if x < work_area.left {
        x = work_area.left;
    }
    if y < work_area.top {
        y = work_area.top;
    }
    if x + w > work_area.right {
        x = work_area.right - w;
    }
    if y + h > work_area.bottom {
        y = work_area.bottom - h;
    }
    BarRect {
        left: x,
        top: y,
        right: x + w,
        bottom: y + h,
    }
}

/// Computes docked toolbar coordinates for an edge/corner position name.
#[must_use]
pub fn compute_dock_position(pos: &str, bar_w: i32, bar_h: i32, wa: BarRect) -> Option<BarRect> {
    let cx = wa.left + ((wa.width() - bar_w) / 2);
    let cy = wa.top + ((wa.height() - bar_h) / 2);
    let (l, r, t, b) = (wa.left, wa.right - bar_w, wa.top, wa.bottom - bar_h);
    let (x, y) = match pos.trim().to_ascii_lowercase().as_str() {
        "top" => (cx, t),
        "bottom" => (cx, b),
        "left" => (l, cy),
        "right" => (r, cy),
        "top-left" => (l, t),
        "top-right" => (r, t),
        "bottom-left" => (l, b),
        "bottom-right" => (r, b),
        _ => return None,
    };
    Some(clamp_bar_rect(
        BarRect {
            left: x,
            top: y,
            right: x + bar_w,
            bottom: y + bar_h,
        },
        wa,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_qs_dir_and_rejects_traversal_and_trailing_slash() {
        assert!(is_syntactically_safe_qs_dir_arg(
            r"C:\Users\alice\AppData\Local\VitrineAgent-QuickSupport"
        ));
        assert!(!is_syntactically_safe_qs_dir_arg(
            r"C:\Users\alice\AppData\Local\VitrineAgent-QuickSupport\"
        ));
        assert!(!is_syntactically_safe_qs_dir_arg(r"\\server\share\dir"));
        assert!(!is_syntactically_safe_qs_dir_arg(r"C:\Temp\..\Windows"));
        assert!(!is_syntactically_safe_qs_dir_arg(r#"C:\Temp\bad"quote"#));
    }

    #[test]
    fn builds_consent_elevate_params_and_parses_cli() {
        let opts = parse_qs_cli_args(&[
            "--consent-elevate".to_string(),
            "--install-service".to_string(),
            "--qs-dir".to_string(),
            r"C:\Users\a\qs".to_string(),
        ]);
        assert!(opts.want_consent_elevate && opts.want_promote);
        assert_eq!(opts.qs_dir.as_deref(), Some(r"C:\Users\a\qs"));
        let p = build_consent_elevate_params(true, false, opts.qs_dir.as_deref()).unwrap();
        assert_eq!(p, r#"--install-service --qs-dir "C:\Users\a\qs""#);
        assert!(build_consent_elevate_params(false, true, Some(r"\\evil\share")).is_err());
    }

    #[test]
    fn docks_and_clamps_toolbar_inside_work_area() {
        let wa = BarRect {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1040,
        };
        let top = compute_dock_position("top", 468, 40, wa).unwrap();
        assert_eq!(top.top, 0);
        assert_eq!(top.left, (1920 - 468) / 2);

        let br = compute_dock_position("bottom-right", 468, 40, wa).unwrap();
        assert_eq!(br.right, 1920);
        assert_eq!(br.bottom, 1040);

        let offscreen = BarRect {
            left: 2500,
            top: -100,
            right: 2968,
            bottom: -60,
        };
        let clamped = clamp_bar_rect(offscreen, wa);
        assert_eq!(clamped.right, 1920);
        assert_eq!(clamped.top, 0);
    }
}
