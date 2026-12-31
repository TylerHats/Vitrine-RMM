//! Pure-logic Windows path normalization, identifier/SID/filename sanitization,
//! URL encoding, PE header checks, and SHA-256 manifest parsing.
//! Fully unit-testable on Linux hosts.

/// Sanitizes an identifier (service name, task ID, session ID, LAPS account name)
/// matching `vitrine::sanitizeIdentifier` in `vitrine-common.hpp`.
#[must_use]
pub fn sanitize_identifier(raw: &str, fallback: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    for ch in raw.chars() {
        if out.len() >= max_len {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
            out.push(ch);
        }
    }
    if out.is_empty() {
        fallback.to_string()
    } else {
        out
    }
}

/// Normalizes a Windows DOS/device path (`\\?\C:\...`, `\\?\UNC\...`, trailing slashes)
/// for case-insensitive canonical equality comparison, matching `normalizeWinDosPathForCompare`.
#[must_use]
pub fn normalize_win_dos_path_for_compare(path: &str) -> String {
    let mut s = if let Some(rest) = path.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = path.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        path.to_string()
    };
    while s.len() > 3 && (s.ends_with('\\') || s.ends_with('/')) {
        s.pop();
    }
    s
}

/// Case-insensitive Windows path comparison after DOS prefix normalization.
#[must_use]
pub fn win_paths_equal_insensitive(a: &str, b: &str) -> bool {
    let na = normalize_win_dos_path_for_compare(a);
    let nb = normalize_win_dos_path_for_compare(b);
    na.eq_ignore_ascii_case(&nb)
}

/// Validates a Windows SID string (`S-1-5-21-...`) before embedding into SDDL.
#[must_use]
pub fn is_safe_win_sid_string(sid: &str) -> bool {
    if sid.len() < 5 || !sid.starts_with("S-") {
        return false;
    }
    sid.bytes()
        .all(|b| b.is_ascii_digit() || b == b'S' || b == b'-')
}

/// Builds a protected SDDL granting SYSTEM & Built-in Administrators Full Control
/// and `user_sid` Read+Execute (`0x1200A9`). Returns `None` if `user_sid` is invalid.
#[must_use]
pub fn build_user_sid_read_exec_sddl(user_sid: &str) -> Option<String> {
    if !is_safe_win_sid_string(user_sid) {
        return None;
    }
    Some(format!(
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200A9;;;{user_sid})"
    ))
}

/// Validates a tray inbox filename (`inbox-<alnum/dash/underscore>.json`) to defeat traversal.
#[must_use]
pub fn is_safe_inbox_filename(name: &str) -> bool {
    if name.len() < 12 || name.len() > 80 {
        return false;
    }
    if !name.starts_with("inbox-") || !name.ends_with(".json") {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Sanitizes an inbound/outbound chat attachment filename.
#[must_use]
pub fn sanitize_chat_filename(raw: &str) -> String {
    let base = raw
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("attachment.bin")
        .trim();
    let mut out = String::with_capacity(base.len().min(120));
    for ch in base.chars() {
        if out.len() >= 120 {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | ' ') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim().trim_matches('.');
    if trimmed.is_empty() {
        "attachment.bin".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Validates a Windows local username targeted for JIT admin elevation.
#[must_use]
pub fn is_safe_win_jit_user(s: &str) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return false;
    }
    if trimmed.starts_with('.') || trimmed.ends_with('.') || trimmed.contains("..") {
        return false;
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b' '))
}

/// Blocks dangerous environment variable names from remote task payloads.
#[must_use]
pub fn is_blocked_win_task_env_var(name: &str) -> bool {
    let upper = name.trim().to_ascii_uppercase();
    if upper.is_empty() || upper.contains('=') || upper.contains('\0') {
        return true;
    }
    matches!(
        upper.as_str(),
        "PATH"
            | "PATHEXT"
            | "COMSPEC"
            | "SYSTEMROOT"
            | "WINDIR"
            | "SYSTEMDRIVE"
            | "PSMODULEPATH"
            | "COR_ENABLE_PROFILING"
            | "COR_PROFILER"
            | "COR_PROFILER_PATH"
            | "CORECLR_ENABLE_PROFILING"
            | "CORECLR_PROFILER"
            | "CORECLR_PROFILER_PATH"
            | "DOTNET_STARTUP_HOOKS"
            | "LD_PRELOAD"
            | "NODE_OPTIONS"
            | "PYTHONSTARTUP"
            | "PYTHONPATH"
    )
}

/// Sanitizes a winget/chocolatey package identifier.
#[must_use]
pub fn sanitize_package_id(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    for ch in raw.chars() {
        if out.len() >= max_len {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | '+') {
            out.push(ch);
        }
    }
    out
}

/// Rejects destructive filesystem operations on protected Windows system roots/paths.
#[must_use]
pub fn is_protected_win_system_path(raw: &str) -> bool {
    let norm = normalize_win_dos_path_for_compare(raw)
        .replace('/', "\\")
        .to_ascii_lowercase();
    let trimmed = norm.trim_end_matches('\\');
    if trimmed.is_empty() {
        return true;
    }
    // Drive roots like "c:" or "c:\"
    if trimmed.len() <= 2 && trimmed.ends_with(':') {
        return true;
    }
    let protected = [
        "c:\\windows",
        "c:\\windows\\system32",
        "c:\\windows\\syswow64",
        "c:\\program files",
        "c:\\program files (x86)",
        "c:\\programdata",
        "c:\\users",
        "c:\\system volume information",
        "c:\\$recycle.bin",
    ];
    protected.contains(&trimmed)
}

/// Percent-encodes ASCII query parameters matching `urlEncodeAscii` in `vitrine-common.hpp`.
#[must_use]
pub fn url_encode_ascii(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Parses a SHA-256 checksum for `filename` from standard checksums text
/// (`<64-hex>  <filename>` or single 64-hex digest line).
#[must_use]
pub fn parse_expected_sha256_from_text(body: &str, filename: &str) -> Option<String> {
    let target_lower = filename.to_ascii_lowercase();
    let mut single_hash: Option<String> = None;
    let mut hash_count = 0usize;

    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let first = parts.next()?;
        if first.len() == 64 && first.bytes().all(|b| b.is_ascii_hexdigit()) {
            let hash_low = first.to_ascii_lowercase();
            hash_count += 1;
            if let Some(rest) = parts.next() {
                let fname = rest.trim_start_matches('*').to_ascii_lowercase();
                if fname == target_lower || fname.ends_with(&format!("/{target_lower}")) {
                    return Some(hash_low);
                }
            } else {
                single_hash = Some(hash_low);
            }
        }
    }

    if hash_count == 1 {
        single_hash
    } else {
        None
    }
}

/// Validates minimal DOS `MZ` + PE\0\0 header signature on a buffer.
#[must_use]
pub fn is_valid_pe_header(bytes: &[u8]) -> bool {
    if bytes.len() < 0x44 || &bytes[0..2] != b"MZ" {
        return false;
    }
    let pe_off = u32::from_le_bytes([bytes[0x3C], bytes[0x3D], bytes[0x3E], bytes[0x3F]]) as usize;
    if pe_off + 4 > bytes.len() {
        return false;
    }
    &bytes[pe_off..pe_off + 4] == b"PE\0\0"
}

/// Encodes a Rust `&str` as a NUL-terminated UTF-16 `Vec<u16>` for Win32 `*W` APIs.
#[must_use]
pub fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Decodes a UTF-16 buffer up to the first NUL terminator (or slice end).
#[must_use]
pub fn from_wide_slice(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_and_sid_sanitization() {
        assert_eq!(
            sanitize_identifier("Acme Agent!@# 2026", "VitrineAgent", 40),
            "AcmeAgent2026"
        );
        assert_eq!(sanitize_identifier("!!!", "Fallback", 16), "Fallback");
        assert!(is_safe_win_sid_string("S-1-5-21-3623811015-3361044348-30300820-1013"));
        assert!(!is_safe_win_sid_string("S-1-5-21)(A;;FA;;;WD)"));
        assert!(build_user_sid_read_exec_sddl("S-1-5-21-100-200-1001")
            .unwrap()
            .contains("0x1200A9;;;S-1-5-21-100-200-1001"));
        assert!(build_user_sid_read_exec_sddl("bad").is_none());
    }

    #[test]
    fn dos_path_normalization_and_protected_paths() {
        assert_eq!(
            normalize_win_dos_path_for_compare(r"\\?\C:\Program Files\VitrineAgent\"),
            r"C:\Program Files\VitrineAgent"
        );
        assert_eq!(
            normalize_win_dos_path_for_compare(r"\\?\UNC\server\share\dir\"),
            r"\\server\share\dir"
        );
        assert!(win_paths_equal_insensitive(
            r"\\?\c:\program files\vitrineagent\",
            r"C:\Program Files\VitrineAgent"
        ));
        assert!(is_protected_win_system_path(r"C:\Windows\System32"));
        assert!(is_protected_win_system_path(r"C:\"));
        assert!(!is_protected_win_system_path(r"C:\Temp\vitrine-test.txt"));
    }

    #[test]
    fn inbox_jit_env_sha256_and_pe_checks() {
        assert!(is_safe_inbox_filename("inbox-000012.json"));
        assert!(!is_safe_inbox_filename("../inbox-1.json"));
        assert!(is_safe_win_jit_user("alice.smith"));
        assert!(!is_safe_win_jit_user("..\\admin"));
        assert!(is_blocked_win_task_env_var("PATH"));
        assert!(is_blocked_win_task_env_var("COR_PROFILER"));
        assert!(!is_blocked_win_task_env_var("VITRINE_CUSTOM_VAR"));

        let sha = "a".repeat(64);
        let manifest = format!("{}  other.zip\n{} *ffmpeg-win64.zip\n", "b".repeat(64), sha);
        assert_eq!(
            parse_expected_sha256_from_text(&manifest, "ffmpeg-win64.zip").as_deref(),
            Some(sha.as_str())
        );

        let mut pe = vec![0u8; 0x84];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        assert!(is_valid_pe_header(&pe));
        assert!(!is_valid_pe_header(b"not a pe"));
    }
}
