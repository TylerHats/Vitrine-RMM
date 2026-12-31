//! Embedded companion & tray PE template payloads staged by `build.rs`.
//! When built via `backend/windows-agent/build.sh` with `VITRINE_QS_EMBED_DIR`,
//! contains the full compiled `vitrine-companion-template.exe` and
//! `vitrine-tray-template.exe`. Standalone builds/tests receive safe non-empty stubs.

use std::fs;
use std::path::{Path, PathBuf};

/// Embedded `vitrine-companion-template.exe` bytes (or standalone fallback stub).
pub const EMBEDDED_COMPANION_BYTES: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/embed-companion.exe"));

/// Embedded `vitrine-tray-template.exe` bytes (or standalone fallback stub).
pub const EMBEDDED_TRAY_BYTES: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/embed-tray.exe"));

/// `true` when real PE templates were embedded via `VITRINE_QS_EMBED_DIR`.
pub const HAS_REAL_EMBEDS: bool = cfg!(vitrine_qs_has_real_embeds);

/// Paths to the extracted companion and tray executables inside the session staging dir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedBinaries {
    pub companion_exe: PathBuf,
    pub tray_exe: PathBuf,
}

/// Writes embedded companion & tray binaries safely into `staging_dir`.
/// Reuses existing files when size matches to avoid sharing violations on relaunch.
pub fn extract_embedded_binaries(
    staging_dir: &Path,
    service_name: &str,
) -> Result<ExtractedBinaries, String> {
    if EMBEDDED_COMPANION_BYTES.is_empty() || EMBEDDED_TRAY_BYTES.is_empty() {
        return Err("embedded QuickSupport payloads are empty".to_string());
    }
    fs::create_dir_all(staging_dir)
        .map_err(|e| format!("failed creating staging dir {}: {e}", staging_dir.display()))?;

    let companion_exe = staging_dir.join(format!("{service_name}-companion.exe"));
    let tray_exe = staging_dir.join(format!("{service_name}-tray.exe"));

    write_if_changed(&companion_exe, EMBEDDED_COMPANION_BYTES)?;
    write_if_changed(&tray_exe, EMBEDDED_TRAY_BYTES)?;

    Ok(ExtractedBinaries {
        companion_exe,
        tray_exe,
    })
}

fn write_if_changed(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.is_file() && meta.len() == bytes.len() as u64 {
            return Ok(());
        }
    }
    let tmp = dest.with_extension("exe.tmp");
    fs::write(&tmp, bytes).map_err(|e| format!("failed writing {}: {e}", tmp.display()))?;
    if fs::rename(&tmp, dest).is_err() {
        let _ = fs::remove_file(dest);
        fs::rename(&tmp, dest).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("failed moving {} into place: {e}", dest.display())
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embeds_are_non_empty_and_extract_cleanly() {
        assert!(!EMBEDDED_COMPANION_BYTES.is_empty());
        assert!(!EMBEDDED_TRAY_BYTES.is_empty());

        let tmp = tempfile::tempdir().unwrap();
        let extracted = extract_embedded_binaries(tmp.path(), "VitrineAgent").unwrap();
        assert_eq!(
            fs::read(&extracted.companion_exe).unwrap(),
            EMBEDDED_COMPANION_BYTES
        );
        assert_eq!(fs::read(&extracted.tray_exe).unwrap(), EMBEDDED_TRAY_BYTES);
    }
}
