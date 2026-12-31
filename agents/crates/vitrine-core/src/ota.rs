//! OTA semver comparison, anti-downgrade enforcement, and `.ota.prev`
//! atomic swap / rollback watchdog state machine.
//!
//! Matches `backend/windows-agent/vitrine-companion.cpp` (`performWindowsOtaUpdate`,
//! `performWindowsOtaRollback`, `ota-pending.json`, `ota-rollback-report.json`).

use std::cmp::Ordering;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const OTA_PENDING_FILENAME: &str = "ota-pending.json";
pub const OTA_ROLLBACK_REPORT_FILENAME: &str = "ota-rollback-report.json";
pub const DEFAULT_MAX_STARTUP_ATTEMPTS: u32 = 3;

#[derive(Debug, Error)]
pub enum OtaError {
    #[error("invalid semver string: '{0}'")]
    InvalidSemVer(String),
    #[error("refusing OTA downgrade from {current} to {target}")]
    DowngradeRefused { current: String, target: String },
    #[error("staged OTA binary not found: {0}")]
    StagedBinaryMissing(PathBuf),
    #[error("rollback snapshot (.ota.prev) not found: {0}")]
    RollbackSnapshotMissing(PathBuf),
    #[error("I/O error during OTA operation: {0}")]
    Io(#[from] io::Error),
    #[error("OTA state JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Parsed semantic version tuple (`major.minor.patch`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl SemVer {
    /// Parses a version string such as `"3.7.0"`, `"v3.7.0"`, or `"3.7.0-rc1+build"`.
    pub fn parse(raw: &str) -> Result<Self, OtaError> {
        let trimmed = raw.trim();
        let without_v = trimmed
            .strip_prefix('v')
            .or_else(|| trimmed.strip_prefix('V'))
            .unwrap_or(trimmed);
        let core = without_v
            .split(['-', '+'])
            .next()
            .unwrap_or("")
            .trim();
        let mut parts = core.split('.');
        let major_s = parts
            .next()
            .ok_or_else(|| OtaError::InvalidSemVer(raw.to_string()))?;
        let minor_s = parts
            .next()
            .ok_or_else(|| OtaError::InvalidSemVer(raw.to_string()))?;
        let patch_s = parts
            .next()
            .ok_or_else(|| OtaError::InvalidSemVer(raw.to_string()))?;
        if parts.next().is_some() {
            return Err(OtaError::InvalidSemVer(raw.to_string()));
        }

        let parse_num = |s: &str| -> Result<u64, OtaError> {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                return Err(OtaError::InvalidSemVer(raw.to_string()));
            }
            s.parse::<u64>()
                .map_err(|_| OtaError::InvalidSemVer(raw.to_string()))
        };

        Ok(Self {
            major: parse_num(major_s)?,
            minor: parse_num(minor_s)?,
            patch: parse_num(patch_s)?,
        })
    }
}

impl fmt::Display for SemVer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Compares two semver strings (`Ordering::Less` means `a < b`).
pub fn compare_semver(a: &str, b: &str) -> Result<Ordering, OtaError> {
    Ok(SemVer::parse(a)?.cmp(&SemVer::parse(b)?))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeDecision {
    Upgrade,
    ReinstallSameVersion,
    AuthorizedDowngrade,
}

/// Enforces fail-closed anti-downgrade policy matching `vitrine-companion.cpp`:
/// - Unparseable `target_version` is rejected unless `allow_downgrade && has_valid_ed25519_sig`.
/// - `target < current` is rejected unless `allow_downgrade && has_valid_ed25519_sig`.
pub fn check_anti_downgrade(
    current_version: &str,
    target_version: &str,
    allow_downgrade: bool,
    has_valid_ed25519_sig: bool,
) -> Result<UpgradeDecision, OtaError> {
    let cur = SemVer::parse(current_version)?;
    let authorized_downgrade = allow_downgrade && has_valid_ed25519_sig;

    match SemVer::parse(target_version) {
        Ok(tgt) => match tgt.cmp(&cur) {
            Ordering::Greater => Ok(UpgradeDecision::Upgrade),
            Ordering::Equal => Ok(UpgradeDecision::ReinstallSameVersion),
            Ordering::Less => {
                if authorized_downgrade {
                    Ok(UpgradeDecision::AuthorizedDowngrade)
                } else {
                    Err(OtaError::DowngradeRefused {
                        current: current_version.to_string(),
                        target: target_version.to_string(),
                    })
                }
            }
        },
        Err(_) => {
            if authorized_downgrade {
                Ok(UpgradeDecision::AuthorizedDowngrade)
            } else {
                Err(OtaError::DowngradeRefused {
                    current: current_version.to_string(),
                    target: target_version.to_string(),
                })
            }
        }
    }
}

/// Persisted `ota-pending.json` watchdog record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OtaPendingState {
    pub previous_version: String,
    pub target_version: String,
    pub attempts: u32,
    #[serde(default)]
    pub has_tray_prev: bool,
    #[serde(default = "default_true")]
    pub auto_rollback: bool,
}

const fn default_true() -> bool {
    true
}

/// Persisted `ota-rollback-report.json` record reported on the next check-in.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct OtaRollbackReport {
    pub status: String,
    pub reason: String,
}

/// Outcome of the startup OTA watchdog check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OtaStartupOutcome {
    /// No pending OTA transaction.
    Idle,
    /// Pending OTA transaction is under watchdog observation.
    WatchdogActive(OtaPendingState),
    /// Startup attempts exceeded threshold; binary was rolled back from `.ota.prev`.
    RolledBack(OtaRollbackReport),
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn write_file_atomic(path: &Path, contents: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = append_suffix(path, ".tmp");
    fs::write(&tmp, contents)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Manages `.ota.prev` atomic binary swap and watchdog rollback state.
#[derive(Debug, Clone)]
pub struct OtaStateMachine {
    current_exe: PathBuf,
    state_dir: PathBuf,
    tray_exe: Option<PathBuf>,
}

impl OtaStateMachine {
    #[must_use]
    pub fn new(
        current_exe: impl Into<PathBuf>,
        state_dir: impl Into<PathBuf>,
        tray_exe: Option<PathBuf>,
    ) -> Self {
        Self {
            current_exe: current_exe.into(),
            state_dir: state_dir.into(),
            tray_exe,
        }
    }

    #[must_use]
    pub fn prev_exe_path(&self) -> PathBuf {
        append_suffix(&self.current_exe, ".ota.prev")
    }

    #[must_use]
    pub fn old_exe_path(&self) -> PathBuf {
        append_suffix(&self.current_exe, ".ota.old")
    }

    #[must_use]
    pub fn failed_exe_path(&self) -> PathBuf {
        append_suffix(&self.current_exe, ".ota.failed")
    }

    #[must_use]
    pub fn tray_prev_path(&self) -> Option<PathBuf> {
        self.tray_exe.as_ref().map(|p| append_suffix(p, ".ota.prev"))
    }

    #[must_use]
    pub fn pending_file_path(&self) -> PathBuf {
        self.state_dir.join(OTA_PENDING_FILENAME)
    }

    #[must_use]
    pub fn rollback_report_path(&self) -> PathBuf {
        self.state_dir.join(OTA_ROLLBACK_REPORT_FILENAME)
    }

    /// Saves the running binary to `<exe>.ota.prev`, atomically swaps `staged_new_exe`
    /// into place (recovering the previous binary if the swap fails), and writes
    /// `ota-pending.json`.
    pub fn stage_and_swap(
        &self,
        staged_new_exe: &Path,
        current_version: &str,
        target_version: &str,
        auto_rollback: bool,
        has_tray_prev: bool,
    ) -> Result<OtaPendingState, OtaError> {
        if !staged_new_exe.is_file() {
            return Err(OtaError::StagedBinaryMissing(staged_new_exe.to_path_buf()));
        }

        let prev_exe = self.prev_exe_path();
        let old_exe = self.old_exe_path();

        let _ = fs::remove_file(&prev_exe);
        fs::copy(&self.current_exe, &prev_exe)?;

        let _ = fs::remove_file(&old_exe);
        if let Err(e) = fs::rename(&self.current_exe, &old_exe) {
            let _ = fs::remove_file(&prev_exe);
            return Err(OtaError::Io(e));
        }

        if let Err(e) = fs::rename(staged_new_exe, &self.current_exe) {
            // Restore original binary immediately on swap failure
            let _ = fs::rename(&old_exe, &self.current_exe);
            return Err(OtaError::Io(e));
        }

        let _ = fs::remove_file(&old_exe);

        let pending = OtaPendingState {
            previous_version: current_version.to_string(),
            target_version: target_version.to_string(),
            attempts: 0,
            has_tray_prev,
            auto_rollback,
        };
        let serialized = serde_json::to_vec(&pending)?;
        write_file_atomic(&self.pending_file_path(), &serialized)?;
        Ok(pending)
    }

    /// Called once on agent startup: increments `attempts` in `ota-pending.json` and
    /// triggers automatic rollback from `.ota.prev` if `attempts > max_attempts`.
    pub fn on_startup_watchdog(&self, max_attempts: u32) -> Result<OtaStartupOutcome, OtaError> {
        let pending_path = self.pending_file_path();
        if !pending_path.is_file() {
            return Ok(OtaStartupOutcome::Idle);
        }
        let raw = fs::read(&pending_path)?;
        let mut state: OtaPendingState = serde_json::from_slice(&raw)?;
        state.attempts = state.attempts.saturating_add(1);

        if state.auto_rollback && state.attempts > max_attempts {
            let reason = format!(
                "Exceeded {max_attempts} startup verification attempts after OTA update"
            );
            let report = self.rollback(&reason)?;
            return Ok(OtaStartupOutcome::RolledBack(report));
        }

        let serialized = serde_json::to_vec(&state)?;
        write_file_atomic(&pending_path, &serialized)?;
        Ok(OtaStartupOutcome::WatchdogActive(state))
    }

    /// Atomically restores `<exe>.ota.prev` (and `<tray>.ota.prev` if present),
    /// writes `ota-rollback-report.json`, and deletes `ota-pending.json`.
    pub fn rollback(&self, reason: &str) -> Result<OtaRollbackReport, OtaError> {
        let prev_exe = self.prev_exe_path();
        let failed_exe = self.failed_exe_path();
        let pending_path = self.pending_file_path();

        if !prev_exe.is_file() {
            let _ = fs::remove_file(&pending_path);
            return Err(OtaError::RollbackSnapshotMissing(prev_exe));
        }

        let _ = fs::remove_file(&failed_exe);
        if self.current_exe.exists() {
            fs::rename(&self.current_exe, &failed_exe)?;
        }
        if let Err(e) = fs::rename(&prev_exe, &self.current_exe) {
            if failed_exe.exists() {
                let _ = fs::rename(&failed_exe, &self.current_exe);
            }
            return Err(OtaError::Io(e));
        }
        let _ = fs::remove_file(&failed_exe);

        if let (Some(tray), Some(tray_prev)) = (&self.tray_exe, self.tray_prev_path()) {
            if tray_prev.is_file() {
                let _ = fs::rename(&tray_prev, tray);
            }
        }

        let report = OtaRollbackReport {
            status: "rolled_back".to_string(),
            reason: reason.to_string(),
        };
        let serialized = serde_json::to_vec(&report)?;
        write_file_atomic(&self.rollback_report_path(), &serialized)?;
        let _ = fs::remove_file(&pending_path);
        Ok(report)
    }

    /// Called once the updated agent completes a verified control-plane check-in:
    /// clears `ota-pending.json` and removes `.ota.prev` snapshots.
    pub fn mark_verified(&self) -> Result<(), OtaError> {
        let _ = fs::remove_file(self.pending_file_path());
        let _ = fs::remove_file(self.prev_exe_path());
        if let Some(tray_prev) = self.tray_prev_path() {
            let _ = fs::remove_file(tray_prev);
        }
        Ok(())
    }

    #[must_use]
    pub fn read_rollback_report(&self) -> Option<OtaRollbackReport> {
        let raw = fs::read(self.rollback_report_path()).ok()?;
        serde_json::from_slice(&raw).ok()
    }

    pub fn clear_rollback_report(&self) -> Result<(), OtaError> {
        match fs::remove_file(self.rollback_report_path()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(OtaError::Io(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_parsing_and_anti_downgrade() {
        assert_eq!(compare_semver("v3.6.9", "3.7.0").unwrap(), Ordering::Less);
        assert_eq!(compare_semver("3.7.0-rc1", "3.7.0").unwrap(), Ordering::Equal);
        assert_eq!(compare_semver("3.10.0", "3.7.9").unwrap(), Ordering::Greater);
        assert!(SemVer::parse("not-a-ver").is_err());

        assert_eq!(
            check_anti_downgrade("3.7.0", "3.8.0", false, false).unwrap(),
            UpgradeDecision::Upgrade
        );
        assert_eq!(
            check_anti_downgrade("3.7.0", "3.7.0", false, false).unwrap(),
            UpgradeDecision::ReinstallSameVersion
        );
        assert!(check_anti_downgrade("3.7.0", "3.6.9", false, true).is_err());
        assert!(check_anti_downgrade("3.7.0", "3.6.9", true, false).is_err());
        assert_eq!(
            check_anti_downgrade("3.7.0", "3.6.9", true, true).unwrap(),
            UpgradeDecision::AuthorizedDowngrade
        );
    }

    #[test]
    fn atomic_swap_watchdog_and_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let cur = dir.path().join("vitrine-companion");
        let staged = dir.path().join("vitrine-companion.ota.new");
        fs::write(&cur, b"v3.6.0-binary").unwrap();
        fs::write(&staged, b"v3.7.0-bad-binary").unwrap();

        let ota = OtaStateMachine::new(&cur, dir.path(), None);
        let pending = ota
            .stage_and_swap(&staged, "3.6.0", "3.7.0", true, false)
            .unwrap();
        assert_eq!(pending.attempts, 0);
        assert_eq!(fs::read(&cur).unwrap(), b"v3.7.0-bad-binary");
        assert_eq!(fs::read(ota.prev_exe_path()).unwrap(), b"v3.6.0-binary");

        // 3 startup attempts stay under watchdog
        for expected in 1..=3 {
            match ota.on_startup_watchdog(DEFAULT_MAX_STARTUP_ATTEMPTS).unwrap() {
                OtaStartupOutcome::WatchdogActive(st) => assert_eq!(st.attempts, expected),
                other => panic!("unexpected outcome: {other:?}"),
            }
        }

        // 4th attempt rolls back atomically to v3.6.0-binary
        match ota.on_startup_watchdog(DEFAULT_MAX_STARTUP_ATTEMPTS).unwrap() {
            OtaStartupOutcome::RolledBack(rep) => {
                assert_eq!(rep.status, "rolled_back");
                assert!(rep.reason.contains("Exceeded 3"));
            }
            other => panic!("expected rollback, got {other:?}"),
        }

        assert_eq!(fs::read(&cur).unwrap(), b"v3.6.0-binary");
        assert!(!ota.prev_exe_path().exists());
        assert!(!ota.pending_file_path().exists());
        assert_eq!(ota.read_rollback_report().unwrap().status, "rolled_back");
        ota.clear_rollback_report().unwrap();
        assert!(ota.read_rollback_report().is_none());
    }

    #[test]
    fn atomic_swap_and_mark_verified_cleans_prev() {
        let dir = tempfile::tempdir().unwrap();
        let cur = dir.path().join("vitrine-companion");
        let staged = dir.path().join("vitrine-companion.ota.new");
        fs::write(&cur, b"old").unwrap();
        fs::write(&staged, b"new").unwrap();

        let ota = OtaStateMachine::new(&cur, dir.path(), None);
        ota.stage_and_swap(&staged, "3.6.0", "3.7.0", true, false)
            .unwrap();
        assert!(matches!(
            ota.on_startup_watchdog(3).unwrap(),
            OtaStartupOutcome::WatchdogActive(_)
        ));
        ota.mark_verified().unwrap();
        assert_eq!(fs::read(&cur).unwrap(), b"new");
        assert!(!ota.prev_exe_path().exists());
        assert!(!ota.pending_file_path().exists());
        assert_eq!(ota.on_startup_watchdog(3).unwrap(), OtaStartupOutcome::Idle);
    }
}
