//! Hardened `tray\inbox` and `tray\outbox` file-based IPC between the
//! SYSTEM `vitrine-companion` service and the user-session `vitrine-tray.exe`.
//!
//! Reference parity: `backend/windows-agent/vitrine-companion.cpp`
//! (`getTrayDataDirs`, `enqueueTrayInboxItem`, `flushTrayOutbox`, `writeAgentStatusFile`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use vitrine_core::protocol::{
    BannerAckPayload, ChatMessage, ChatTypingPreviewMessage, ConsentResponseMessage,
};
use vitrine_win_common::path_util::is_safe_inbox_filename;
use vitrine_win_common::security::{
    ensure_hardened_tray_dirs, is_safe_directory_no_reparse, write_text_file_atomic,
};

pub const MAX_TRAY_IPC_FILE_BYTES: u64 = 256 * 1024;
const STALE_INBOX_SECS: u64 = 300;

#[derive(Debug, Clone)]
pub struct HardenedTrayPaths {
    pub base_dir: PathBuf,
    pub inbox_dir: PathBuf,
    pub outbox_dir: PathBuf,
    pub is_qs: bool,
}

impl HardenedTrayPaths {
    pub fn init(session_dir: &Path, svc_name: &str, force_qs: bool) -> Option<Self> {
        let base_dir = if force_qs {
            if !is_safe_directory_no_reparse(session_dir) {
                return None;
            }
            session_dir.join("tray")
        } else {
            let prog_data =
                std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".to_string());
            PathBuf::from(prog_data).join(svc_name).join("tray")
        };

        let (inbox_dir, outbox_dir) = ensure_hardened_tray_dirs(&base_dir, force_qs).ok()?;
        Some(Self {
            base_dir,
            inbox_dir,
            outbox_dir,
            is_qs: force_qs,
        })
    }

    #[must_use]
    pub fn is_safe(&self) -> bool {
        is_safe_directory_no_reparse(&self.inbox_dir)
            && is_safe_directory_no_reparse(&self.outbox_dir)
    }
}

/// Items flushed from `tray\outbox` ready to forward over WSS or HTTP fallback.
#[derive(Debug, Default)]
pub struct FlushedOutboxBatch {
    pub typing_previews: Vec<ChatTypingPreviewMessage>,
    pub chat_messages: Vec<ChatMessage>,
    pub banner_acks: Vec<BannerAckPayload>,
    pub consent_responses: Vec<ConsentResponseMessage>,
}

/// Bounded read of a regular (non-symlink) tray IPC file.
fn read_tray_ipc_bounded(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let bytes = fs::read(path).ok()?;
    String::from_utf8(bytes).ok()
}

/// Enqueues a JSON message into `tray\inbox\inbox-<seq>.json`.
pub fn enqueue_tray_inbox_item(
    paths: &HardenedTrayPaths,
    seq: &AtomicU64,
    payload: &Value,
) -> Option<PathBuf> {
    if !is_safe_directory_no_reparse(&paths.inbox_dir) {
        return None;
    }
    let n = seq.fetch_add(1, Ordering::Relaxed) + 1;
    let file_path = paths.inbox_dir.join(format!("inbox-{n:06}.json"));
    let bytes = serde_json::to_vec(payload).ok()?;
    write_text_file_atomic(&file_path, &bytes).ok()?;
    Some(file_path)
}

/// Writes `tray\inbox\agent-status.json` for tray icon connectivity status.
pub fn write_agent_status_file(
    paths: &HardenedTrayPaths,
    online: bool,
    last_ok_epoch: u64,
    last_attempt_epoch: u64,
    interval_sec: u64,
    http_status: u16,
) {
    if !is_safe_directory_no_reparse(&paths.inbox_dir) {
        return;
    }
    let doc = json!({
        "online": online,
        "lastOkEpoch": last_ok_epoch,
        "lastAttemptEpoch": last_attempt_epoch,
        "intervalSec": interval_sec,
        "httpStatus": http_status,
    });
    if let Ok(bytes) = serde_json::to_vec(&doc) {
        let _ = write_text_file_atomic(&paths.inbox_dir.join("agent-status.json"), &bytes);
    }
}

/// Writes technician typing state into `tray\inbox\tech-typing.json`.
pub fn write_tech_typing_state(paths: &HardenedTrayPaths, active: bool, sender: &str) {
    if !is_safe_directory_no_reparse(&paths.inbox_dir) {
        return;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let doc = json!({
        "active": active,
        "sender": sender,
        "ts": now,
    });
    if let Ok(bytes) = serde_json::to_vec(&doc) {
        let _ = write_text_file_atomic(&paths.inbox_dir.join("tech-typing.json"), &bytes);
    }
}

/// Appends a chat message entry to bounded local `tray\inbox\chat-history.json` (last 200 entries).
pub fn append_chat_history_entry(paths: &HardenedTrayPaths, entry: Value) {
    if !is_safe_directory_no_reparse(&paths.inbox_dir) {
        return;
    }
    let hist_path = paths.inbox_dir.join("chat-history.json");
    let mut items: Vec<Value> = read_tray_ipc_bounded(&hist_path, 512 * 1024)
        .and_then(|s| serde_json::from_str::<Vec<Value>>(&s).ok())
        .unwrap_or_default();
    items.push(entry);
    if items.len() > 200 {
        let excess = items.len() - 200;
        items.drain(0..excess);
    }
    if let Ok(bytes) = serde_json::to_vec(&items) {
        let _ = write_text_file_atomic(&hist_path, &bytes);
    }
}

/// Polls and drains `tray\outbox` (typing preview, chat outbox, banner acks, consent acks,
/// consumed inbox acknowledgements) and sweeps stale `inbox-*.json` files older than 300s.
pub fn flush_tray_outbox(paths: &HardenedTrayPaths, device_id: &str) -> FlushedOutboxBatch {
    let mut batch = FlushedOutboxBatch::default();
    if !is_safe_directory_no_reparse(&paths.outbox_dir) {
        return batch;
    }

    // 1. Live typing preview
    let preview_path = paths.outbox_dir.join("chat-typing-preview.json");
    if preview_path.exists() {
        let raw = read_tray_ipc_bounded(&preview_path, 64 * 1024);
        let _ = fs::remove_file(&preview_path);
        if let Some(val) = raw.and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
            let sender = val
                .get("sender")
                .and_then(Value::as_str)
                .unwrap_or("Desktop User")
                .to_string();
            let mut text = val
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if text.len() > 2000 {
                text.truncate(2000);
            }
            let active = val
                .get("active")
                .and_then(Value::as_bool)
                .unwrap_or(!text.is_empty());
            batch.typing_previews.push(ChatTypingPreviewMessage {
                device_id: Some(device_id.to_string()),
                sender,
                text,
                active,
                ts: None,
            });
        }
    }

    // 2. Outbound chat messages (tray-outbox.json + chat-outbox-*.json)
    let mut chat_files = Vec::new();
    let legacy = paths.outbox_dir.join("tray-outbox.json");
    if legacy.exists() {
        chat_files.push(legacy);
    }
    if let Ok(rd) = fs::read_dir(&paths.outbox_dir) {
        let mut dyn_files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("chat-outbox-") && n.ends_with(".json"))
            })
            .collect();
        dyn_files.sort();
        chat_files.extend(dyn_files);
    }
    for cf in chat_files {
        let raw = read_tray_ipc_bounded(&cf, MAX_TRAY_IPC_FILE_BYTES);
        let _ = fs::remove_file(&cf);
        if let Some(val) = raw.and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
            let msg = val
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let sender = val
                .get("sender")
                .and_then(Value::as_str)
                .unwrap_or("Desktop User")
                .to_string();
            if !msg.is_empty() {
                batch.chat_messages.push(ChatMessage {
                    id: None,
                    device_id: Some(device_id.to_string()),
                    sender,
                    message: msg,
                    created_at: None,
                    attachment: None,
                });
            }
        }
    }

    // 3. Banner acknowledgements
    let banner_ack = paths.outbox_dir.join("banner-ack-outbox.json");
    if banner_ack.exists() {
        let raw = read_tray_ipc_bounded(&banner_ack, 64 * 1024);
        let _ = fs::remove_file(&banner_ack);
        if let Some(mut ack) = raw.and_then(|s| serde_json::from_str::<BannerAckPayload>(&s).ok()) {
            ack.device_id = Some(device_id.to_string());
            batch.banner_acks.push(ack);
        }
    }

    // 4. Consent responses (consent-ack-*.json) + inbox deletion acks (ack-inbox-*)
    if let Ok(rd) = fs::read_dir(&paths.outbox_dir) {
        for entry in rd.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if name.starts_with("consent-ack-") && name.ends_with(".json") {
                let raw = read_tray_ipc_bounded(&path, 64 * 1024);
                let _ = fs::remove_file(&path);
                if let Some(val) = raw.and_then(|s| serde_json::from_str::<Value>(&s).ok()) {
                    let req_id = val
                        .get("requestId")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let decision = val
                        .get("decision")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if !req_id.is_empty() && (decision == "approved" || decision == "denied") {
                        batch.consent_responses.push(ConsentResponseMessage {
                            request_id: req_id,
                            device_id: Some(device_id.to_string()),
                            decision,
                            responded_by: val
                                .get("respondedBy")
                                .and_then(Value::as_str)
                                .map(str::to_string),
                        });
                    }
                }
            } else if name.starts_with("ack-inbox-") {
                let raw = read_tray_ipc_bounded(&path, 4096);
                let _ = fs::remove_file(&path);
                if let Some(fname) = raw
                    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                    .and_then(|v| v.get("file").and_then(Value::as_str).map(str::to_string))
                {
                    if is_safe_inbox_filename(&fname) && is_safe_directory_no_reparse(&paths.inbox_dir) {
                        let _ = fs::remove_file(paths.inbox_dir.join(fname));
                    }
                }
            }
        }
    }

    // 5. Sweep stale inbox-*.json older than 300 seconds
    if is_safe_directory_no_reparse(&paths.inbox_dir) {
        let now = SystemTime::now();
        if let Ok(rd) = fs::read_dir(&paths.inbox_dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                let is_inbox = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(is_safe_inbox_filename);
                if !is_inbox {
                    continue;
                }
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if let Ok(modified) = meta.modified() {
                        if now.duration_since(modified).unwrap_or(Duration::ZERO)
                            > Duration::from_secs(STALE_INBOX_SECS)
                        {
                            let _ = fs::remove_file(&p);
                        }
                    }
                }
            }
        }
    }

    batch
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_inbox_outbox_roundtrip_and_ack_deletion() {
        let tmp = tempfile::tempdir().unwrap();
        let paths = HardenedTrayPaths::init(tmp.path(), "TestSvc", true).unwrap();
        let seq = AtomicU64::new(0);

        let item = enqueue_tray_inbox_item(&paths, &seq, &json!({"type":"tray_notify","title":"Hi"})).unwrap();
        assert!(item.is_file());
        let fname = item.file_name().unwrap().to_str().unwrap().to_string();

        write_agent_status_file(&paths, true, 1000, 1000, 25, 200);
        assert!(paths.inbox_dir.join("agent-status.json").is_file());

        fs::write(
            paths.outbox_dir.join("chat-outbox-001.json"),
            r#"{"sender":"Alice","message":"Need help"}"#,
        )
        .unwrap();
        fs::write(
            paths.outbox_dir.join("consent-ack-1.json"),
            r#"{"requestId":"req-1","decision":"approved"}"#,
        )
        .unwrap();
        fs::write(
            paths.outbox_dir.join("ack-inbox-1.json"),
            format!(r#"{{"file":"{fname}"}}"#),
        )
        .unwrap();

        let flushed = flush_tray_outbox(&paths, "dev-42");
        assert_eq!(flushed.chat_messages.len(), 1);
        assert_eq!(flushed.chat_messages[0].message, "Need help");
        assert_eq!(flushed.consent_responses.len(), 1);
        assert_eq!(flushed.consent_responses[0].decision, "approved");
        assert!(!item.exists(), "acknowledged inbox item should be deleted");
    }
}
