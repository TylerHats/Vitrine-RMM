//! Tray IPC message parsing (`tray\inbox`), outbox payload builders (`tray\outbox`),
//! seen-file deduplication tracker (bounded 256 entries), and attachment metadata helpers.

use std::collections::VecDeque;

use serde::{Deserialize, Serialize};

/// Maximum chat attachment size allowed by the tray picker (25 MiB).
pub const MAX_CHAT_ATTACHMENT_BYTES: u64 = 25 * 1024 * 1024;

/// Maximum bounded IPC inbox file read size (2 MiB).
pub const MAX_TRAY_IPC_FILE_BYTES: usize = 2 * 1024 * 1024;

/// Maximum tracked seen inbox filenames.
pub const MAX_SEEN_INBOX_FILES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayInboxEvent {
    ClipboardSet { text: String },
    ChatOpen,
    ShowNotice { payload: serde_json::Value },
    RebootPrompt { payload: serde_json::Value },
    RemoteConsentPrompt { payload: serde_json::Value },
    Balloon { title: String, message: String },
    MultiBalloons { items: Vec<(String, String)> },
}

fn str_field(v: &serde_json::Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .map(str::to_string)
        .unwrap_or_default()
}

/// Parses an inbox JSON document matching `processTrayInboxFile` in `vitrine-tray.cpp`.
#[must_use]
pub fn parse_inbox_message(raw: &str) -> Option<TrayInboxEvent> {
    let m: serde_json::Value = serde_json::from_str(raw).ok()?;
    if let Some(arr) = m.get("messages").and_then(|x| x.as_array()) {
        let mut items = Vec::new();
        for item in arr {
            let title = {
                let t = str_field(item, "title");
                if t.is_empty() {
                    "IT Support".to_string()
                } else {
                    t
                }
            };
            let msg = str_field(item, "message");
            if !msg.is_empty() {
                items.push((title, msg));
            }
        }
        return if items.is_empty() {
            None
        } else {
            Some(TrayInboxEvent::MultiBalloons { items })
        };
    }

    let mut ttype = str_field(&m, "type");
    if ttype.is_empty() {
        ttype = str_field(&m, "task_type");
    }

    let payload = if let Some(pv) = m.get("payload").filter(|x| x.is_object()) {
        pv.clone()
    } else if let Some(pj) = m.get("payload_json").and_then(|x| x.as_str()) {
        serde_json::from_str::<serde_json::Value>(pj).unwrap_or_else(|_| m.clone())
    } else {
        m.clone()
    };

    match ttype.as_str() {
        "clipboard_set" => {
            let mut text = str_field(&payload, "text");
            if text.is_empty() {
                text = str_field(&payload, "content");
            }
            if text.is_empty() {
                None
            } else {
                Some(TrayInboxEvent::ClipboardSet { text })
            }
        }
        "chat_message" | "chat" => Some(TrayInboxEvent::ChatOpen),
        "show_notice" => Some(TrayInboxEvent::ShowNotice { payload }),
        "reboot_prompt" => Some(TrayInboxEvent::RebootPrompt { payload }),
        "remote_consent_prompt" => Some(TrayInboxEvent::RemoteConsentPrompt { payload }),
        _ => {
            let title = {
                let t = str_field(&payload, "title");
                if t.is_empty() {
                    "IT Support".to_string()
                } else {
                    t
                }
            };
            let message = {
                let msg = str_field(&payload, "message");
                if msg.is_empty() {
                    "IT Support Notification".to_string()
                } else {
                    msg
                }
            };
            Some(TrayInboxEvent::Balloon { title, message })
        }
    }
}

/// Checks if a filename is a `consent-dismiss-*.flag` sentinel.
#[must_use]
pub fn is_consent_dismiss_filename(name: &str) -> bool {
    name.len() > 16 && name[..16].eq_ignore_ascii_case("consent-dismiss-")
}

/// Builds a `banner-ack` JSON payload for `/api/agent/banner-ack` or `banner-ack-outbox.json`.
#[must_use]
pub fn build_banner_ack_payload(
    notice_id: &str,
    banner_type: &str,
    action: &str,
    snooze_minutes: i32,
    acknowledged_by: &str,
) -> String {
    serde_json::json!({
        "noticeId": notice_id,
        "bannerType": banner_type,
        "action": action,
        "snoozeMinutes": snooze_minutes,
        "acknowledgedBy": acknowledged_by,
    })
    .to_string()
}

/// Builds a `consent-response` JSON payload for `consent-ack-<id>.json`.
#[must_use]
pub fn build_consent_ack_payload(
    request_id: &str,
    decision: &str,
    auto_reason: Option<&str>,
) -> String {
    let mut obj = serde_json::json!({
        "requestId": request_id,
        "decision": decision,
    });
    if let Some(reason) = auto_reason.filter(|r| !r.is_empty()) {
        obj["autoReason"] = serde_json::Value::String(reason.to_string());
    }
    obj.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutboundChatAttachment<'a> {
    pub path: &'a str,
    pub name: &'a str,
    pub mime: &'a str,
    pub kind: &'a str,
    pub delete_after_send: bool,
}

/// Builds a `chat-outbox-<ts>-<seq>.json` payload consumed by `vitrine-companion`.
#[must_use]
pub fn build_chat_outbox_payload(
    sender: &str,
    message: &str,
    attachment: Option<OutboundChatAttachment<'_>>,
) -> String {
    let mut obj = serde_json::json!({
        "action": "chat",
        "sender": sender,
        "message": message,
    });
    if let Some(att) = attachment {
        obj["attachmentPath"] = serde_json::Value::String(att.path.to_string());
        obj["attachmentName"] = serde_json::Value::String(att.name.to_string());
        obj["attachmentMime"] = serde_json::Value::String(att.mime.to_string());
        obj["attachmentKind"] = serde_json::Value::String(att.kind.to_string());
        obj["deleteAttachmentAfterSend"] = serde_json::Value::Bool(att.delete_after_send);
    }
    obj.to_string()
}

/// Builds a `chat-typing-preview.json` outbox payload (clipped to 2000 bytes).
#[must_use]
pub fn build_typing_preview_payload(sender: &str, text: &str, active: bool) -> String {
    let clipped = clip_utf8_bytes(text, 2000);
    serde_json::json!({
        "action": "chat_typing_preview",
        "sender": sender,
        "text": clipped,
        "active": active,
    })
    .to_string()
}

/// Clips a string safely on a UTF-8 char boundary to at most `max_bytes`.
#[must_use]
pub fn clip_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Bounded case-insensitive seen-file tracker (persisted to `seen-inbox.txt`).
#[derive(Debug, Default)]
pub struct SeenInboxTracker {
    entries: VecDeque<String>,
}

impl SeenInboxTracker {
    #[must_use]
    pub fn from_text(raw: &str) -> Self {
        let mut t = Self::default();
        for line in raw.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                t.mark_seen(trimmed);
            }
        }
        t
    }

    #[must_use]
    pub fn has_seen(&self, file_name: &str) -> bool {
        self.entries
            .iter()
            .any(|s| s.eq_ignore_ascii_case(file_name))
    }

    pub fn mark_seen(&mut self, file_name: &str) {
        if file_name.is_empty() || self.has_seen(file_name) {
            return;
        }
        self.entries.push_back(file_name.to_string());
        while self.entries.len() > MAX_SEEN_INBOX_FILES {
            self.entries.pop_front();
        }
    }

    #[must_use]
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for s in &self.entries {
            out.push_str(s);
            out.push('\n');
        }
        out
    }
}

#[must_use]
pub fn format_byte_size_compact(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", (bytes as f64) / 1024.0)
    } else {
        format!("{:.1} MB", (bytes as f64) / (1024.0 * 1024.0))
    }
}

#[must_use]
pub fn is_image_attachment(kind: &str, mime: &str, name: &str) -> bool {
    let k = kind.to_ascii_lowercase();
    let m = mime.to_ascii_lowercase();
    let n = name.to_ascii_lowercase();
    if k == "image" || k == "screenshot" || m.starts_with("image/") {
        return true;
    }
    [".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp"]
        .iter()
        .any(|ext| n.ends_with(ext))
}

#[must_use]
pub fn guess_chat_mime(name: &str) -> &'static str {
    let lo = name.to_ascii_lowercase();
    if lo.ends_with(".png") {
        "image/png"
    } else if lo.ends_with(".jpg") || lo.ends_with(".jpeg") {
        "image/jpeg"
    } else if lo.ends_with(".gif") {
        "image/gif"
    } else if lo.ends_with(".bmp") {
        "image/bmp"
    } else if lo.ends_with(".webp") {
        "image/webp"
    } else if lo.ends_with(".pdf") {
        "application/pdf"
    } else if lo.ends_with(".txt") || lo.ends_with(".log") {
        "text/plain"
    } else if lo.ends_with(".zip") {
        "application/zip"
    } else {
        "application/octet-stream"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_inbox_event_variants() {
        let clip = parse_inbox_message(r#"{"type":"clipboard_set","payload":{"text":"hello"}}"#);
        assert_eq!(
            clip,
            Some(TrayInboxEvent::ClipboardSet {
                text: "hello".to_string()
            })
        );

        let chat = parse_inbox_message(r#"{"task_type":"chat_message"}"#);
        assert_eq!(chat, Some(TrayInboxEvent::ChatOpen));

        let notice = parse_inbox_message(
            r#"{"type":"show_notice","payload_json":"{\"title\":\"Maint\",\"message\":\"Soon\"}"}"#,
        );
        assert!(matches!(notice, Some(TrayInboxEvent::ShowNotice { .. })));

        let reboot = parse_inbox_message(r#"{"type":"reboot_prompt","payload":{"noticeId":"r1"}}"#);
        assert!(matches!(reboot, Some(TrayInboxEvent::RebootPrompt { .. })));

        let consent =
            parse_inbox_message(r#"{"type":"remote_consent_prompt","payload":{"requestId":"c1"}}"#);
        assert!(matches!(
            consent,
            Some(TrayInboxEvent::RemoteConsentPrompt { .. })
        ));
    }

    #[test]
    fn seen_tracker_deduplicates_and_bounds_at_256() {
        let mut tracker = SeenInboxTracker::default();
        for i in 0..300 {
            tracker.mark_seen(&format!("inbox-{i}.json"));
        }
        assert!(!tracker.has_seen("inbox-0.json"));
        assert!(tracker.has_seen("INBOX-299.JSON"));
        assert_eq!(tracker.to_text().lines().count(), MAX_SEEN_INBOX_FILES);
    }

    #[test]
    fn builders_emit_expected_json_contract() {
        let ack = build_banner_ack_payload("n1", "reboot_prompt", "snooze", 60, "alice");
        let v: serde_json::Value = serde_json::from_str(&ack).unwrap();
        assert_eq!(v["noticeId"], "n1");
        assert_eq!(v["bannerType"], "reboot_prompt");
        assert_eq!(v["action"], "snooze");
        assert_eq!(v["snoozeMinutes"], 60);
        assert_eq!(v["acknowledgedBy"], "alice");

        let consent = build_consent_ack_payload("req-1", "approved", None);
        let cv: serde_json::Value = serde_json::from_str(&consent).unwrap();
        assert_eq!(cv["requestId"], "req-1");
        assert_eq!(cv["decision"], "approved");
        assert!(cv.get("autoReason").is_none());

        let att = OutboundChatAttachment {
            path: r"C:\Temp\shot.png",
            name: "shot.png",
            mime: "image/png",
            kind: "screenshot",
            delete_after_send: true,
        };
        let chat = build_chat_outbox_payload("bob", "See attached", Some(att));
        let chv: serde_json::Value = serde_json::from_str(&chat).unwrap();
        assert_eq!(chv["action"], "chat");
        assert_eq!(chv["attachmentKind"], "screenshot");
        assert_eq!(chv["deleteAttachmentAfterSend"], true);
    }

    #[test]
    fn attachment_helpers_and_size_limit() {
        assert_eq!(MAX_CHAT_ATTACHMENT_BYTES, 25 * 1024 * 1024);
        assert!(is_image_attachment("screenshot", "", "file.bin"));
        assert!(is_image_attachment("file", "image/webp", "file.bin"));
        assert!(!is_image_attachment("file", "application/pdf", "doc.pdf"));
        assert_eq!(guess_chat_mime("report.PDF"), "application/pdf");
        assert_eq!(format_byte_size_compact(512), "512 B");
        assert_eq!(format_byte_size_compact(2048), "2.0 KB");
        assert_eq!(format_byte_size_compact(3 * 1024 * 1024), "3.0 MB");
    }
}
