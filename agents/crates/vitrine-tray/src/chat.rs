//! Live Chat state models, history merging, animated 3-dot tech typing indicator,
//! throttled live user typing preview state machine, and pure-Rust uncompressed PNG
//! encoder for zero-GDI+ screenshot capture.

/// Maximum chat messages kept in memory from `chat-history.json`.
pub const MAX_CHAT_HISTORY_ITEMS: usize = 200;

/// Throttle interval for live user typing previews (ms).
pub const TYPING_PREVIEW_THROTTLE_MS: u64 = 220;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChatAttachmentInfo {
    pub id: String,
    pub name: String,
    pub mime: String,
    pub kind: String,
    pub local_path: String,
    pub size: u64,
    pub is_image: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChatMsgItem {
    pub id: String,
    pub sender: String,
    pub sender_role: String,
    pub message: String,
    pub created_at: String,
    pub attachment: Option<ChatAttachmentInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TechTypingState {
    pub active: bool,
    pub sender: String,
    pub expires_at_ms: i64,
}

impl TechTypingState {
    /// Returns true if the tech typing indicator should currently be displayed.
    #[must_use]
    pub fn is_visible(&self, now_ms: i64) -> bool {
        self.active && (self.expires_at_ms == 0 || now_ms <= self.expires_at_ms)
    }

    /// Formats the animated 3-dot indicator label for the current animation frame.
    #[must_use]
    pub fn indicator_text(&self, dot_phase: usize) -> String {
        let who = if self.sender.trim().is_empty() {
            "IT Support"
        } else {
            self.sender.trim()
        };
        let dots = match dot_phase % 4 {
            0 => ".",
            1 => "..",
            2 => "...",
            _ => "",
        };
        format!("{who} is typing{dots}")
    }
}

/// Parses `chat-history.json` array into [`ChatMsgItem`] records.
#[must_use]
pub fn parse_chat_history_json(raw: &str) -> Option<Vec<ChatMsgItem>> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    let arr = val.as_array()?;
    let mut out = Vec::with_capacity(arr.len().min(MAX_CHAT_HISTORY_ITEMS));
    for el in arr {
        if !el.is_object() {
            continue;
        }
        let str_f = |k: &str| {
            el.get(k)
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or_default()
        };
        let mut sender = str_f("sender");
        if sender.is_empty() {
            sender = "IT Support".to_string();
        }
        let mut sender_role = str_f("senderRole");
        if sender_role.is_empty() {
            sender_role = str_f("sender_role");
        }
        if sender_role.is_empty() {
            sender_role = "technician".to_string();
        }
        let mut created_at = str_f("createdAt");
        if created_at.is_empty() {
            created_at = str_f("created_at");
        }
        let message = str_f("message");
        let attachment = el.get("attachment").filter(|v| v.is_object()).map(|av| {
            let astr = |k: &str| {
                av.get(k)
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
                    .unwrap_or_default()
            };
            let name = {
                let n = astr("name");
                if n.is_empty() {
                    "attachment".to_string()
                } else {
                    n
                }
            };
            let mime = astr("mime");
            let kind = {
                let k = astr("kind");
                if k.is_empty() {
                    "file".to_string()
                } else {
                    k
                }
            };
            let is_image = crate::ipc::is_image_attachment(&kind, &mime, &name);
            ChatAttachmentInfo {
                id: astr("id"),
                name,
                mime,
                kind,
                local_path: astr("localPath"),
                size: av.get("size").and_then(|v| v.as_u64()).unwrap_or(0),
                is_image,
            }
        });
        if !message.is_empty() || attachment.is_some() {
            out.push(ChatMsgItem {
                id: str_f("id"),
                sender,
                sender_role,
                message,
                created_at,
                attachment,
            });
        }
    }
    if out.len() > MAX_CHAT_HISTORY_ITEMS {
        let drop_n = out.len() - MAX_CHAT_HISTORY_ITEMS;
        out.drain(0..drop_n);
    }
    Some(out)
}

/// Merges authoritative history from disk with optimistic `local-pending-*` messages
/// that have not yet appeared in the server-synced history file.
#[must_use]
pub fn merge_chat_history(existing: &[ChatMsgItem], mut loaded: Vec<ChatMsgItem>) -> Vec<ChatMsgItem> {
    for cur in existing {
        if !cur.id.starts_with("local-pending-") {
            continue;
        }
        let matched = loaded.iter().any(|ld| {
            ld.sender_role == "end_user"
                && ld.message == cur.message
                && ld.attachment.is_some() == cur.attachment.is_some()
        });
        if !matched {
            loaded.push(cur.clone());
        }
    }
    loaded
}

/// Parses `tech-typing.json` into [`TechTypingState`].
#[must_use]
pub fn parse_tech_typing_json(raw: &str) -> Option<TechTypingState> {
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    if !v.is_object() {
        return None;
    }
    let sender = v
        .get("sender")
        .and_then(|x| x.as_str())
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "IT Support".to_string());
    Some(TechTypingState {
        active: v.get("active").and_then(|x| x.as_bool()).unwrap_or(false),
        sender,
        expires_at_ms: v.get("expiresAtMs").and_then(|x| x.as_i64()).unwrap_or(0),
    })
}

/// Throttles outbound live user typing preview updates to avoid flooding IPC outbox.
#[derive(Debug, Default)]
pub struct TypingThrottle {
    pub sent_active: bool,
    pub last_sent_text: String,
    pub last_sent_ms: u64,
}

impl TypingThrottle {
    /// Returns `Some((text, active))` if an IPC update should be written now.
    pub fn should_send(&mut self, text: &str, active: bool, now_ms: u64) -> Option<(String, bool)> {
        if !active {
            if !self.sent_active {
                return None;
            }
            self.sent_active = false;
            self.last_sent_text.clear();
            self.last_sent_ms = now_ms;
            return Some((String::new(), false));
        }

        let clipped = crate::ipc::clip_utf8_bytes(text, 2000);
        if self.sent_active && clipped == self.last_sent_text {
            return None;
        }
        if self.sent_active && now_ms.saturating_sub(self.last_sent_ms) < TYPING_PREVIEW_THROTTLE_MS {
            return None;
        }
        self.sent_active = true;
        self.last_sent_text = clipped.to_string();
        self.last_sent_ms = now_ms;
        Some((clipped.to_string(), true))
    }
}

/// Encodes BGRA32 top-down pixel buffer into a valid uncompressed PNG (zero external deps).
#[must_use]
pub fn encode_bgra32_to_png(width: u32, height: u32, bgra: &[u8]) -> Option<Vec<u8>> {
    let row_bytes = (width as usize).checked_mul(4)?;
    let expected = row_bytes.checked_mul(height as usize)?;
    if width == 0 || height == 0 || bgra.len() < expected {
        return None;
    }

    // Build filtered RGBA scanlines (filter byte 0 = None)
    let raw_row = 1 + (width as usize) * 3;
    let mut raw = Vec::with_capacity(raw_row * (height as usize));
    for y in 0..height as usize {
        raw.push(0); // filter type None
        let src_row = &bgra[y * row_bytes..(y + 1) * row_bytes];
        for px in src_row.as_chunks::<4>().0 {
            raw.push(px[2]); // R
            raw.push(px[1]); // G
            raw.push(px[0]); // B
        }
    }

    // Wrap in zlib stored (uncompressed) deflate stream
    let mut zlib = Vec::with_capacity(raw.len() + (raw.len() / 65535 + 1) * 5 + 6);
    zlib.push(0x78); // CMF: deflate, 32K window
    zlib.push(0x01); // FLG: no preset dict, fastest
    let chunks: Vec<&[u8]> = raw.chunks(65535).collect();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        zlib.push(u8::from(is_last));
        let len = chunk.len() as u16;
        let nlen = !len;
        zlib.extend_from_slice(&len.to_le_bytes());
        zlib.extend_from_slice(&nlen.to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut out = Vec::with_capacity(8 + 25 + zlib.len() + 12 + 12);
    out.extend_from_slice(b"\x89PNG\r\n\x1a\n");

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 2; // color type: RGB
    write_png_chunk(&mut out, b"IHDR", &ihdr);
    write_png_chunk(&mut out, b"IDAT", &zlib);
    write_png_chunk(&mut out, b"IEND", &[]);
    Some(out)
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc = crc32_update(0xFFFF_FFFF, chunk_type);
    crc = crc32_update(crc, data);
    out.extend_from_slice(&(!crc).to_be_bytes());
}

fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

fn adler32(data: &[u8]) -> u32 {
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for &byte in data {
        a = (a + u32::from(byte)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typing_indicator_animation_and_expiry() {
        let st = TechTypingState {
            active: true,
            sender: "Alice".to_string(),
            expires_at_ms: 5000,
        };
        assert!(st.is_visible(4000));
        assert!(!st.is_visible(6000));
        assert_eq!(st.indicator_text(0), "Alice is typing.");
        assert_eq!(st.indicator_text(1), "Alice is typing..");
        assert_eq!(st.indicator_text(2), "Alice is typing...");
        assert_eq!(st.indicator_text(3), "Alice is typing");
    }

    #[test]
    fn typing_throttle_debounces_and_flushes_stop() {
        let mut th = TypingThrottle::default();
        assert_eq!(th.should_send("", false, 0), None);
        assert_eq!(
            th.should_send("h", true, 100),
            Some(("h".to_string(), true))
        );
        assert_eq!(th.should_send("he", true, 200), None);
        assert_eq!(
            th.should_send("hel", true, 350),
            Some(("hel".to_string(), true))
        );
        assert_eq!(
            th.should_send("", false, 400),
            Some((String::new(), false))
        );
    }

    #[test]
    fn merges_optimistic_pending_messages() {
        let existing = vec![ChatMsgItem {
            id: "local-pending-1".to_string(),
            sender: "bob".to_string(),
            sender_role: "end_user".to_string(),
            message: "help".to_string(),
            ..Default::default()
        }];
        let loaded = parse_chat_history_json(
            r#"[{"id":"s1","sender":"Tech","senderRole":"technician","message":"On it"}]"#,
        )
        .unwrap();
        let merged = merge_chat_history(&existing, loaded);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[1].id, "local-pending-1");
    }

    #[test]
    fn encodes_valid_png_header_and_chunks() {
        let bgra = vec![255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 255, 255];
        let png = encode_bgra32_to_png(2, 2, &bgra).unwrap();
        assert_eq!(&png[0..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(&png[12..16], b"IHDR");
        assert!(png.ends_with(b"IEND\xaeB`\x82"));
    }
}
