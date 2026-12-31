//! Native filesystem browser (`fs_list` / `fs_op`) and VFT1 binary file transfer
//! engine (`ft_open_write`, `ft_open_read`, `ft_credit`, `ft_finish`, `ft_cancel`,
//! binary `VFT1` frames) built on `vitrine_core::vft1`.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde_json::json;
use vitrine_core::crypto::Sha256Hasher;
use vitrine_core::protocol::{
    AgentToServerMessage, FsListRequest, FsListResponse, FsOpRequest, FsOpResponse, FtAckMessage,
    FtCompleteMessage, FtCreditMessage, FtErrorMessage, FtFinishMessage, FtMetaMessage,
    FtOpenReadMessage, FtOpenWriteMessage, NativeFileItem,
};
use vitrine_core::vft1::{
    CreditFlowControl, Vft1Chunker, Vft1Frame, VFT1_DEFAULT_CHUNK_BYTES, VFT1_FLAG_EOF,
};
use vitrine_win_common::path_util::{is_protected_win_system_path, sanitize_identifier};

/// Handles `fs_list` request and returns `FsListResponse`.
#[must_use]
pub fn handle_fs_list(req: &FsListRequest) -> FsListResponse {
    let req_id = req
        .req_id
        .as_deref()
        .or(req.request_id.as_deref())
        .unwrap_or("")
        .to_string();
    let target = Path::new(req.path.trim());
    match fs::read_dir(target) {
        Ok(rd) => {
            let mut entries = Vec::new();
            for item in rd.flatten() {
                let path = item.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                let modified = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs().to_string())
                    .unwrap_or_default();
                let perms = if meta.permissions().readonly() {
                    "r--".to_string()
                } else {
                    "rw-".to_string()
                };
                entries.push(NativeFileItem {
                    name: item.file_name().to_string_lossy().into_owned(),
                    path: path.to_string_lossy().into_owned(),
                    size: if meta.is_dir() { 0 } else { meta.len() },
                    is_directory: meta.is_dir(),
                    modified,
                    permissions: perms,
                });
            }
            entries.sort_by(|a, b| {
                b.is_directory
                    .cmp(&a.is_directory)
                    .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            });
            FsListResponse {
                req_id,
                ok: true,
                entries: Some(entries),
                error: None,
            }
        }
        Err(e) => FsListResponse {
            req_id,
            ok: false,
            entries: None,
            error: Some(e.to_string()),
        },
    }
}

/// Handles `fs_op` (`stat`, `mkdir`, `delete`) with protected Windows system path
/// enforcement and symlink-safe deletion (`symlink_metadata` prevents traversing directory symlinks).
#[must_use]
pub fn handle_fs_op(req: &FsOpRequest) -> FsOpResponse {
    let req_id = req
        .req_id
        .as_deref()
        .or(req.request_id.as_deref())
        .unwrap_or("")
        .to_string();
    let path_str = req.path.trim();
    let path = Path::new(path_str);
    match req.op.trim().to_ascii_lowercase().as_str() {
        "stat" => match fs::symlink_metadata(path) {
            Ok(meta) => FsOpResponse {
                req_id,
                ok: true,
                stat: Some(json!({
                    "path": path_str,
                    "size": meta.len(),
                    "isDirectory": meta.is_dir(),
                    "isSymlink": meta.file_type().is_symlink(),
                })),
                error: None,
            },
            Err(e) => FsOpResponse {
                req_id,
                ok: false,
                stat: None,
                error: Some(e.to_string()),
            },
        },
        "mkdir" => match fs::create_dir_all(path) {
            Ok(()) => FsOpResponse {
                req_id,
                ok: true,
                stat: None,
                error: None,
            },
            Err(e) => FsOpResponse {
                req_id,
                ok: false,
                stat: None,
                error: Some(e.to_string()),
            },
        },
        "delete" | "rm" | "unlink" => {
            if is_protected_win_system_path(path_str) {
                return FsOpResponse {
                    req_id,
                    ok: false,
                    stat: None,
                    error: Some("Refusing deletion of protected Windows system path".to_string()),
                };
            }
            let is_real_dir = fs::symlink_metadata(path)
                .map(|m| m.is_dir() && !m.file_type().is_symlink())
                .unwrap_or(false);
            let res = if is_real_dir {
                fs::remove_dir_all(path)
            } else {
                fs::remove_file(path)
            };
            match res {
                Ok(()) => FsOpResponse {
                    req_id,
                    ok: true,
                    stat: None,
                    error: None,
                },
                Err(e) => FsOpResponse {
                    req_id,
                    ok: false,
                    stat: None,
                    error: Some(e.to_string()),
                },
            }
        }
        other => FsOpResponse {
            req_id,
            ok: false,
            stat: None,
            error: Some(format!("Unsupported fs_op '{other}'")),
        },
    }
}

struct WriteTransfer {
    dest_path: PathBuf,
    temp_path: PathBuf,
    file: File,
    expected_seq: u32,
    expected_offset: u64,
    bytes_written: u64,
    expected_sha256: Option<String>,
    hasher: Sha256Hasher,
    flow: CreditFlowControl,
}

struct ReadTransfer {
    file: File,
    remaining_bytes: Option<u64>,
    chunker: Vft1Chunker,
    flow: CreditFlowControl,
    eof_sent: bool,
}

/// Outbound messages emitted by VFT1 operations.
#[allow(clippy::large_enum_variant)]
pub enum VftOutbound {
    Json(AgentToServerMessage),
    Binary(Vec<u8>),
}

/// Stateful VFT1 binary file transfer manager supporting concurrent uploads and downloads
/// with strict sequential seq/offset validation, credit-bounded reads, and trailing SHA-256 verification.
#[derive(Default)]
pub struct WinVftManager {
    writes: HashMap<String, WriteTransfer>,
    reads: HashMap<String, ReadTransfer>,
}

impl WinVftManager {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn open_write(&mut self, msg: &FtOpenWriteMessage) -> Vec<VftOutbound> {
        let dest = PathBuf::from(msg.path.trim());
        if is_protected_win_system_path(msg.path.trim()) {
            return vec![VftOutbound::Json(AgentToServerMessage::FtAck(FtAckMessage {
                transfer_id: msg.transfer_id.clone(),
                ok: false,
                chunk_size: None,
                credits: None,
                credit_bytes: None,
                error: Some("Protected Windows system path cannot be overwritten".to_string()),
            }))];
        }
        if let Ok(meta) = fs::symlink_metadata(&dest) {
            if meta.file_type().is_symlink() {
                return vec![VftOutbound::Json(AgentToServerMessage::FtAck(FtAckMessage {
                    transfer_id: msg.transfer_id.clone(),
                    ok: false,
                    chunk_size: None,
                    credits: None,
                    credit_bytes: None,
                    error: Some("Refusing upload overwrite onto symlink/reparse point".to_string()),
                }))];
            }
        }
        if let Some(parent) = dest.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let safe_tid = sanitize_identifier(&msg.transfer_id, "vft", 32);
        let temp_name = format!(
            "{}.{safe_tid}.vitrine_vft_tmp",
            dest.file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default()
        );
        let temp_path = dest.with_file_name(temp_name);
        match OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&temp_path)
        {
            Ok(file) => {
                let chunk_size = msg
                    .chunk_size
                    .unwrap_or(VFT1_DEFAULT_CHUNK_BYTES)
                    .clamp(16 * 1024, VFT1_DEFAULT_CHUNK_BYTES);
                self.writes.insert(
                    msg.transfer_id.clone(),
                    WriteTransfer {
                        dest_path: dest,
                        temp_path,
                        file,
                        expected_seq: 0,
                        expected_offset: 0,
                        bytes_written: 0,
                        expected_sha256: msg.sha256.clone(),
                        hasher: Sha256Hasher::new(),
                        flow: CreditFlowControl::default(),
                    },
                );
                vec![VftOutbound::Json(AgentToServerMessage::FtAck(FtAckMessage {
                    transfer_id: msg.transfer_id.clone(),
                    ok: true,
                    chunk_size: Some(chunk_size),
                    credits: Some(8),
                    credit_bytes: Some((chunk_size * 8) as u64),
                    error: None,
                }))]
            }
            Err(e) => vec![VftOutbound::Json(AgentToServerMessage::FtAck(FtAckMessage {
                transfer_id: msg.transfer_id.clone(),
                ok: false,
                chunk_size: None,
                credits: None,
                credit_bytes: None,
                error: Some(e.to_string()),
            }))],
        }
    }

    pub fn on_vft1_frame(&mut self, frame: &Vft1Frame) -> Vec<VftOutbound> {
        let Some(tx) = self.writes.get_mut(&frame.transfer_id) else {
            return vec![VftOutbound::Json(AgentToServerMessage::FtError(
                FtErrorMessage {
                    transfer_id: frame.transfer_id.clone(),
                    error: "Unknown VFT1 transferId".to_string(),
                },
            ))];
        };

        // Strict sequential sequence and offset validation; abort & unlink temp file on mismatch
        if frame.seq != tx.expected_seq || frame.offset != tx.expected_offset {
            let err_msg = format!(
                "Out-of-order VFT1 frame (expected seq={} offset={}, got seq={} offset={})",
                tx.expected_seq, tx.expected_offset, frame.seq, frame.offset
            );
            if let Some(aborted) = self.writes.remove(&frame.transfer_id) {
                drop(aborted.file);
                let _ = fs::remove_file(&aborted.temp_path);
            }
            return vec![VftOutbound::Json(AgentToServerMessage::FtError(
                FtErrorMessage {
                    transfer_id: frame.transfer_id.clone(),
                    error: err_msg,
                },
            ))];
        }

        if let Err(e) = tx.file.write_all(&frame.payload) {
            if let Some(aborted) = self.writes.remove(&frame.transfer_id) {
                drop(aborted.file);
                let _ = fs::remove_file(&aborted.temp_path);
            }
            return vec![VftOutbound::Json(AgentToServerMessage::FtError(
                FtErrorMessage {
                    transfer_id: frame.transfer_id.clone(),
                    error: e.to_string(),
                },
            ))];
        }

        tx.hasher.update(&frame.payload);
        tx.expected_seq = tx.expected_seq.wrapping_add(1);
        tx.expected_offset = tx.expected_offset.saturating_add(frame.payload.len() as u64);
        tx.bytes_written = tx.bytes_written.saturating_add(frame.payload.len() as u64);

        let mut out = Vec::new();
        if let Some(grant) = tx.flow.record_received(frame.payload.len()) {
            out.push(VftOutbound::Json(AgentToServerMessage::FtCredit(
                FtCreditMessage {
                    transfer_id: frame.transfer_id.clone(),
                    credits: Some(grant.credits),
                    credit_bytes: Some(grant.credit_bytes),
                },
            )));
        }
        out
    }

    pub fn finish_write(&mut self, msg: &FtFinishMessage) -> Vec<VftOutbound> {
        let Some(mut tx) = self.writes.remove(&msg.transfer_id) else {
            return vec![VftOutbound::Json(AgentToServerMessage::FtComplete(
                FtCompleteMessage {
                    transfer_id: msg.transfer_id.clone(),
                    ok: Some(false),
                    bytes_written: None,
                    sha256: None,
                    verified: Some(false),
                    error: Some("Transfer not found".to_string()),
                },
            ))];
        };
        let _ = tx.file.flush();
        drop(tx.file);

        let actual_sha = tx.hasher.finalize_hex();
        if msg.total_bytes != tx.bytes_written {
            let _ = fs::remove_file(&tx.temp_path);
            return vec![VftOutbound::Json(AgentToServerMessage::FtComplete(
                FtCompleteMessage {
                    transfer_id: msg.transfer_id.clone(),
                    ok: Some(false),
                    bytes_written: Some(tx.bytes_written),
                    sha256: Some(actual_sha),
                    verified: Some(false),
                    error: Some(format!(
                        "Byte count mismatch (expected {}, wrote {})",
                        msg.total_bytes, tx.bytes_written
                    )),
                },
            ))];
        }

        let expected = msg
            .sha256
            .as_deref()
            .or(tx.expected_sha256.as_deref())
            .map(str::to_ascii_lowercase);
        let verified = expected.as_deref().is_none_or(|exp| exp == actual_sha);

        if !verified {
            let _ = fs::remove_file(&tx.temp_path);
            return vec![VftOutbound::Json(AgentToServerMessage::FtComplete(
                FtCompleteMessage {
                    transfer_id: msg.transfer_id.clone(),
                    ok: Some(false),
                    bytes_written: Some(tx.bytes_written),
                    sha256: Some(actual_sha),
                    verified: Some(false),
                    error: Some("SHA-256 verification failed".to_string()),
                },
            ))];
        }

        if let Err(e) = fs::rename(&tx.temp_path, &tx.dest_path) {
            let _ = fs::remove_file(&tx.temp_path);
            return vec![VftOutbound::Json(AgentToServerMessage::FtComplete(
                FtCompleteMessage {
                    transfer_id: msg.transfer_id.clone(),
                    ok: Some(false),
                    bytes_written: Some(tx.bytes_written),
                    sha256: Some(actual_sha),
                    verified: Some(false),
                    error: Some(e.to_string()),
                },
            ))];
        }

        vec![VftOutbound::Json(AgentToServerMessage::FtComplete(
            FtCompleteMessage {
                transfer_id: msg.transfer_id.clone(),
                ok: Some(true),
                bytes_written: Some(tx.bytes_written),
                sha256: Some(actual_sha),
                verified: Some(true),
                error: None,
            },
        ))]
    }

    pub fn open_read(&mut self, msg: &FtOpenReadMessage) -> Vec<VftOutbound> {
        let path = Path::new(msg.path.trim());
        let meta = match fs::symlink_metadata(path) {
            Ok(m) if m.is_file() && !m.file_type().is_symlink() => m,
            Ok(_) => {
                return vec![VftOutbound::Json(AgentToServerMessage::FtMeta(FtMetaMessage {
                    transfer_id: msg.transfer_id.clone(),
                    ok: false,
                    size: None,
                    total_size: None,
                    sha256: None,
                    error: Some("Path is not a regular non-symlink file".to_string()),
                }))];
            }
            Err(e) => {
                return vec![VftOutbound::Json(AgentToServerMessage::FtMeta(FtMetaMessage {
                    transfer_id: msg.transfer_id.clone(),
                    ok: false,
                    size: None,
                    total_size: None,
                    sha256: None,
                    error: Some(e.to_string()),
                }))];
            }
        };
        let mut file = match File::open(path) {
            Ok(f) => f,
            Err(e) => {
                return vec![VftOutbound::Json(AgentToServerMessage::FtMeta(FtMetaMessage {
                    transfer_id: msg.transfer_id.clone(),
                    ok: false,
                    size: None,
                    total_size: None,
                    sha256: None,
                    error: Some(e.to_string()),
                }))];
            }
        };
        let start_offset = msg.offset.unwrap_or(0);
        if start_offset > 0 && file.seek(SeekFrom::Start(start_offset)).is_err() {
            return vec![VftOutbound::Json(AgentToServerMessage::FtMeta(FtMetaMessage {
                transfer_id: msg.transfer_id.clone(),
                ok: false,
                size: None,
                total_size: None,
                sha256: None,
                error: Some("Failed seeking file offset".to_string()),
            }))];
        }
        let Ok(chunker) = Vft1Chunker::with_default_chunk_size(&msg.transfer_id, start_offset)
        else {
            return vec![VftOutbound::Json(AgentToServerMessage::FtMeta(FtMetaMessage {
                transfer_id: msg.transfer_id.clone(),
                ok: false,
                size: None,
                total_size: None,
                sha256: None,
                error: Some("Invalid transferId".to_string()),
            }))];
        };
        let remaining_bytes = msg.length;
        let initial_credits = msg.initial_credits.unwrap_or(4);
        self.reads.insert(
            msg.transfer_id.clone(),
            ReadTransfer {
                file,
                remaining_bytes,
                chunker,
                flow: CreditFlowControl::new(initial_credits, 0),
                eof_sent: false,
            },
        );
        // Omit sha256 in ft_meta (avoids TOCTOU re-open and handles ranged reads accurately);
        // trailing ft_complete carries the exact streamed chunker SHA-256.
        let mut out = vec![VftOutbound::Json(AgentToServerMessage::FtMeta(FtMetaMessage {
            transfer_id: msg.transfer_id.clone(),
            ok: true,
            size: Some(meta.len()),
            total_size: Some(meta.len()),
            sha256: None,
            error: None,
        }))];
        out.extend(self.pump_read(&msg.transfer_id));
        out
    }

    pub fn on_credit(&mut self, msg: &FtCreditMessage) -> Vec<VftOutbound> {
        if let Some(rd) = self.reads.get_mut(&msg.transfer_id) {
            if let Some(b) = msg.credit_bytes {
                rd.flow.grant_bytes(b);
            }
            if let Some(c) = msg.credits {
                rd.flow.grant_chunks(c);
            }
            return self.pump_read(&msg.transfer_id);
        }
        Vec::new()
    }

    pub fn cancel(&mut self, transfer_id: &str) {
        if let Some(w) = self.writes.remove(transfer_id) {
            drop(w.file);
            let _ = fs::remove_file(&w.temp_path);
        }
        self.reads.remove(transfer_id);
    }

    fn pump_read(&mut self, transfer_id: &str) -> Vec<VftOutbound> {
        let mut out = Vec::new();
        let mut finished_ok = false;
        let mut failed = false;

        if let Some(rd) = self.reads.get_mut(transfer_id) {
            while !rd.eof_sent {
                let max_by_credit = if rd.flow.is_byte_credit_mode() {
                    let avail = rd.flow.available_bytes();
                    if avail == 0 {
                        break;
                    }
                    (avail as usize).min(VFT1_DEFAULT_CHUNK_BYTES)
                } else {
                    if rd.flow.available_chunks() == 0 {
                        break;
                    }
                    VFT1_DEFAULT_CHUNK_BYTES
                };

                let to_read = match rd.remaining_bytes {
                    Some(0) => 0,
                    Some(rem) => (rem as usize).min(max_by_credit),
                    None => max_by_credit,
                };

                let mut buf = vec![0u8; to_read];
                let mut filled = 0usize;
                let mut hit_eof = to_read == 0;
                while filled < to_read {
                    match rd.file.read(&mut buf[filled..]) {
                        Ok(0) => {
                            hit_eof = true;
                            break;
                        }
                        Ok(n) => filled += n,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(e) => {
                            out.push(VftOutbound::Json(AgentToServerMessage::FtError(
                                FtErrorMessage {
                                    transfer_id: transfer_id.to_string(),
                                    error: e.to_string(),
                                },
                            )));
                            failed = true;
                            break;
                        }
                    }
                }
                if failed {
                    break;
                }
                buf.truncate(filled);
                if let Some(rem) = &mut rd.remaining_bytes {
                    *rem = rem.saturating_sub(filled as u64);
                    if *rem == 0 {
                        hit_eof = true;
                    }
                }

                if rd.flow.consume(filled).is_err() {
                    break;
                }

                let frames = rd.chunker.chunk_slice(&buf, hit_eof);
                for frame in frames {
                    let is_eof = (frame.flags & VFT1_FLAG_EOF) != 0;
                    if let Ok(encoded) = frame.encode() {
                        out.push(VftOutbound::Binary(encoded));
                    }
                    if is_eof {
                        rd.eof_sent = true;
                        finished_ok = true;
                    }
                }
            }
        }

        if failed {
            self.reads.remove(transfer_id);
        } else if finished_ok {
            if let Some(rd) = self.reads.remove(transfer_id) {
                let bytes = rd.chunker.bytes_emitted();
                let sha = rd.chunker.finalize_sha256_hex();
                out.push(VftOutbound::Json(AgentToServerMessage::FtComplete(
                    FtCompleteMessage {
                        transfer_id: transfer_id.to_string(),
                        ok: Some(true),
                        bytes_written: Some(bytes),
                        sha256: Some(sha),
                        verified: Some(true),
                        error: None,
                    },
                )));
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vitrine_core::vft1::{decode_vft1_frame, encode_vft1_frame};

    #[test]
    fn fs_list_vft1_write_read_out_of_order_and_trailing_complete() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("uploaded.bin");
        let payload = b"hello vitrine vft1 windows companion";
        let expected_sha = vitrine_core::crypto::sha256_hex(payload);

        let mut mgr = WinVftManager::new();
        let ack = mgr.open_write(&FtOpenWriteMessage {
            transfer_id: "t1".into(),
            path: target.to_string_lossy().into_owned(),
            size: payload.len() as u64,
            total_size: Some(payload.len() as u64),
            sha256: Some(expected_sha.clone()),
            chunk_size: None,
        });
        assert_eq!(ack.len(), 1);

        let raw_frame = encode_vft1_frame("t1", VFT1_FLAG_EOF, 0, 0, payload).unwrap();
        let decoded = decode_vft1_frame(&raw_frame).unwrap();
        let _ = mgr.on_vft1_frame(&decoded);
        let done = mgr.finish_write(&FtFinishMessage {
            transfer_id: "t1".into(),
            total_bytes: payload.len() as u64,
            total_chunks: 1,
            sha256: Some(expected_sha.clone()),
        });
        assert_eq!(done.len(), 1);
        assert_eq!(fs::read(&target).unwrap(), payload);

        // Out-of-order seq must abort cleanly
        let bad_target = dir.path().join("ooo.bin");
        let _ = mgr.open_write(&FtOpenWriteMessage {
            transfer_id: "t-ooo".into(),
            path: bad_target.to_string_lossy().into_owned(),
            size: 10,
            total_size: Some(10),
            sha256: None,
            chunk_size: None,
        });
        let ooo_frame = decode_vft1_frame(&encode_vft1_frame("t-ooo", 0, 5, 0, b"bad").unwrap()).unwrap();
        let ooo_res = mgr.on_vft1_frame(&ooo_frame);
        assert!(matches!(
            ooo_res.first(),
            Some(VftOutbound::Json(AgentToServerMessage::FtError(_)))
        ));

        // Download read must omit sha256 in ft_meta and emit trailing ft_complete with exact SHA-256
        let read_out = mgr.open_read(&FtOpenReadMessage {
            transfer_id: "r1".into(),
            path: target.to_string_lossy().into_owned(),
            offset: Some(0),
            length: None,
            initial_credits: Some(4),
        });
        assert!(matches!(
            read_out.first(),
            Some(VftOutbound::Json(AgentToServerMessage::FtMeta(m))) if m.ok && m.sha256.is_none()
        ));
        assert!(matches!(
            read_out.last(),
            Some(VftOutbound::Json(AgentToServerMessage::FtComplete(c))) if c.sha256.as_deref() == Some(expected_sha.as_str())
        ));

        let list_res = handle_fs_list(&FsListRequest {
            req_id: Some("r1".into()),
            request_id: None,
            path: dir.path().to_string_lossy().into_owned(),
        });
        assert!(list_res.ok);
        assert_eq!(list_res.entries.unwrap().len(), 1);
    }
}
