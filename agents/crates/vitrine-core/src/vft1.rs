//! Byte-exact VFT1 binary file transfer framing, 256 KiB chunking,
//! credit-based flow control, and path-traversal containment.
//!
//! Matches `backend/src/services/agent/socketHub.ts` byte-for-byte:
//! `[4B "VFT1"][1B flags][1B tidLen][tidLen B transferId][4B seq u32 BE][8B offset u64 BE][payload]`

use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use thiserror::Error;

use crate::crypto::Sha256Hasher;

pub const VFT1_MAGIC: [u8; 4] = *b"VFT1";
pub const VFT1_FLAG_EOF: u8 = 0x01;
pub const VFT1_MIN_CHUNK_BYTES: usize = 128 * 1024;
pub const VFT1_DEFAULT_CHUNK_BYTES: usize = 256 * 1024;
pub const VFT1_MAX_CHUNK_BYTES: usize = 256 * 1024;
pub const VFT1_MAX_FRAME_BYTES: usize = 2 * 1024 * 1024;
pub const VFT1_MAX_TID_LEN: usize = 128;
pub const VFT1_FIXED_HEADER_BYTES: usize = 18;

#[derive(Debug, Error)]
pub enum Vft1Error {
    #[error("VFT1 frame too short: need at least {min} bytes, got {actual}")]
    FrameTooShort { min: usize, actual: usize },
    #[error("invalid VFT1 magic header: {0:?}")]
    InvalidMagic([u8; 4]),
    #[error("invalid VFT1 transferId length: {0} (must be 1..={VFT1_MAX_TID_LEN})")]
    InvalidTransferIdLength(usize),
    #[error("VFT1 transferId is not valid UTF-8")]
    InvalidTransferIdUtf8,
    #[error("VFT1 payload exceeds max frame size ({0} > {VFT1_MAX_FRAME_BYTES})")]
    PayloadTooLarge(usize),
    #[error("invalid VFT1 chunk size: {0} (must be 1..={VFT1_MAX_CHUNK_BYTES})")]
    InvalidChunkSize(usize),
    #[error("insufficient VFT1 flow-control credits for {needed} bytes")]
    InsufficientCredits { needed: usize },
    #[error("path traversal or disallowed path rejected: {0}")]
    PathTraversal(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Binary VFT1 file-transfer frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vft1Frame {
    pub transfer_id: String,
    pub flags: u8,
    pub seq: u32,
    pub offset: u64,
    pub payload: Vec<u8>,
}

impl Vft1Frame {
    #[must_use]
    pub const fn is_eof(&self) -> bool {
        (self.flags & VFT1_FLAG_EOF) != 0
    }

    pub fn encode(&self) -> Result<Vec<u8>, Vft1Error> {
        encode_vft1_frame(
            &self.transfer_id,
            self.flags,
            self.seq,
            self.offset,
            &self.payload,
        )
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Vft1Error> {
        decode_vft1_frame(bytes)
    }
}

/// Encodes a VFT1 frame:
/// `[4B "VFT1"][1B flags][1B tidLen][tidLen B transferId][4B seq u32 BE][8B offset u64 BE][payload]`
pub fn encode_vft1_frame(
    transfer_id: &str,
    flags: u8,
    seq: u32,
    offset: u64,
    payload: &[u8],
) -> Result<Vec<u8>, Vft1Error> {
    let tid = transfer_id.as_bytes();
    if tid.is_empty() || tid.len() > VFT1_MAX_TID_LEN {
        return Err(Vft1Error::InvalidTransferIdLength(tid.len()));
    }
    if payload.len() > VFT1_MAX_FRAME_BYTES {
        return Err(Vft1Error::PayloadTooLarge(payload.len()));
    }

    let mut out = Vec::with_capacity(VFT1_FIXED_HEADER_BYTES + tid.len() + payload.len());
    out.extend_from_slice(&VFT1_MAGIC);
    out.push(flags);
    out.push(tid.len() as u8);
    out.extend_from_slice(tid);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&offset.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decodes a VFT1 frame from raw bytes.
pub fn decode_vft1_frame(bytes: &[u8]) -> Result<Vft1Frame, Vft1Error> {
    if bytes.len() < VFT1_FIXED_HEADER_BYTES {
        return Err(Vft1Error::FrameTooShort {
            min: VFT1_FIXED_HEADER_BYTES,
            actual: bytes.len(),
        });
    }
    let magic: [u8; 4] = bytes[0..4].try_into().unwrap();
    if magic != VFT1_MAGIC {
        return Err(Vft1Error::InvalidMagic(magic));
    }
    let flags = bytes[4];
    let tid_len = bytes[5] as usize;
    if tid_len == 0 || tid_len > VFT1_MAX_TID_LEN {
        return Err(Vft1Error::InvalidTransferIdLength(tid_len));
    }
    let header_len = VFT1_FIXED_HEADER_BYTES + tid_len;
    if bytes.len() < header_len {
        return Err(Vft1Error::FrameTooShort {
            min: header_len,
            actual: bytes.len(),
        });
    }
    let transfer_id = std::str::from_utf8(&bytes[6..6 + tid_len])
        .map_err(|_| Vft1Error::InvalidTransferIdUtf8)?
        .to_string();
    let seq_off = 6 + tid_len;
    let seq = u32::from_be_bytes([
        bytes[seq_off],
        bytes[seq_off + 1],
        bytes[seq_off + 2],
        bytes[seq_off + 3],
    ]);
    let off_off = 10 + tid_len;
    let offset = u64::from_be_bytes([
        bytes[off_off],
        bytes[off_off + 1],
        bytes[off_off + 2],
        bytes[off_off + 3],
        bytes[off_off + 4],
        bytes[off_off + 5],
        bytes[off_off + 6],
        bytes[off_off + 7],
    ]);
    let payload = &bytes[header_len..];
    if payload.len() > VFT1_MAX_FRAME_BYTES {
        return Err(Vft1Error::PayloadTooLarge(payload.len()));
    }
    Ok(Vft1Frame {
        transfer_id,
        flags,
        seq,
        offset,
        payload: payload.to_vec(),
    })
}

/// Streaming 256 KiB VFT1 chunker with sequence/offset tracking and incremental SHA-256.
#[derive(Debug, Clone)]
pub struct Vft1Chunker {
    transfer_id: String,
    chunk_size: usize,
    next_seq: u32,
    next_offset: u64,
    bytes_emitted: u64,
    eof_emitted: bool,
    hasher: Sha256Hasher,
}

impl Vft1Chunker {
    pub fn new(transfer_id: impl Into<String>, chunk_size: usize, start_offset: u64) -> Result<Self, Vft1Error> {
        let transfer_id = transfer_id.into();
        if transfer_id.is_empty() || transfer_id.len() > VFT1_MAX_TID_LEN {
            return Err(Vft1Error::InvalidTransferIdLength(transfer_id.len()));
        }
        if chunk_size == 0 || chunk_size > VFT1_MAX_CHUNK_BYTES {
            return Err(Vft1Error::InvalidChunkSize(chunk_size));
        }
        Ok(Self {
            transfer_id,
            chunk_size,
            next_seq: 0,
            next_offset: start_offset,
            bytes_emitted: 0,
            eof_emitted: false,
            hasher: Sha256Hasher::new(),
        })
    }

    pub fn with_default_chunk_size(
        transfer_id: impl Into<String>,
        start_offset: u64,
    ) -> Result<Self, Vft1Error> {
        Self::new(transfer_id, VFT1_DEFAULT_CHUNK_BYTES, start_offset)
    }

    #[must_use]
    pub const fn chunk_size(&self) -> usize {
        self.chunk_size
    }

    #[must_use]
    pub const fn next_seq(&self) -> u32 {
        self.next_seq
    }

    #[must_use]
    pub const fn next_offset(&self) -> u64 {
        self.next_offset
    }

    #[must_use]
    pub const fn bytes_emitted(&self) -> u64 {
        self.bytes_emitted
    }

    /// Splits a contiguous byte slice into VFT1 frames of up to `chunk_size` bytes.
    pub fn chunk_slice(&mut self, data: &[u8], emit_eof: bool) -> Vec<Vft1Frame> {
        let mut frames = Vec::new();
        if data.is_empty() {
            if emit_eof && !self.eof_emitted {
                self.eof_emitted = true;
                frames.push(Vft1Frame {
                    transfer_id: self.transfer_id.clone(),
                    flags: VFT1_FLAG_EOF,
                    seq: self.next_seq,
                    offset: self.next_offset,
                    payload: Vec::new(),
                });
                self.next_seq = self.next_seq.wrapping_add(1);
            }
            return frames;
        }

        let total_chunks = data.len().div_ceil(self.chunk_size);
        for (idx, chunk) in data.chunks(self.chunk_size).enumerate() {
            let is_last = emit_eof && idx + 1 == total_chunks;
            let flags = if is_last {
                self.eof_emitted = true;
                VFT1_FLAG_EOF
            } else {
                0
            };
            self.hasher.update(chunk);
            frames.push(Vft1Frame {
                transfer_id: self.transfer_id.clone(),
                flags,
                seq: self.next_seq,
                offset: self.next_offset,
                payload: chunk.to_vec(),
            });
            self.next_seq = self.next_seq.wrapping_add(1);
            self.next_offset = self.next_offset.saturating_add(chunk.len() as u64);
            self.bytes_emitted = self.bytes_emitted.saturating_add(chunk.len() as u64);
        }
        frames
    }

    /// Reads the next chunk (up to `chunk_size` bytes) from `reader`.
    /// Sets `VFT1_FLAG_EOF` when the underlying reader reaches EOF.
    /// Returns `Ok(None)` once the EOF frame has already been emitted.
    pub fn next_frame_from_reader<R: Read>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<Vft1Frame>, Vft1Error> {
        if self.eof_emitted {
            return Ok(None);
        }
        let mut buf = vec![0u8; self.chunk_size];
        let mut filled = 0usize;
        let mut hit_eof = false;
        while filled < self.chunk_size {
            match reader.read(&mut buf[filled..]) {
                Ok(0) => {
                    hit_eof = true;
                    break;
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Vft1Error::Io(e)),
            }
        }
        buf.truncate(filled);
        if !buf.is_empty() {
            self.hasher.update(&buf);
        }
        let flags = if hit_eof {
            self.eof_emitted = true;
            VFT1_FLAG_EOF
        } else {
            0
        };
        let frame = Vft1Frame {
            transfer_id: self.transfer_id.clone(),
            flags,
            seq: self.next_seq,
            offset: self.next_offset,
            payload: buf,
        };
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_offset = self.next_offset.saturating_add(filled as u64);
        self.bytes_emitted = self.bytes_emitted.saturating_add(filled as u64);
        Ok(Some(frame))
    }

    #[must_use]
    pub fn finalize_sha256_hex(self) -> String {
        self.hasher.finalize_hex()
    }
}

/// Credit replenishment grant to emit via `ft_credit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CreditReplenish {
    pub credits: u64,
    pub credit_bytes: u64,
}

/// VFT1 flow-control tracker supporting both chunk-credit and byte-credit modes,
/// matching `socketHub.ts` upload and download credit accounting.
#[derive(Debug, Clone)]
pub struct CreditFlowControl {
    chunk_credits: u64,
    byte_credits: u64,
    byte_credit_mode: bool,
    uncredited_chunks: u64,
    uncredited_bytes: u64,
    replenish_chunk_threshold: u64,
    replenish_byte_threshold: u64,
}

impl Default for CreditFlowControl {
    fn default() -> Self {
        Self::new(0, 0)
    }
}

impl CreditFlowControl {
    #[must_use]
    pub const fn new(initial_chunks: u64, initial_bytes: u64) -> Self {
        Self {
            chunk_credits: initial_chunks,
            byte_credits: initial_bytes,
            byte_credit_mode: initial_bytes > 0,
            uncredited_chunks: 0,
            uncredited_bytes: 0,
            replenish_chunk_threshold: 2,
            replenish_byte_threshold: VFT1_DEFAULT_CHUNK_BYTES as u64,
        }
    }

    pub fn grant_chunks(&mut self, credits: u64) {
        self.chunk_credits = self.chunk_credits.saturating_add(credits);
    }

    pub fn grant_bytes(&mut self, credit_bytes: u64) {
        if credit_bytes > 0 {
            self.byte_credit_mode = true;
            self.byte_credits = self.byte_credits.saturating_add(credit_bytes);
        }
    }

    #[must_use]
    pub const fn is_byte_credit_mode(&self) -> bool {
        self.byte_credit_mode
    }

    #[must_use]
    pub const fn available_chunks(&self) -> u64 {
        self.chunk_credits
    }

    #[must_use]
    pub const fn available_bytes(&self) -> u64 {
        self.byte_credits
    }

    #[must_use]
    pub fn can_send(&self, payload_bytes: usize) -> bool {
        if self.byte_credit_mode {
            self.byte_credits >= payload_bytes as u64
        } else {
            self.chunk_credits > 0
        }
    }

    pub fn consume(&mut self, payload_bytes: usize) -> Result<(), Vft1Error> {
        if !self.can_send(payload_bytes) {
            return Err(Vft1Error::InsufficientCredits {
                needed: payload_bytes,
            });
        }
        if self.byte_credit_mode {
            self.byte_credits -= payload_bytes as u64;
        } else {
            self.chunk_credits -= 1;
        }
        Ok(())
    }

    /// Receiver-side credit tracking: records a received frame and returns a
    /// `CreditReplenish` grant once `>= 256 KiB` or `>= 2` chunks have accumulated.
    pub fn record_received(&mut self, payload_bytes: usize) -> Option<CreditReplenish> {
        self.uncredited_chunks = self.uncredited_chunks.saturating_add(1);
        self.uncredited_bytes = self.uncredited_bytes.saturating_add(payload_bytes as u64);
        if self.uncredited_bytes >= self.replenish_byte_threshold
            || self.uncredited_chunks >= self.replenish_chunk_threshold
        {
            self.flush_replenish()
        } else {
            None
        }
    }

    /// Flushes any pending receiver-side uncredited chunks/bytes.
    pub fn flush_replenish(&mut self) -> Option<CreditReplenish> {
        if self.uncredited_chunks == 0 && self.uncredited_bytes == 0 {
            return None;
        }
        let grant = CreditReplenish {
            credits: self.uncredited_chunks.max(1),
            credit_bytes: self.uncredited_bytes,
        };
        self.uncredited_chunks = 0;
        self.uncredited_bytes = 0;
        Some(grant)
    }
}

/// Validates a relative path string, rejecting NUL bytes, traversal (`..`), absolute roots,
/// Windows drive/UNC prefixes, and NTFS alternate data streams.
pub fn validate_relative_path(raw: &str) -> Result<PathBuf, Vft1Error> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(Vft1Error::PathTraversal(raw.to_string()));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(Vft1Error::PathTraversal(raw.to_string()));
    }
    // Reject Windows drive prefix (C:...) or NTFS alternate data streams (foo:bar)
    if raw.contains(':') {
        return Err(Vft1Error::PathTraversal(raw.to_string()));
    }
    let normalized = raw.replace('\\', "/");
    let mut clean = PathBuf::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(Vft1Error::PathTraversal(raw.to_string()));
        }
        clean.push(seg);
    }
    if clean.as_os_str().is_empty() {
        return Err(Vft1Error::PathTraversal(raw.to_string()));
    }
    Ok(clean)
}

/// Resolves `requested` strictly inside `root`, defeating both lexical `..` traversal
/// and symlink escapes (including when leaf components do not yet exist for uploads).
pub fn contain_path(root: &Path, requested: &Path) -> Result<PathBuf, Vft1Error> {
    let req_str = requested.to_string_lossy();
    if req_str.contains('\0') {
        return Err(Vft1Error::PathTraversal(req_str.into_owned()));
    }

    let canonical_root = root.canonicalize()?;
    if !canonical_root.is_dir() {
        return Err(Vft1Error::PathTraversal(format!(
            "containment root is not a directory: {}",
            root.display()
        )));
    }

    // Build lexical candidate without allowing any component to escape root
    let mut rel_parts: Vec<std::ffi::OsString> = Vec::new();
    let effective_rel = if requested.is_absolute() {
        if let Ok(stripped) = requested.strip_prefix(&canonical_root) {
            stripped
        } else if let Ok(stripped) = requested.strip_prefix(root) {
            stripped
        } else {
            return Err(Vft1Error::PathTraversal(req_str.into_owned()));
        }
    } else {
        requested
    };

    for comp in effective_rel.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s.contains("..") && s == ".." {
                    return Err(Vft1Error::PathTraversal(req_str.into_owned()));
                }
                rel_parts.push(seg.to_os_string());
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(Vft1Error::PathTraversal(req_str.into_owned()));
            }
        }
    }

    // Walk component-by-component, canonicalizing every existing prefix to defeat symlink escapes
    let mut current = canonical_root.clone();
    let mut existing_prefix_done = false;
    for part in rel_parts {
        current.push(&part);
        if !existing_prefix_done {
            match current.canonicalize() {
                Ok(resolved) => {
                    if !resolved.starts_with(&canonical_root) {
                        return Err(Vft1Error::PathTraversal(req_str.into_owned()));
                    }
                    current = resolved;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    existing_prefix_done = true;
                }
                Err(e) => return Err(Vft1Error::Io(e)),
            }
        }
    }

    if !current.starts_with(&canonical_root) {
        return Err(Vft1Error::PathTraversal(req_str.into_owned()));
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn vft1_frame_exact_wire_format() {
        let payload = b"chunk-data-bytes".to_vec();
        let encoded = encode_vft1_frame("ftu-12345678", VFT1_FLAG_EOF, 7, 1_048_576, &payload).unwrap();
        assert_eq!(&encoded[0..4], b"VFT1");
        assert_eq!(encoded[4], VFT1_FLAG_EOF);
        assert_eq!(encoded[5], 12);
        assert_eq!(&encoded[6..18], b"ftu-12345678");
        assert_eq!(u32::from_be_bytes(encoded[18..22].try_into().unwrap()), 7);
        assert_eq!(
            u64::from_be_bytes(encoded[22..30].try_into().unwrap()),
            1_048_576
        );
        assert_eq!(&encoded[30..], payload.as_slice());

        let decoded = decode_vft1_frame(&encoded).unwrap();
        assert_eq!(decoded.transfer_id, "ftu-12345678");
        assert!(decoded.is_eof());
        assert_eq!(decoded.seq, 7);
        assert_eq!(decoded.offset, 1_048_576);
        assert_eq!(decoded.payload, payload);
    }

    #[test]
    fn chunker_splits_256k_and_computes_sha256() {
        let data = vec![0x5Au8; VFT1_DEFAULT_CHUNK_BYTES * 2 + 123];
        let mut cursor = Cursor::new(&data);
        let mut chunker = Vft1Chunker::with_default_chunk_size("ftd-abc", 0).unwrap();

        let mut frames = Vec::new();
        while let Some(frame) = chunker.next_frame_from_reader(&mut cursor).unwrap() {
            frames.push(frame);
        }
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].payload.len(), VFT1_DEFAULT_CHUNK_BYTES);
        assert_eq!(frames[0].seq, 0);
        assert_eq!(frames[0].offset, 0);
        assert!(!frames[0].is_eof());

        assert_eq!(frames[1].payload.len(), VFT1_DEFAULT_CHUNK_BYTES);
        assert_eq!(frames[1].seq, 1);
        assert_eq!(frames[1].offset, VFT1_DEFAULT_CHUNK_BYTES as u64);
        assert!(!frames[1].is_eof());

        assert_eq!(frames[2].payload.len(), 123);
        assert_eq!(frames[2].seq, 2);
        assert_eq!(frames[2].offset, (VFT1_DEFAULT_CHUNK_BYTES * 2) as u64);
        assert!(frames[2].is_eof());

        assert_eq!(chunker.bytes_emitted(), data.len() as u64);
        assert_eq!(chunker.finalize_sha256_hex(), crate::crypto::sha256_hex(&data));
    }

    #[test]
    fn credit_flow_control_chunk_and_byte_modes() {
        let mut fc = CreditFlowControl::new(2, 0);
        assert!(!fc.is_byte_credit_mode());
        assert!(fc.can_send(VFT1_DEFAULT_CHUNK_BYTES));
        fc.consume(VFT1_DEFAULT_CHUNK_BYTES).unwrap();
        fc.consume(VFT1_DEFAULT_CHUNK_BYTES).unwrap();
        assert!(!fc.can_send(1));
        assert!(fc.consume(1).is_err());

        // Switching to byte-credit mode
        fc.grant_bytes(512 * 1024);
        assert!(fc.is_byte_credit_mode());
        fc.consume(256 * 1024).unwrap();
        assert_eq!(fc.available_bytes(), 256 * 1024);
        assert!(!fc.can_send(256 * 1024 + 1));

        // Receiver replenishment
        let mut rx = CreditFlowControl::default();
        assert!(rx.record_received(64 * 1024).is_none());
        let grant = rx.record_received(64 * 1024).unwrap();
        assert_eq!(grant.credits, 2);
        assert_eq!(grant.credit_bytes, 128 * 1024);
    }

    #[test]
    fn path_traversal_and_symlink_containment() {
        assert!(validate_relative_path("../etc/passwd").is_err());
        assert!(validate_relative_path("a\\..\\b").is_err());
        assert!(validate_relative_path("/etc/passwd").is_err());
        assert!(validate_relative_path("C:\\Windows\\win.ini").is_err());
        assert!(validate_relative_path("file.txt:stream").is_err());
        assert_eq!(
            validate_relative_path("sub/dir/file.bin").unwrap(),
            PathBuf::from("sub/dir/file.bin")
        );

        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), b"top-secret").unwrap();

        let ok_new = contain_path(root.path(), Path::new("nested/new-file.txt")).unwrap();
        assert!(ok_new.starts_with(root.path().canonicalize().unwrap()));

        assert!(contain_path(root.path(), Path::new("../outside.txt")).is_err());
        assert!(contain_path(root.path(), outside.path()).is_err());

        #[cfg(unix)]
        {
            let link = root.path().join("escape");
            std::os::unix::fs::symlink(outside.path(), &link).unwrap();
            assert!(contain_path(root.path(), Path::new("escape/secret.txt")).is_err());
            assert!(contain_path(root.path(), Path::new("escape/new.txt")).is_err());
        }
    }
}
