use std::io::{Read, Write};

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use napi::bindgen_prelude::{BigInt, Buffer, Error, Result, Status};
use napi_derive::napi;
use sha2::{Digest, Sha256};

const VRMMENC2_MAGIC: &[u8; 8] = b"VRMMENC2";
const VRMMENC2_FRAME_HEADER_BYTES: usize = 25;
const VH26_MAGIC: &[u8; 4] = b"VH26";
const VVID_MAGIC: &[u8; 4] = b"VVID";
const VMF1_MAGIC: &[u8; 4] = b"VMF1";
const VMF2_MAGIC: &[u8; 4] = b"VMF2";
const VFT1_MAGIC: &[u8; 4] = b"VFT1";
const DEFAULT_MAX_GUNZIP_BYTES: usize = 256 * 1024 * 1024;
const MAX_VFT1_TID_LEN: usize = 128;

fn invalid_arg(msg: impl Into<String>) -> Error {
    Error::new(Status::InvalidArg, msg.into())
}

fn generic_err(msg: impl Into<String>) -> Error {
    Error::new(Status::GenericFailure, msg.into())
}

fn clamp_u16_dim(val: i32) -> u16 {
    val.clamp(1, 65535) as u16
}

fn derive_vrmmenc2_nonce(base_nonce: &[u8], chunk_index: u32) -> Result<[u8; 12]> {
    if base_nonce.len() != 12 {
        return Err(invalid_arg(format!(
            "VRMMENC2 baseNonce must be 12 bytes, got {}",
            base_nonce.len()
        )));
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(base_nonce);
    let idx_be = (chunk_index as u64).to_be_bytes();
    for j in 0..8 {
        nonce[4 + j] ^= idx_be[j];
    }
    Ok(nonce)
}

fn build_vrmmenc2_aad(chunk_index: u32, is_final: bool) -> [u8; 17] {
    let mut aad = [0u8; 17];
    aad[0..8].copy_from_slice(VRMMENC2_MAGIC);
    aad[8..16].copy_from_slice(&(chunk_index as u64).to_be_bytes());
    aad[16] = if is_final { 1 } else { 0 };
    aad
}

fn codec_name_from_id(codec_id: u8) -> Option<&'static str> {
    match codec_id {
        1 => Some("h264"),
        2 => Some("vp9"),
        3 => Some("av1"),
        _ => None,
    }
}

/// Encrypts a single VRMMENC2 chunk matching `encryptVrmmenc2Frame` byte-for-byte.
/// Frame layout: chunkIndexBE (4B) | isFinal (1B) | ciphertextLenBE (4B) | authTag (16B) | ciphertext
#[napi]
pub fn vrmmenc2_encrypt_chunk(
    key: Buffer,
    base_nonce: Buffer,
    chunk_index: u32,
    is_final: bool,
    plaintext: Buffer,
) -> Result<Buffer> {
    let key_bytes = key.as_ref();
    if key_bytes.len() != 32 {
        return Err(invalid_arg(format!(
            "VRMMENC2 key must be 32 bytes, got {}",
            key_bytes.len()
        )));
    }
    let nonce_bytes = derive_vrmmenc2_nonce(base_nonce.as_ref(), chunk_index)?;
    let aad = build_vrmmenc2_aad(chunk_index, is_final);

    let pt_bytes = plaintext.as_ref();
    let ct_len = u32::try_from(pt_bytes.len())
        .map_err(|_| invalid_arg("VRMMENC2 plaintext chunk exceeds u32 max length"))?;

    let cipher = Aes256Gcm::new_from_slice(key_bytes)
        .map_err(|_| invalid_arg("Invalid AES-256-GCM key"))?;

    let mut out = Vec::with_capacity(VRMMENC2_FRAME_HEADER_BYTES + pt_bytes.len());
    out.extend_from_slice(&chunk_index.to_be_bytes());
    out.push(if is_final { 1 } else { 0 });
    out.extend_from_slice(&ct_len.to_be_bytes());
    out.extend_from_slice(&[0u8; 16]); // placeholder for 16-byte GCM auth tag
    out.extend_from_slice(pt_bytes);

    let tag = cipher
        .encrypt_in_place_detached(
            Nonce::from_slice(&nonce_bytes),
            &aad,
            &mut out[VRMMENC2_FRAME_HEADER_BYTES..],
        )
        .map_err(|_| generic_err("VRMMENC2 AES-256-GCM encryption failed"))?;

    out[9..25].copy_from_slice(tag.as_slice());
    Ok(Buffer::from(out))
}

/// Decrypts a single VRMMENC2 chunk matching `decryptVrmmenc2Frame` byte-for-byte.
/// Fails closed on chunk index mismatch, invalid terminator flag, wrong key/nonce/AAD, or auth tag failure.
#[napi]
pub fn vrmmenc2_decrypt_chunk(
    key: Buffer,
    base_nonce: Buffer,
    expected_chunk_index: u32,
    chunk_index: u32,
    is_final_byte: u32,
    auth_tag: Buffer,
    ciphertext: Buffer,
) -> Result<Buffer> {
    if chunk_index != expected_chunk_index {
        return Err(generic_err(format!(
            "VRMMENC2 chunk index mismatch: expected {expected_chunk_index}, got {chunk_index}."
        )));
    }
    if is_final_byte != 0 && is_final_byte != 1 {
        return Err(generic_err(format!(
            "VRMMENC2 invalid frame terminator flag: {is_final_byte}."
        )));
    }
    let key_bytes = key.as_ref();
    if key_bytes.len() != 32 {
        return Err(invalid_arg(format!(
            "VRMMENC2 key must be 32 bytes, got {}",
            key_bytes.len()
        )));
    }
    let tag_bytes = auth_tag.as_ref();
    if tag_bytes.len() != 16 {
        return Err(invalid_arg(format!(
            "VRMMENC2 authTag must be 16 bytes, got {}",
            tag_bytes.len()
        )));
    }

    let is_final = is_final_byte == 1;
    let nonce_bytes = derive_vrmmenc2_nonce(base_nonce.as_ref(), chunk_index)?;
    let aad = build_vrmmenc2_aad(chunk_index, is_final);

    let cipher = Aes256Gcm::new_from_slice(key_bytes)
        .map_err(|_| invalid_arg("Invalid AES-256-GCM key"))?;

    let mut plaintext = ciphertext.as_ref().to_vec();
    cipher
        .decrypt_in_place_detached(
            Nonce::from_slice(&nonce_bytes),
            &aad,
            &mut plaintext,
            Tag::from_slice(tag_bytes),
        )
        .map_err(|_| generic_err("VRMMENC2 authentication failed: ciphertext or header tampered"))?;

    Ok(Buffer::from(plaintext))
}

/// Builds a 13-byte VH26 viewer packet matching `buildH264ViewerPacket` byte-for-byte:
/// "VH26" (4B) | flags (1B: bit0=key, bit1=hw) | width (2B BE) | height (2B BE) | timestampMs (4B BE) | payload
#[napi]
pub fn build_vh26_packet(
    width: i32,
    height: i32,
    is_keyframe: bool,
    timestamp_ms: f64,
    payload: Buffer,
    is_hw: Option<bool>,
) -> Buffer {
    let hw = is_hw.unwrap_or(false);
    let ts = if timestamp_ms.is_finite() {
        (timestamp_ms as i64) as u32
    } else {
        0
    };
    let pt = payload.as_ref();
    let mut out = Vec::with_capacity(13 + pt.len());
    out.extend_from_slice(VH26_MAGIC);
    out.push((if is_keyframe { 0x01 } else { 0x00 }) | (if hw { 0x02 } else { 0x00 }));
    out.extend_from_slice(&clamp_u16_dim(width).to_be_bytes());
    out.extend_from_slice(&clamp_u16_dim(height).to_be_bytes());
    out.extend_from_slice(&ts.to_be_bytes());
    out.extend_from_slice(pt);
    Buffer::from(out)
}

/// Builds a 14-byte VVID viewer packet matching `buildVvidViewerPacket` byte-for-byte:
/// "VVID" (4B) | codecId (1B: 1=h264, 2=vp9, 3=av1) | flags (1B) | width (2B BE) | height (2B BE) | timestampMs (4B BE) | payload
#[napi]
pub fn build_vvid_packet(
    codec_id: u32,
    is_keyframe: bool,
    is_hw: bool,
    width: i32,
    height: i32,
    timestamp_ms: f64,
    payload: Buffer,
) -> Result<Buffer> {
    if codec_id != 1 && codec_id != 2 && codec_id != 3 {
        return Err(invalid_arg(format!(
            "Unsupported VVID codecId: {codec_id} (only 1=h264, 2=vp9, 3=av1 allowed)"
        )));
    }
    let ts = if timestamp_ms.is_finite() {
        (timestamp_ms as i64) as u32
    } else {
        0
    };
    let pt = payload.as_ref();
    let mut out = Vec::with_capacity(14 + pt.len());
    out.extend_from_slice(VVID_MAGIC);
    out.push(codec_id as u8);
    out.push((if is_keyframe { 0x01 } else { 0x00 }) | (if is_hw { 0x02 } else { 0x00 }));
    out.extend_from_slice(&clamp_u16_dim(width).to_be_bytes());
    out.extend_from_slice(&clamp_u16_dim(height).to_be_bytes());
    out.extend_from_slice(&ts.to_be_bytes());
    out.extend_from_slice(pt);
    Ok(Buffer::from(out))
}

#[napi(object)]
pub struct ParsedVmfFrame {
    pub version: u8,
    pub session_id: String,
    pub codec_id: Option<u8>,
    pub codec: Option<String>,
    pub flags: Option<u8>,
    pub is_keyframe: Option<bool>,
    pub is_hw: Option<bool>,
    pub width: u16,
    pub height: u16,
    pub timestamp_ms: Option<u32>,
    pub payload: Buffer,
}

/// Parses an inbound VMF1 (JPEG) or VMF2 (H.264/VP9/AV1) binary frame matching `socketHub.ts`.
/// Returns `null` if the buffer is invalid, truncated, or specifies an unsupported codecId.
#[napi]
pub fn parse_vmf_frame(buf: Buffer) -> Option<ParsedVmfFrame> {
    let data = buf.as_ref();
    if data.len() >= 10 && &data[0..4] == VMF1_MAGIC {
        let sid_len = data[4] as usize;
        if sid_len == 0 || 9 + sid_len >= data.len() {
            return None;
        }
        let session_id = std::str::from_utf8(&data[5..5 + sid_len]).ok()?.to_string();
        let width = u16::from_be_bytes([data[5 + sid_len], data[6 + sid_len]]);
        let height = u16::from_be_bytes([data[7 + sid_len], data[8 + sid_len]]);
        let payload = Buffer::from(&data[9 + sid_len..]);
        return Some(ParsedVmfFrame {
            version: 1,
            session_id,
            codec_id: None,
            codec: None,
            flags: None,
            is_keyframe: None,
            is_hw: None,
            width,
            height,
            timestamp_ms: None,
            payload,
        });
    }

    if data.len() >= 16 && &data[0..4] == VMF2_MAGIC {
        let sid_len = data[4] as usize;
        if sid_len == 0 || 15 + sid_len >= data.len() {
            return None;
        }
        let session_id = std::str::from_utf8(&data[5..5 + sid_len]).ok()?.to_string();
        let codec_id = data[5 + sid_len];
        let codec = codec_name_from_id(codec_id)?.to_string();
        let flags = data[6 + sid_len];
        let width = u16::from_be_bytes([data[7 + sid_len], data[8 + sid_len]]);
        let height = u16::from_be_bytes([data[9 + sid_len], data[10 + sid_len]]);
        let timestamp_ms = u32::from_be_bytes([
            data[11 + sid_len],
            data[12 + sid_len],
            data[13 + sid_len],
            data[14 + sid_len],
        ]);
        let payload = Buffer::from(&data[15 + sid_len..]);
        return Some(ParsedVmfFrame {
            version: 2,
            session_id,
            codec_id: Some(codec_id),
            codec: Some(codec),
            flags: Some(flags),
            is_keyframe: Some((flags & 0x01) != 0),
            is_hw: Some((flags & 0x02) != 0),
            width,
            height,
            timestamp_ms: Some(timestamp_ms),
            payload,
        });
    }

    None
}

/// Encodes a binary VFT1 file-transfer frame matching `encodeVftFrame` byte-for-byte:
/// [4B "VFT1"][1B flags][1B tidLen][tidLen B transferId][4B seq uint32 BE][8B offset uint64 BE][raw payload]
#[napi]
pub fn encode_vft1_frame(
    transfer_id: String,
    flags: u32,
    seq: u32,
    offset: BigInt,
    payload: Buffer,
) -> Result<Buffer> {
    let tid = transfer_id.as_bytes();
    if tid.is_empty() || tid.len() > MAX_VFT1_TID_LEN {
        return Err(invalid_arg("Invalid VFT1 transferId length"));
    }
    let (sign, offset_u64, lossless) = offset.get_u64();
    if sign || !lossless {
        return Err(invalid_arg("Invalid VFT1 offset: must be an unsigned 64-bit integer"));
    }
    let pt = payload.as_ref();
    let mut out = Vec::with_capacity(18 + tid.len() + pt.len());
    out.extend_from_slice(VFT1_MAGIC);
    out.push((flags & 0xff) as u8);
    out.push(tid.len() as u8);
    out.extend_from_slice(tid);
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&offset_u64.to_be_bytes());
    out.extend_from_slice(pt);
    Ok(Buffer::from(out))
}

#[napi(object)]
pub struct DecodedVft1Frame {
    pub transfer_id: String,
    pub flags: u8,
    pub seq: u32,
    pub offset: BigInt,
    pub payload: Buffer,
}

/// Decodes a binary VFT1 file-transfer frame matching `socketHub.ts` inbound VFT1 parsing.
/// Returns `null` if the buffer is invalid or truncated.
#[napi]
pub fn decode_vft1_frame(buf: Buffer) -> Option<DecodedVft1Frame> {
    let data = buf.as_ref();
    if data.len() < 18 || &data[0..4] != VFT1_MAGIC {
        return None;
    }
    let flags = data[4];
    let tid_len = data[5] as usize;
    if tid_len == 0 || tid_len > MAX_VFT1_TID_LEN || 18 + tid_len > data.len() {
        return None;
    }
    let transfer_id = std::str::from_utf8(&data[6..6 + tid_len]).ok()?.to_string();
    let seq_start = 6 + tid_len;
    let seq = u32::from_be_bytes([
        data[seq_start],
        data[seq_start + 1],
        data[seq_start + 2],
        data[seq_start + 3],
    ]);
    let off_start = 10 + tid_len;
    let offset_u64 = u64::from_be_bytes([
        data[off_start],
        data[off_start + 1],
        data[off_start + 2],
        data[off_start + 3],
        data[off_start + 4],
        data[off_start + 5],
        data[off_start + 6],
        data[off_start + 7],
    ]);
    let payload = Buffer::from(&data[18 + tid_len..]);
    Some(DecodedVft1Frame {
        transfer_id,
        flags,
        seq,
        offset: BigInt::from(offset_u64),
        payload,
    })
}

/// Computes lowercase hex-encoded SHA-256 digest of `data`.
#[napi]
pub fn sha256_hex(data: Buffer) -> String {
    let digest = Sha256::digest(data.as_ref());
    let mut hex = String::with_capacity(64);
    for b in digest {
        const LUT: &[u8; 16] = b"0123456789abcdef";
        hex.push(LUT[(b >> 4) as usize] as char);
        hex.push(LUT[(b & 0x0f) as usize] as char);
    }
    hex
}

/// Compresses `data` using gzip (flate2). Level clamped to 0..=9 (default 6).
#[napi]
pub fn gzip_compress(data: Buffer, level: Option<u32>) -> Result<Buffer> {
    let lvl = level.unwrap_or(6).min(9);
    let mut encoder = GzEncoder::new(Vec::new(), Compression::new(lvl));
    encoder
        .write_all(data.as_ref())
        .map_err(|e| generic_err(format!("gzip compress write failed: {e}")))?;
    let out = encoder
        .finish()
        .map_err(|e| generic_err(format!("gzip compress finish failed: {e}")))?;
    Ok(Buffer::from(out))
}

/// Decompresses gzip `data` (flate2) enforcing an anti-gzip-bomb byte limit (default 256 MiB).
#[napi]
pub fn gzip_decompress(data: Buffer, max_output_bytes: Option<u32>) -> Result<Buffer> {
    let max_bytes = max_output_bytes
        .map(|v| v as usize)
        .unwrap_or(DEFAULT_MAX_GUNZIP_BYTES);
    let decoder = GzDecoder::new(data.as_ref());
    let mut limited = decoder.take((max_bytes as u64).saturating_add(1));
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|e| generic_err(format!("gzip decompress failed: {e}")))?;
    if out.len() > max_bytes {
        return Err(generic_err(format!(
            "gzip output exceeds maximum allowed size ({max_bytes} bytes)"
        )));
    }
    Ok(Buffer::from(out))
}
