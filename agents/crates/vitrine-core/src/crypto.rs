//! Ed25519 OTA signature verification and incremental SHA-256 hashing.
//!
//! Matches `backend/windows-agent/ed25519_verify.hpp` and
//! `backend/src/services/agent/updateSigning.ts` byte-for-byte.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;

/// Canonical domain-separation prefix for Vitrine OTA signatures.
pub const OTA_SIGNATURE_DOMAIN: &str = "vitrine-ota-v1";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid base64 encoding")]
    InvalidBase64,
    #[error("invalid Ed25519 public key length (expected 32 bytes, got {0})")]
    InvalidPublicKeyLength(usize),
    #[error("invalid Ed25519 signature length (expected 64 bytes, got {0})")]
    InvalidSignatureLength(usize),
    #[error("invalid Ed25519 public key encoding")]
    InvalidPublicKey,
    #[error("Ed25519 signature verification failed")]
    VerificationFailed,
}

/// Builds the exact canonical message signed for OTA artifacts, matching
/// `vitrine::ed25519::buildOtaSignedMessage` in `backend/windows-agent/ed25519_verify.hpp`
/// byte-for-byte:
/// `"vitrine-ota-v1\n" + lowercase_sha256_hex + "\n" + trimmed_target_version + "\n" + ("1" | "0")`.
#[must_use]
pub fn build_ota_signed_message(
    sha256_hex: &str,
    target_version: &str,
    authenticode_signed: bool,
) -> String {
    let mut sha_low = String::with_capacity(sha256_hex.len());
    for b in sha256_hex.bytes() {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        sha_low.push(b.to_ascii_lowercase() as char);
    }

    let trimmed_ver = target_version.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'));
    let signed_flag = if authenticode_signed { "1" } else { "0" };

    format!("{OTA_SIGNATURE_DOMAIN}\n{sha_low}\n{trimmed_ver}\n{signed_flag}")
}

/// Decodes standard Base64 while ignoring ASCII whitespace (` `, `\t`, `\r`, `\n`),
/// matching `base64DecodeBytes` in `backend/windows-agent/ed25519_verify.hpp`.
pub fn decode_base64_ascii_ws(input: &str) -> Result<Vec<u8>, CryptoError> {
    let cleaned: String = input
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n'))
        .collect();
    if cleaned.is_empty() {
        return Err(CryptoError::InvalidBase64);
    }
    BASE64_STANDARD
        .decode(cleaned.as_bytes())
        .map_err(|_| CryptoError::InvalidBase64)
}

/// Strictly verifies a raw Ed25519 signature (RFC 8032 canonical `R`, canonical `S < L`,
/// non-small-order public key).
pub fn verify_ed25519_raw(
    pub_key: &[u8; 32],
    sig: &[u8; 64],
    message: &[u8],
) -> Result<(), CryptoError> {
    let vk = VerifyingKey::from_bytes(pub_key).map_err(|_| CryptoError::InvalidPublicKey)?;
    let signature = Signature::from_bytes(sig);
    vk.verify_strict(message, &signature)
        .map_err(|_| CryptoError::VerificationFailed)
}

/// Verifies a Base64-encoded Ed25519 public key and signature against `message`.
pub fn verify_ed25519_base64(
    pub_b64: &str,
    sig_b64: &str,
    message: &[u8],
) -> Result<(), CryptoError> {
    let pub_bytes = decode_base64_ascii_ws(pub_b64)?;
    let pub_arr: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|v: Vec<u8>| CryptoError::InvalidPublicKeyLength(v.len()))?;

    let sig_bytes = decode_base64_ascii_ws(sig_b64)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|v: Vec<u8>| CryptoError::InvalidSignatureLength(v.len()))?;

    verify_ed25519_raw(&pub_arr, &sig_arr, message)
}

/// Verifies a Vitrine OTA Ed25519 signature over `(sha256_hex, target_version, authenticode_signed)`.
pub fn verify_ota_signature(
    pub_b64: &str,
    sig_b64: &str,
    sha256_hex: &str,
    target_version: &str,
    authenticode_signed: bool,
) -> Result<(), CryptoError> {
    let msg = build_ota_signed_message(sha256_hex, target_version, authenticode_signed);
    verify_ed25519_base64(pub_b64, sig_b64, msg.as_bytes())
}

/// Constant-time equality comparison for digests, pins, and tokens.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Incremental SHA-256 hasher for streaming downloads, VFT1 transfers, and OTA staging.
#[derive(Debug, Clone, Default)]
pub struct Sha256Hasher {
    inner: Sha256,
    bytes_hashed: u64,
}

impl Sha256Hasher {
    #[must_use]
    pub fn new() -> Self {
        Self {
            inner: Sha256::new(),
            bytes_hashed: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
        self.bytes_hashed = self.bytes_hashed.saturating_add(data.len() as u64);
    }

    #[must_use]
    pub fn bytes_hashed(&self) -> u64 {
        self.bytes_hashed
    }

    #[must_use]
    pub fn finalize_bytes(self) -> [u8; 32] {
        let out = self.inner.finalize();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&out);
        arr
    }

    #[must_use]
    pub fn finalize_hex(self) -> String {
        hex::encode(self.finalize_bytes())
    }
}

/// Computes raw SHA-256 digest of a byte slice.
#[must_use]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256Hasher::new();
    h.update(data);
    h.finalize_bytes()
}

/// Computes lowercase hex SHA-256 digest of a byte slice.
#[must_use]
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(sha256_bytes(data))
}

/// Incrementally hashes an arbitrary `Read` stream using a 64 KiB buffer.
pub fn sha256_reader<R: Read>(mut reader: R) -> io::Result<(String, u64)> {
    let mut hasher = Sha256Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let total = hasher.bytes_hashed();
    Ok((hasher.finalize_hex(), total))
}

/// Incrementally computes the lowercase SHA-256 hex digest of a file on disk.
pub fn sha256_file(path: &Path) -> io::Result<String> {
    let file = File::open(path)?;
    let (digest, _) = sha256_reader(file)?;
    Ok(digest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn ota_signed_message_matches_cpp_byte_for_byte() {
        let msg = build_ota_signed_message(
            "  ABCDEF0123456789\r\n  ",
            " \t3.7.0\n ",
            true,
        );
        assert_eq!(msg, "vitrine-ota-v1\nabcdef0123456789\n3.7.0\n1");

        let msg_unsigned = build_ota_signed_message("00ff", "3.7.1", false);
        assert_eq!(msg_unsigned, "vitrine-ota-v1\n00ff\n3.7.1\n0");
    }

    #[test]
    fn ed25519_ota_roundtrip_and_tamper_rejection() {
        let secret = [0x42u8; 32];
        let sk = SigningKey::from_bytes(&secret);
        let vk = sk.verifying_key();

        let sha = sha256_hex(b"vitrine-agent-binary-payload");
        let msg = build_ota_signed_message(&sha, "3.7.0", true);
        let sig = sk.sign(msg.as_bytes());

        let pub_b64 = BASE64_STANDARD.encode(vk.to_bytes());
        let sig_b64 = BASE64_STANDARD.encode(sig.to_bytes());

        // Valid signature (including whitespace resilience and uppercase SHA input)
        assert!(verify_ota_signature(
            &format!("  {pub_b64}\n"),
            &format!("\t{sig_b64} "),
            &sha.to_uppercase(),
            " 3.7.0 ",
            true
        )
        .is_ok());

        // Wrong authenticode flag must fail
        assert!(verify_ota_signature(&pub_b64, &sig_b64, &sha, "3.7.0", false).is_err());
        // Wrong target version must fail
        assert!(verify_ota_signature(&pub_b64, &sig_b64, &sha, "3.7.1", true).is_err());
        // Tampered digest must fail
        let bad_sha = sha256_hex(b"tampered");
        assert!(verify_ota_signature(&pub_b64, &sig_b64, &bad_sha, "3.7.0", true).is_err());
    }

    #[test]
    fn rfc8032_test_vector_1() {
        // RFC 8032 Section 7.1 TEST 1 (empty message)
        let pub_bytes: [u8; 32] = hex::decode(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        )
        .unwrap()
        .try_into()
        .unwrap();
        let sig_bytes: [u8; 64] = hex::decode(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
             5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )
        .unwrap()
        .try_into()
        .unwrap();
        assert!(verify_ed25519_raw(&pub_bytes, &sig_bytes, b"").is_ok());
        assert!(verify_ed25519_raw(&pub_bytes, &sig_bytes, b"x").is_err());
    }

    #[test]
    fn incremental_sha256_matches_oneshot() {
        let mut h = Sha256Hasher::new();
        h.update(b"hello ");
        h.update(b"vitrine");
        assert_eq!(h.bytes_hashed(), 13);
        assert_eq!(h.finalize_hex(), sha256_hex(b"hello vitrine"));
    }
}
