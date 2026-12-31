//! Persistent WSS transport (`tokio-tungstenite`, `rustls`, `rustls-platform-verifier`,
//! custom CA roots, TLS SPKI SHA-256 certificate pinning, and `allowSelfSigned`)
//! and HTTP fallback client with exponential backoff.

use std::fmt;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use http::header::{HeaderName, HeaderValue};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream};
use url::Url;
use x509_parser::prelude::FromDer;

use crate::config::{build_agent_ws_url, ConfigError};
use crate::crypto::{constant_time_eq, sha256_bytes, Sha256Hasher};
use crate::protocol::{
    AgentToServerMessage, BannerAckPayload, ChatMessage, ChatTypingPreviewMessage, CheckinAck,
    CheckinPayload, ConsentResponseMessage, TaskResultMessage,
};

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("configuration/URL error: {0}")]
    Config(#[from] ConfigError),
    #[error("invalid SPKI SHA-256 pin '{0}' (expected 'sha256//<base64>' or 64-char hex)")]
    InvalidSpkiPin(String),
    #[error("invalid custom CA PEM: {0}")]
    InvalidCustomCa(String),
    #[error("X.509 certificate parse error: {0}")]
    X509Parse(String),
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),
    #[error("HTTP client error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("HTTP request failed with status {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("WebSocket error: {0}")]
    WebSocket(#[from] Box<tokio_tungstenite::tungstenite::Error>),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("download exceeded max allowed size of {0} bytes")]
    DownloadTooLarge(u64),
    #[error("invalid HTTP header value: {0}")]
    InvalidHeader(String),
}

/// TLS verification policy shared across both WSS and HTTP fallback transports.
#[derive(Debug, Clone, Default)]
pub struct TlsPolicy {
    /// Allows self-signed / untrusted CA chains when `true` (SPKI pins are STILL enforced if configured).
    pub allow_self_signed: bool,
    /// Optional PEM-encoded custom CA certificate bundle.
    pub custom_ca_pem: Option<Vec<u8>>,
    /// Optional SHA-256 SubjectPublicKeyInfo (SPKI) pins; if non-empty, at least one
    /// certificate in the server chain must match one pin.
    pub pinned_spki_sha256: Vec<[u8; 32]>,
}

impl TlsPolicy {
    /// Parses pin strings (`"sha256//<base64>"` or 64-char hex) into `TlsPolicy`.
    pub fn with_pin_strings(
        mut self,
        pins: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Result<Self, TransportError> {
        for raw in pins {
            let trimmed = raw.as_ref().trim();
            if trimmed.is_empty() {
                continue;
            }
            self.pinned_spki_sha256.push(parse_spki_pin(trimmed)?);
        }
        Ok(self)
    }
}

/// Parses an SPKI SHA-256 pin formatted as either `sha256//<base64>` (matching curl
/// `--pinnedpubkey`) or a 64-character hex string.
pub fn parse_spki_pin(raw: &str) -> Result<[u8; 32], TransportError> {
    let trimmed = raw.trim();
    if let Some(b64) = trimmed
        .strip_prefix("sha256//")
        .or_else(|| trimmed.strip_prefix("SHA256//"))
    {
        let decoded = BASE64_STANDARD
            .decode(b64.trim().as_bytes())
            .map_err(|_| TransportError::InvalidSpkiPin(raw.to_string()))?;
        return decoded
            .try_into()
            .map_err(|_| TransportError::InvalidSpkiPin(raw.to_string()));
    }
    let cleaned_hex = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed)
        .replace(':', "");
    if cleaned_hex.len() == 64 {
        let decoded = hex::decode(&cleaned_hex)
            .map_err(|_| TransportError::InvalidSpkiPin(raw.to_string()))?;
        return decoded
            .try_into()
            .map_err(|_| TransportError::InvalidSpkiPin(raw.to_string()));
    }
    Err(TransportError::InvalidSpkiPin(raw.to_string()))
}

/// Extracts the DER-encoded SubjectPublicKeyInfo (SPKI) from an X.509 certificate
/// and returns its raw 32-byte SHA-256 digest.
pub fn compute_cert_spki_sha256(cert_der: &[u8]) -> Result<[u8; 32], TransportError> {
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(cert_der)
        .map_err(|e| TransportError::X509Parse(e.to_string()))?;
    Ok(sha256_bytes(cert.public_key().raw))
}

/// Formats a 32-byte SPKI SHA-256 digest as `sha256//<base64>`.
#[must_use]
pub fn format_spki_pin_b64(digest: &[u8; 32]) -> String {
    format!("sha256//{}", BASE64_STANDARD.encode(digest))
}

struct VitrineCertVerifier {
    inner: Option<Arc<dyn ServerCertVerifier>>,
    provider: Arc<CryptoProvider>,
    allow_self_signed: bool,
    pinned_spki_sha256: Vec<[u8; 32]>,
}

impl fmt::Debug for VitrineCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VitrineCertVerifier")
            .field("allow_self_signed", &self.allow_self_signed)
            .field("pin_count", &self.pinned_spki_sha256.len())
            .finish()
    }
}

impl VitrineCertVerifier {
    fn check_spki_pins(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
    ) -> Result<(), RustlsError> {
        if self.pinned_spki_sha256.is_empty() {
            return Ok(());
        }
        let chain = std::iter::once(end_entity).chain(intermediates.iter());
        for cert in chain {
            if let Ok(spki_hash) = compute_cert_spki_sha256(cert.as_ref()) {
                if self
                    .pinned_spki_sha256
                    .iter()
                    .any(|pin| constant_time_eq(&spki_hash, pin))
                {
                    return Ok(());
                }
            }
        }
        Err(RustlsError::General(
            "TLS certificate SPKI SHA-256 pin mismatch".to_string(),
        ))
    }
}

impl ServerCertVerifier for VitrineCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        // Always check SPKI pins first if configured (even when allow_self_signed = true)
        self.check_spki_pins(end_entity, intermediates)?;

        if self.allow_self_signed {
            // Still ensure end-entity certificate is structurally valid X.509 DER
            compute_cert_spki_sha256(end_entity.as_ref())
                .map_err(|e| RustlsError::General(e.to_string()))?;
            return Ok(ServerCertVerified::assertion());
        }

        let verifier = self
            .inner
            .as_ref()
            .ok_or_else(|| RustlsError::General("missing TLS certificate verifier".to_string()))?;
        verifier.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
fn default_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Builds a `rustls::ClientConfig` enforcing `TlsPolicy` using `rustls-platform-verifier`,
/// optional custom CA roots, SPKI SHA-256 pinning, and optional `allow_self_signed`.
pub fn build_rustls_client_config(policy: &TlsPolicy) -> Result<Arc<ClientConfig>, TransportError> {
    let provider = default_crypto_provider();

    let inner: Option<Arc<dyn ServerCertVerifier>> = if policy.allow_self_signed {
        None
    } else if let Some(pem_bytes) = &policy.custom_ca_pem {
        let mut cursor = Cursor::new(pem_bytes.as_slice());
        let certs: Vec<CertificateDer<'static>> =
            <CertificateDer<'static> as rustls_pki_types::pem::PemObject>::pem_reader_iter(&mut cursor)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| TransportError::InvalidCustomCa(e.to_string()))?;
        if certs.is_empty() {
            return Err(TransportError::InvalidCustomCa(
                "no certificates found in custom CA PEM".to_string(),
            ));
        }

        // Prefer platform verifier augmented with custom CA roots; fall back to WebPKI root store
        // if platform trust store is unavailable (e.g. minimal headless container).
        match rustls_platform_verifier::Verifier::new_with_extra_roots(certs.clone()) {
            Ok(v) => Some(Arc::new(v.with_provider(Arc::clone(&provider)))),
            Err(_) => {
                let mut roots = RootCertStore::empty();
                let (added, _) = roots.add_parsable_certificates(certs);
                if added == 0 {
                    return Err(TransportError::InvalidCustomCa(
                        "custom CA PEM contained no valid X.509 certificates".to_string(),
                    ));
                }
                let webpki = WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    Arc::clone(&provider),
                )
                .build()
                .map_err(|e| TransportError::TlsConfig(e.to_string()))?;
                Some(webpki)
            }
        }
    } else {
        let platform_verifier =
            rustls_platform_verifier::Verifier::new().with_provider(Arc::clone(&provider));
        Some(Arc::new(platform_verifier))
    };

    let custom_verifier = Arc::new(VitrineCertVerifier {
        inner,
        provider: Arc::clone(&provider),
        allow_self_signed: policy.allow_self_signed,
        pinned_spki_sha256: policy.pinned_spki_sha256.clone(),
    });

    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TransportError::TlsConfig(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(custom_verifier)
        .with_no_client_auth();

    Ok(Arc::new(cfg))
}

/// Exponential backoff configuration for WSS reconnects and HTTP fallback retries.
#[derive(Debug, Clone, Copy)]
pub struct BackoffPolicy {
    pub initial: Duration,
    pub max: Duration,
    pub multiplier: f64,
    /// Deterministic/bounded jitter ratio in `[0.0, 0.5]`.
    pub jitter_ratio: f64,
    pub max_http_attempts: u32,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            initial: Duration::from_secs(1),
            max: Duration::from_secs(60),
            multiplier: 2.0,
            jitter_ratio: 0.2,
            max_http_attempts: 3,
        }
    }
}

/// Stateful exponential backoff tracker.
#[derive(Debug, Clone)]
pub struct ExponentialBackoff {
    policy: BackoffPolicy,
    attempt: u32,
    rng_state: u64,
}

impl ExponentialBackoff {
    #[must_use]
    pub fn new(policy: BackoffPolicy) -> Self {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E37_79B9_7F4A_7C15)
            ^ 0xA076_1D64_78BD_642F;
        Self {
            policy,
            attempt: 0,
            rng_state: if seed == 0 { 1 } else { seed },
        }
    }

    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    #[must_use]
    pub const fn attempt(&self) -> u32 {
        self.attempt
    }

    fn next_unit_f64(&mut self) -> f64 {
        // xorshift64* for lightweight, zero-dependency jitter
        let mut x = self.rng_state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng_state = x;
        let v = x.wrapping_mul(0x2545_F491_4F6C_DD1D);
        (v >> 11) as f64 * (1.0 / ((1u64 << 53) as f64))
    }

    pub fn next_delay(&mut self) -> Duration {
        let exp = self.attempt.min(20) as i32;
        let base_ms = self.policy.initial.as_secs_f64() * 1000.0 * self.policy.multiplier.powi(exp);
        let max_ms = self.policy.max.as_secs_f64() * 1000.0;
        let capped_ms = base_ms.min(max_ms).max(1.0);
        let jitter = self.policy.jitter_ratio.clamp(0.0, 0.5);
        let factor = 1.0 + (self.next_unit_f64() * 2.0 - 1.0) * jitter;
        let final_ms = (capped_ms * factor).clamp(1.0, max_ms);
        self.attempt = self.attempt.saturating_add(1);
        Duration::from_millis(final_ms.round() as u64)
    }
}

/// Inbound frame received from the persistent WSS connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WssInbound {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close,
}

/// Active persistent WSS session.
pub struct WssConnection {
    stream: WebSocketStream<MaybeTlsStream<TcpStream>>,
}

impl WssConnection {
    pub async fn send_json(&mut self, msg: &AgentToServerMessage) -> Result<(), TransportError> {
        let text = serde_json::to_string(msg)?;
        self.stream
            .send(WsMessage::Text(text.into()))
            .await
            .map_err(|e| TransportError::WebSocket(Box::new(e)))
    }

    pub async fn send_text(&mut self, text: impl Into<String>) -> Result<(), TransportError> {
        self.stream
            .send(WsMessage::Text(text.into().into()))
            .await
            .map_err(|e| TransportError::WebSocket(Box::new(e)))
    }

    pub async fn send_binary(&mut self, data: Vec<u8>) -> Result<(), TransportError> {
        self.stream
            .send(WsMessage::Binary(data.into()))
            .await
            .map_err(|e| TransportError::WebSocket(Box::new(e)))
    }

    pub async fn send_pong(&mut self, payload: Vec<u8>) -> Result<(), TransportError> {
        self.stream
            .send(WsMessage::Pong(payload.into()))
            .await
            .map_err(|e| TransportError::WebSocket(Box::new(e)))
    }

    pub async fn recv(&mut self) -> Result<Option<WssInbound>, TransportError> {
        loop {
            match self.stream.next().await {
                None => return Ok(None),
                Some(Err(e)) => return Err(TransportError::WebSocket(Box::new(e))),
                Some(Ok(WsMessage::Text(t))) => return Ok(Some(WssInbound::Text(t.to_string()))),
                Some(Ok(WsMessage::Binary(b))) => return Ok(Some(WssInbound::Binary(b.to_vec()))),
                Some(Ok(WsMessage::Ping(p))) => return Ok(Some(WssInbound::Ping(p.to_vec()))),
                Some(Ok(WsMessage::Pong(p))) => return Ok(Some(WssInbound::Pong(p.to_vec()))),
                Some(Ok(WsMessage::Close(_))) => return Ok(Some(WssInbound::Close)),
                Some(Ok(WsMessage::Frame(_))) => continue,
            }
        }
    }

    pub async fn close(&mut self) -> Result<(), TransportError> {
        self.stream
            .close(None)
            .await
            .map_err(|e| TransportError::WebSocket(Box::new(e)))
    }
}

/// Persistent WSS client configured with `TlsPolicy`, auth headers, and backoff.
#[derive(Clone)]
pub struct WssClient {
    server_url: Url,
    device_id: String,
    agent_token: String,
    variant: Option<String>,
    tls_config: Arc<ClientConfig>,
    backoff: BackoffPolicy,
}

impl WssClient {
    pub fn new(
        server_url: Url,
        device_id: impl Into<String>,
        agent_token: impl Into<String>,
        variant: Option<String>,
        tls_policy: &TlsPolicy,
        backoff: BackoffPolicy,
    ) -> Result<Self, TransportError> {
        let tls_config = build_rustls_client_config(tls_policy)?;
        Ok(Self {
            server_url,
            device_id: device_id.into(),
            agent_token: agent_token.into(),
            variant,
            tls_config,
            backoff,
        })
    }

    #[must_use]
    pub fn backoff(&self) -> ExponentialBackoff {
        ExponentialBackoff::new(self.backoff)
    }

    /// Performs a single WSS connection attempt with `x-vitrine-agent-token` and
    /// `x-vitrine-device-id` headers.
    pub async fn connect_once(&self) -> Result<WssConnection, TransportError> {
        let ws_url = build_agent_ws_url(&self.server_url, &self.device_id, self.variant.as_deref())?;
        let mut req = ws_url
            .as_str()
            .into_client_request()
            .map_err(|e| TransportError::WebSocket(Box::new(e)))?;

        let token_hdr = HeaderValue::from_str(&self.agent_token)
            .map_err(|e| TransportError::InvalidHeader(e.to_string()))?;
        let dev_hdr = HeaderValue::from_str(&self.device_id)
            .map_err(|e| TransportError::InvalidHeader(e.to_string()))?;
        req.headers_mut()
            .insert(HeaderName::from_static("x-vitrine-agent-token"), token_hdr);
        req.headers_mut()
            .insert(HeaderName::from_static("x-vitrine-device-id"), dev_hdr);

        let connector = Connector::Rustls(Arc::clone(&self.tls_config));
        let (stream, _resp) =
            tokio_tungstenite::connect_async_tls_with_config(req, None, false, Some(connector))
                .await
                .map_err(|e| TransportError::WebSocket(Box::new(e)))?;
        Ok(WssConnection { stream })
    }
}

/// HTTP fallback client sharing the exact same `rustls::ClientConfig` (`TlsPolicy`)
/// and exponential backoff retry policy.
#[derive(Clone)]
pub struct HttpFallbackClient {
    server_url: Url,
    device_id: String,
    agent_token: String,
    http: reqwest::Client,
    backoff: BackoffPolicy,
}

impl HttpFallbackClient {
    pub fn new(
        server_url: Url,
        device_id: impl Into<String>,
        agent_token: impl Into<String>,
        tls_policy: &TlsPolicy,
        backoff: BackoffPolicy,
        timeout: Duration,
    ) -> Result<Self, TransportError> {
        let tls_config = build_rustls_client_config(tls_policy)?;
        let http = reqwest::Client::builder()
            .use_preconfigured_tls((*tls_config).clone())
            .timeout(timeout)
            .user_agent("VitrineAgent/3.7.0")
            .build()?;
        Ok(Self {
            server_url,
            device_id: device_id.into(),
            agent_token: agent_token.into(),
            http,
            backoff,
        })
    }

    fn endpoint_url(&self, path: &str) -> String {
        let base = self.server_url.as_str().trim_end_matches('/');
        let rel = path.trim_start_matches('/');
        format!("{base}/{rel}")
    }

    async fn post_json_with_retry<Req: serde::Serialize, Resp: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &Req,
    ) -> Result<Resp, TransportError> {
        let url = self.endpoint_url(path);
        let max_attempts = self.backoff.max_http_attempts.max(1);
        let mut backoff = ExponentialBackoff::new(self.backoff);

        for attempt in 1..=max_attempts {
            let res = self
                .http
                .post(&url)
                .header("x-vitrine-agent-token", &self.agent_token)
                .header("x-vitrine-device-id", &self.device_id)
                .json(body)
                .send()
                .await;

            match res {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_success() {
                        return Ok(resp.json::<Resp>().await?);
                    }
                    let text = resp.text().await.unwrap_or_default();
                    if status.is_server_error() && attempt < max_attempts {
                        tokio::time::sleep(backoff.next_delay()).await;
                        continue;
                    }
                    return Err(TransportError::HttpStatus {
                        status: status.as_u16(),
                        body: text,
                    });
                }
                Err(e) => {
                    if attempt < max_attempts {
                        tokio::time::sleep(backoff.next_delay()).await;
                        continue;
                    }
                    return Err(TransportError::Http(e));
                }
            }
        }
        unreachable!("max_attempts >= 1")
    }

    pub async fn post_checkin(&self, payload: &CheckinPayload) -> Result<CheckinAck, TransportError> {
        self.post_json_with_retry("/api/agent/checkin", payload).await
    }

    pub async fn post_task_result(
        &self,
        task_id: &str,
        result: &TaskResultMessage,
    ) -> Result<serde_json::Value, TransportError> {
        let path = format!("/api/agent/tasks/{task_id}/result");
        self.post_json_with_retry(&path, result).await
    }

    pub async fn post_consent_response(
        &self,
        resp: &ConsentResponseMessage,
    ) -> Result<serde_json::Value, TransportError> {
        self.post_json_with_retry("/api/agent/consent-response", resp)
            .await
    }

    pub async fn post_banner_ack(
        &self,
        ack: &BannerAckPayload,
    ) -> Result<serde_json::Value, TransportError> {
        self.post_json_with_retry("/api/agent/banner-ack", ack).await
    }

    pub async fn post_chat(&self, msg: &ChatMessage) -> Result<serde_json::Value, TransportError> {
        self.post_json_with_retry("/api/agent/chat", msg).await
    }

    pub async fn post_chat_typing(
        &self,
        preview: &ChatTypingPreviewMessage,
    ) -> Result<serde_json::Value, TransportError> {
        self.post_json_with_retry("/api/agent/chat/typing-preview", preview)
            .await
    }

    /// Streams an authenticated GET download to `dest_path`, enforcing `max_bytes`
    /// and returning `(bytes_written, lowercase_sha256_hex)`.
    pub async fn download_to_file_verified(
        &self,
        path_or_url: &str,
        dest_path: &Path,
        max_bytes: u64,
    ) -> Result<(u64, String), TransportError> {
        let url = if path_or_url.starts_with("https://") || path_or_url.starts_with("http://") {
            path_or_url.to_string()
        } else {
            self.endpoint_url(path_or_url)
        };

        let resp = self
            .http
            .get(&url)
            .header("x-vitrine-agent-token", &self.agent_token)
            .header("x-vitrine-device-id", &self.device_id)
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(TransportError::HttpStatus {
                status: status.as_u16(),
                body,
            });
        }

        let mut file = tokio::fs::File::create(dest_path).await?;
        let mut hasher = Sha256Hasher::new();
        let mut written: u64 = 0;
        let mut stream = resp.bytes_stream();

        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res?;
            written = written.saturating_add(chunk.len() as u64);
            if written > max_bytes {
                drop(file);
                let _ = tokio::fs::remove_file(dest_path).await;
                return Err(TransportError::DownloadTooLarge(max_bytes));
            }
            hasher.update(&chunk);
            file.write_all(&chunk).await?;
        }
        file.flush().await?;
        Ok((written, hasher.finalize_hex()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    #[test]
    fn spki_pin_parsing_b64_and_hex() {
        let sample = [0xABu8; 32];
        let b64_pin = format_spki_pin_b64(&sample);
        assert_eq!(parse_spki_pin(&b64_pin).unwrap(), sample);

        let hex_pin = hex::encode(sample);
        assert_eq!(parse_spki_pin(&hex_pin).unwrap(), sample);
        assert_eq!(parse_spki_pin(&format!("sha256:{hex_pin}")).unwrap(), sample);

        assert!(parse_spki_pin("not-a-pin").is_err());
        assert!(parse_spki_pin("sha256//AAAA").is_err());
    }

    #[test]
    fn exponential_backoff_grows_and_caps() {
        let mut bo = ExponentialBackoff::new(BackoffPolicy {
            initial: Duration::from_millis(100),
            max: Duration::from_millis(500),
            multiplier: 2.0,
            jitter_ratio: 0.0,
            max_http_attempts: 3,
        });
        assert_eq!(bo.next_delay(), Duration::from_millis(100));
        assert_eq!(bo.next_delay(), Duration::from_millis(200));
        assert_eq!(bo.next_delay(), Duration::from_millis(400));
        assert_eq!(bo.next_delay(), Duration::from_millis(500));
        bo.reset();
        assert_eq!(bo.next_delay(), Duration::from_millis(100));
    }

    #[tokio::test]
    async fn tls_spki_pinning_custom_ca_and_self_signed_end_to_end() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der())
            .unwrap();
        let cert_pem = cert.cert.pem().into_bytes();
        let expected_spki = compute_cert_spki_sha256(cert_der.as_ref()).unwrap();

        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(default_crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap(),
        );
        let acceptor = TlsAcceptor::from(server_cfg);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acc.accept(tcp).await {
                        let mut buf = [0u8; 64];
                        let _ = tls.read(&mut buf).await;
                        let _ = tls.write_all(b"OK").await;
                    }
                });
            }
        });

        // 1. Custom CA + matching SPKI pin succeeds
        let ok_policy = TlsPolicy {
            allow_self_signed: false,
            custom_ca_pem: Some(cert_pem.clone()),
            pinned_spki_sha256: vec![expected_spki],
        };
        let ok_cfg = build_rustls_client_config(&ok_policy).unwrap();
        let connector = tokio_rustls::TlsConnector::from(ok_cfg);
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(b"HI").await.unwrap();
        let mut resp = [0u8; 2];
        tls.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"OK");

        // 2. Wrong SPKI pin fails even when allow_self_signed = true!
        let bad_pin_policy = TlsPolicy {
            allow_self_signed: true,
            custom_ca_pem: None,
            pinned_spki_sha256: vec![[0x11u8; 32]],
        };
        let bad_pin_cfg = build_rustls_client_config(&bad_pin_policy).unwrap();
        let tcp2 = TcpStream::connect(addr).await.unwrap();
        assert!(tokio_rustls::TlsConnector::from(bad_pin_cfg)
            .connect(ServerName::try_from("localhost").unwrap(), tcp2)
            .await
            .is_err());

        // 3. allow_self_signed = true with matching pin succeeds
        let ss_pin_policy = TlsPolicy {
            allow_self_signed: true,
            custom_ca_pem: None,
            pinned_spki_sha256: vec![expected_spki],
        };
        let ss_pin_cfg = build_rustls_client_config(&ss_pin_policy).unwrap();
        let tcp3 = TcpStream::connect(addr).await.unwrap();
        let mut tls3 = tokio_rustls::TlsConnector::from(ss_pin_cfg)
            .connect(ServerName::try_from("localhost").unwrap(), tcp3)
            .await
            .unwrap();
        tls3.write_all(b"HI").await.unwrap();
        let mut resp3 = [0u8; 2];
        tls3.read_exact(&mut resp3).await.unwrap();
        assert_eq!(&resp3, b"OK");

        // 4. Untrusted self-signed cert without custom CA and allow_self_signed = false fails
        let strict_policy = TlsPolicy {
            allow_self_signed: false,
            custom_ca_pem: None,
            pinned_spki_sha256: vec![],
        };
        let strict_cfg = build_rustls_client_config(&strict_policy).unwrap();
        let tcp4 = TcpStream::connect(addr).await.unwrap();
        assert!(tokio_rustls::TlsConnector::from(strict_cfg)
            .connect(ServerName::try_from("localhost").unwrap(), tcp4)
            .await
            .is_err());

        let _ = server_task.await;
    }

    #[tokio::test]
    async fn wss_client_connects_with_spki_pin_and_auth_headers() {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = CertificateDer::from(cert.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
        let cert_pem = cert.cert.pem().into_bytes();
        let expected_spki = compute_cert_spki_sha256(cert_der.as_ref()).unwrap();

        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(default_crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap(),
        );
        let acceptor = TlsAcceptor::from(server_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            let mut saw_token = String::new();
            let mut ws = tokio_tungstenite::accept_hdr_async(
                tls,
                |req: &tokio_tungstenite::tungstenite::handshake::server::Request,
                 resp: tokio_tungstenite::tungstenite::handshake::server::Response| {
                    if let Some(v) = req.headers().get("x-vitrine-agent-token") {
                        saw_token = v.to_str().unwrap_or_default().to_string();
                    }
                    Ok(resp)
                },
            )
            .await
            .unwrap();
            assert_eq!(saw_token, "tok-secret-123");
            if let Some(Ok(WsMessage::Text(txt))) = ws.next().await {
                ws.send(WsMessage::Text(txt)).await.unwrap();
            }
            if let Some(Ok(WsMessage::Binary(bin))) = ws.next().await {
                ws.send(WsMessage::Binary(bin)).await.unwrap();
            }
            let _ = ws.close(None).await;
        });

        let server_url = Url::parse(&format!("https://localhost:{port}")).unwrap();
        let policy = TlsPolicy {
            allow_self_signed: false,
            custom_ca_pem: Some(cert_pem),
            pinned_spki_sha256: vec![expected_spki],
        };
        let client = WssClient::new(
            server_url,
            "dev-42",
            "tok-secret-123",
            Some("rust-agent".into()),
            &policy,
            BackoffPolicy::default(),
        )
        .unwrap();

        let mut conn = client.connect_once().await.unwrap();
        conn.send_json(&AgentToServerMessage::Ping(crate::protocol::PingPongMessage {
            ts: Some(1234),
        }))
        .await
        .unwrap();
        match conn.recv().await.unwrap().unwrap() {
            WssInbound::Text(t) => assert!(t.contains("\"type\":\"ping\"")),
            other => panic!("unexpected inbound: {other:?}"),
        }

        let vft = crate::vft1::encode_vft1_frame("ft-1", 0, 0, 0, b"hello").unwrap();
        conn.send_binary(vft.clone()).await.unwrap();
        match conn.recv().await.unwrap().unwrap() {
            WssInbound::Binary(b) => assert_eq!(b, vft),
            other => panic!("unexpected binary inbound: {other:?}"),
        }
        let _ = conn.close().await;
        server_task.await.unwrap();
    }
}
