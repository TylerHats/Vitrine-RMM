//! `vitrine-core` — shared Wire Protocol v3 types, TLS/WSS/HTTP transport,
//! Ed25519 OTA verification, VFT1 binary file transfer, VMF1/VMF2/VH26/VVID
//! media framing, OTA rollback state machine, and configuration loading for
//! all Vitrine RMM Rust agents.

pub mod config;
pub mod crypto;
pub mod ota;
pub mod protocol;
pub mod transport;
pub mod vft1;
pub mod vmf;

pub use protocol::{APP_SCHEMA_VERSION, PROTOCOL_VERSION};
