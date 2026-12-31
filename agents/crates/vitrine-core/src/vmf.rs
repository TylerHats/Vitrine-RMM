//! Byte-exact Vitrine Media Frame (VMF1, VMF2, VH26, VVID) binary codecs.
//!
//! Matches `backend/src/services/agent/socketHub.ts` and
//! `backend/src/services/media/mediaHub.ts` byte-for-byte.
//!
//! Strictly supports only JPEG (VMF1) and H.264 / VP9 / AV1 (codec IDs 1, 2, 3).
//! Any unknown or disallowed codec ID or name is rejected.

use thiserror::Error;

pub const VMF1_MAGIC: [u8; 4] = *b"VMF1";
pub const VMF2_MAGIC: [u8; 4] = *b"VMF2";
pub const VH26_MAGIC: [u8; 4] = *b"VH26";
pub const VVID_MAGIC: [u8; 4] = *b"VVID";

/// Frame flag bit 0: IDR / keyframe.
pub const VMF_FLAG_KEYFRAME: u8 = 0x01;
/// Frame flag bit 1: hardware-accelerated encoder produced this frame.
pub const VMF_FLAG_HW: u8 = 0x02;

/// Maximum incoming/outgoing media frame payload size (4 MiB), matching `socketHub.ts` & `mediaHub.ts`.
pub const MAX_MEDIA_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VmfError {
    #[error("frame too short: need at least {min} bytes, got {actual}")]
    FrameTooShort { min: usize, actual: usize },
    #[error("unknown VMF magic header: {0:?}")]
    InvalidMagic([u8; 4]),
    #[error("invalid sessionId length: {0} (must be 1..=255)")]
    InvalidSessionIdLength(usize),
    #[error("sessionId is not valid UTF-8")]
    InvalidSessionIdUtf8,
    #[error("unsupported or disallowed video codec ID: {0} (only 1=h264, 2=vp9, 3=av1 allowed)")]
    UnsupportedCodecId(u8),
    #[error("unsupported or disallowed video codec name: {0}")]
    UnsupportedCodecName(String),
    #[error("empty media frame payload")]
    EmptyPayload,
    #[error("media frame payload exceeds 4 MiB limit ({0} bytes)")]
    PayloadTooLarge(usize),
}

/// Allowed video codecs in Vitrine Wire Protocol v3.
/// Strictly limited to H.264 (1), VP9 (2), and AV1 (3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum VideoCodecId {
    H264 = 1,
    Vp9 = 2,
    Av1 = 3,
}

impl VideoCodecId {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::H264 => "h264",
            Self::Vp9 => "vp9",
            Self::Av1 => "av1",
        }
    }

    pub fn from_codec_name(name: &str) -> Result<Self, VmfError> {
        match name.trim().to_ascii_lowercase().as_str() {
            "h264" => Ok(Self::H264),
            "vp9" => Ok(Self::Vp9),
            "av1" => Ok(Self::Av1),
            other => Err(VmfError::UnsupportedCodecName(other.to_string())),
        }
    }
}

impl TryFrom<u8> for VideoCodecId {
    type Error = VmfError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::H264),
            2 => Ok(Self::Vp9),
            3 => Ok(Self::Av1),
            other => Err(VmfError::UnsupportedCodecId(other)),
        }
    }
}

/// Helper to build the 1-byte video flags field (`bit0 = keyframe`, `bit1 = hw`).
#[must_use]
pub const fn make_video_flags(keyframe: bool, hw: bool) -> u8 {
    (if keyframe { VMF_FLAG_KEYFRAME } else { 0 }) | (if hw { VMF_FLAG_HW } else { 0 })
}

fn validate_payload(payload: &[u8]) -> Result<(), VmfError> {
    if payload.is_empty() {
        return Err(VmfError::EmptyPayload);
    }
    if payload.len() > MAX_MEDIA_FRAME_BYTES {
        return Err(VmfError::PayloadTooLarge(payload.len()));
    }
    Ok(())
}

fn validate_session_id(session_id: &str) -> Result<&[u8], VmfError> {
    let bytes = session_id.as_bytes();
    if bytes.is_empty() || bytes.len() > u8::MAX as usize {
        return Err(VmfError::InvalidSessionIdLength(bytes.len()));
    }
    Ok(bytes)
}

/// Agent-to-server JPEG frame:
/// `[4B "VMF1"][1B sidLen][sidLen B sessionId][2B width BE][2B height BE][jpeg]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vmf1Frame {
    pub session_id: String,
    pub width: u16,
    pub height: u16,
    pub jpeg_payload: Vec<u8>,
}

impl Vmf1Frame {
    pub fn encode(&self) -> Result<Vec<u8>, VmfError> {
        let sid = validate_session_id(&self.session_id)?;
        validate_payload(&self.jpeg_payload)?;
        let mut out = Vec::with_capacity(9 + sid.len() + self.jpeg_payload.len());
        out.extend_from_slice(&VMF1_MAGIC);
        out.push(sid.len() as u8);
        out.extend_from_slice(sid);
        out.extend_from_slice(&self.width.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&self.jpeg_payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, VmfError> {
        if bytes.len() < 10 {
            return Err(VmfError::FrameTooShort {
                min: 10,
                actual: bytes.len(),
            });
        }
        let magic: [u8; 4] = bytes[0..4].try_into().unwrap();
        if magic != VMF1_MAGIC {
            return Err(VmfError::InvalidMagic(magic));
        }
        let sid_len = bytes[4] as usize;
        if sid_len == 0 {
            return Err(VmfError::InvalidSessionIdLength(0));
        }
        let header_len = 9 + sid_len;
        if bytes.len() <= header_len {
            return Err(VmfError::FrameTooShort {
                min: header_len + 1,
                actual: bytes.len(),
            });
        }
        let session_id = std::str::from_utf8(&bytes[5..5 + sid_len])
            .map_err(|_| VmfError::InvalidSessionIdUtf8)?
            .to_string();
        let width = u16::from_be_bytes([bytes[5 + sid_len], bytes[6 + sid_len]]);
        let height = u16::from_be_bytes([bytes[7 + sid_len], bytes[8 + sid_len]]);
        let payload = &bytes[header_len..];
        validate_payload(payload)?;
        Ok(Self {
            session_id,
            width,
            height,
            jpeg_payload: payload.to_vec(),
        })
    }
}

/// Agent-to-server multi-codec video frame:
/// `[4B "VMF2"][1B sidLen][sidLen B sessionId][1B codecId (1|2|3)][1B flags][2B width BE][2B height BE][4B ts BE][payload]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vmf2Frame {
    pub session_id: String,
    pub codec: VideoCodecId,
    pub flags: u8,
    pub width: u16,
    pub height: u16,
    pub timestamp_ms: u32,
    pub payload: Vec<u8>,
}

impl Vmf2Frame {
    #[must_use]
    pub const fn is_keyframe(&self) -> bool {
        (self.flags & VMF_FLAG_KEYFRAME) != 0
    }

    #[must_use]
    pub const fn is_hw(&self) -> bool {
        (self.flags & VMF_FLAG_HW) != 0
    }

    pub fn encode(&self) -> Result<Vec<u8>, VmfError> {
        let sid = validate_session_id(&self.session_id)?;
        validate_payload(&self.payload)?;
        let mut out = Vec::with_capacity(15 + sid.len() + self.payload.len());
        out.extend_from_slice(&VMF2_MAGIC);
        out.push(sid.len() as u8);
        out.extend_from_slice(sid);
        out.push(self.codec.as_u8());
        out.push(self.flags);
        out.extend_from_slice(&self.width.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, VmfError> {
        if bytes.len() < 16 {
            return Err(VmfError::FrameTooShort {
                min: 16,
                actual: bytes.len(),
            });
        }
        let magic: [u8; 4] = bytes[0..4].try_into().unwrap();
        if magic != VMF2_MAGIC {
            return Err(VmfError::InvalidMagic(magic));
        }
        let sid_len = bytes[4] as usize;
        if sid_len == 0 {
            return Err(VmfError::InvalidSessionIdLength(0));
        }
        let header_len = 15 + sid_len;
        if bytes.len() <= header_len {
            return Err(VmfError::FrameTooShort {
                min: header_len + 1,
                actual: bytes.len(),
            });
        }
        let session_id = std::str::from_utf8(&bytes[5..5 + sid_len])
            .map_err(|_| VmfError::InvalidSessionIdUtf8)?
            .to_string();
        let codec = VideoCodecId::try_from(bytes[5 + sid_len])?;
        let flags = bytes[6 + sid_len];
        let width = u16::from_be_bytes([bytes[7 + sid_len], bytes[8 + sid_len]]);
        let height = u16::from_be_bytes([bytes[9 + sid_len], bytes[10 + sid_len]]);
        let timestamp_ms = u32::from_be_bytes([
            bytes[11 + sid_len],
            bytes[12 + sid_len],
            bytes[13 + sid_len],
            bytes[14 + sid_len],
        ]);
        let payload = &bytes[header_len..];
        validate_payload(payload)?;
        Ok(Self {
            session_id,
            codec,
            flags,
            width,
            height,
            timestamp_ms,
            payload: payload.to_vec(),
        })
    }
}

/// Server-to-viewer H.264 frame (13-byte header):
/// `[4B "VH26"][1B flags][2B width BE][2B height BE][4B ts BE][payload]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vh26Frame {
    pub flags: u8,
    pub width: u16,
    pub height: u16,
    pub timestamp_ms: u32,
    pub payload: Vec<u8>,
}

impl Vh26Frame {
    pub const HEADER_LEN: usize = 13;

    #[must_use]
    pub const fn is_keyframe(&self) -> bool {
        (self.flags & VMF_FLAG_KEYFRAME) != 0
    }

    #[must_use]
    pub const fn is_hw(&self) -> bool {
        (self.flags & VMF_FLAG_HW) != 0
    }

    pub fn encode(&self) -> Result<Vec<u8>, VmfError> {
        validate_payload(&self.payload)?;
        let mut out = Vec::with_capacity(Self::HEADER_LEN + self.payload.len());
        out.extend_from_slice(&VH26_MAGIC);
        out.push(self.flags);
        out.extend_from_slice(&self.width.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, VmfError> {
        if bytes.len() <= Self::HEADER_LEN {
            return Err(VmfError::FrameTooShort {
                min: Self::HEADER_LEN + 1,
                actual: bytes.len(),
            });
        }
        let magic: [u8; 4] = bytes[0..4].try_into().unwrap();
        if magic != VH26_MAGIC {
            return Err(VmfError::InvalidMagic(magic));
        }
        let flags = bytes[4];
        let width = u16::from_be_bytes([bytes[5], bytes[6]]);
        let height = u16::from_be_bytes([bytes[7], bytes[8]]);
        let timestamp_ms = u32::from_be_bytes([bytes[9], bytes[10], bytes[11], bytes[12]]);
        let payload = &bytes[Self::HEADER_LEN..];
        validate_payload(payload)?;
        Ok(Self {
            flags,
            width,
            height,
            timestamp_ms,
            payload: payload.to_vec(),
        })
    }
}

/// Server-to-viewer multi-codec video frame (14-byte header):
/// `[4B "VVID"][1B codecId (1|2|3)][1B flags][2B width BE][2B height BE][4B ts BE][payload]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VvidFrame {
    pub codec: VideoCodecId,
    pub flags: u8,
    pub width: u16,
    pub height: u16,
    pub timestamp_ms: u32,
    pub payload: Vec<u8>,
}

impl VvidFrame {
    pub const HEADER_LEN: usize = 14;

    #[must_use]
    pub const fn is_keyframe(&self) -> bool {
        (self.flags & VMF_FLAG_KEYFRAME) != 0
    }

    #[must_use]
    pub const fn is_hw(&self) -> bool {
        (self.flags & VMF_FLAG_HW) != 0
    }

    pub fn encode(&self) -> Result<Vec<u8>, VmfError> {
        validate_payload(&self.payload)?;
        let mut out = Vec::with_capacity(Self::HEADER_LEN + self.payload.len());
        out.extend_from_slice(&VVID_MAGIC);
        out.push(self.codec.as_u8());
        out.push(self.flags);
        out.extend_from_slice(&self.width.to_be_bytes());
        out.extend_from_slice(&self.height.to_be_bytes());
        out.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, VmfError> {
        if bytes.len() <= Self::HEADER_LEN {
            return Err(VmfError::FrameTooShort {
                min: Self::HEADER_LEN + 1,
                actual: bytes.len(),
            });
        }
        let magic: [u8; 4] = bytes[0..4].try_into().unwrap();
        if magic != VVID_MAGIC {
            return Err(VmfError::InvalidMagic(magic));
        }
        let codec = VideoCodecId::try_from(bytes[4])?;
        let flags = bytes[5];
        let width = u16::from_be_bytes([bytes[6], bytes[7]]);
        let height = u16::from_be_bytes([bytes[8], bytes[9]]);
        let timestamp_ms = u32::from_be_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]);
        let payload = &bytes[Self::HEADER_LEN..];
        validate_payload(payload)?;
        Ok(Self {
            codec,
            flags,
            width,
            height,
            timestamp_ms,
            payload: payload.to_vec(),
        })
    }
}

/// Unified decoded VMF binary packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VmfPacket {
    Vmf1(Vmf1Frame),
    Vmf2(Vmf2Frame),
    Vh26(Vh26Frame),
    Vvid(VvidFrame),
}

impl VmfPacket {
    pub fn decode(bytes: &[u8]) -> Result<Self, VmfError> {
        if bytes.len() < 4 {
            return Err(VmfError::FrameTooShort {
                min: 4,
                actual: bytes.len(),
            });
        }
        let magic: [u8; 4] = bytes[0..4].try_into().unwrap();
        match magic {
            VMF1_MAGIC => Ok(Self::Vmf1(Vmf1Frame::decode(bytes)?)),
            VMF2_MAGIC => Ok(Self::Vmf2(Vmf2Frame::decode(bytes)?)),
            VH26_MAGIC => Ok(Self::Vh26(Vh26Frame::decode(bytes)?)),
            VVID_MAGIC => Ok(Self::Vvid(VvidFrame::decode(bytes)?)),
            other => Err(VmfError::InvalidMagic(other)),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, VmfError> {
        match self {
            Self::Vmf1(f) => f.encode(),
            Self::Vmf2(f) => f.encode(),
            Self::Vh26(f) => f.encode(),
            Self::Vvid(f) => f.encode(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vmf1_exact_wire_layout() {
        let frame = Vmf1Frame {
            session_id: "sess-1".into(),
            width: 1920,
            height: 1080,
            jpeg_payload: vec![0xFF, 0xD8, 0xFF, 0xD9],
        };
        let encoded = frame.encode().unwrap();
        assert_eq!(&encoded[0..4], b"VMF1");
        assert_eq!(encoded[4], 6);
        assert_eq!(&encoded[5..11], b"sess-1");
        assert_eq!(u16::from_be_bytes([encoded[11], encoded[12]]), 1920);
        assert_eq!(u16::from_be_bytes([encoded[13], encoded[14]]), 1080);
        assert_eq!(&encoded[15..], &[0xFF, 0xD8, 0xFF, 0xD9]);
        assert_eq!(VmfPacket::decode(&encoded).unwrap(), VmfPacket::Vmf1(frame));
    }

    #[test]
    fn vmf2_exact_wire_layout_and_codec_rejection() {
        let frame = Vmf2Frame {
            session_id: "s42".into(),
            codec: VideoCodecId::Av1,
            flags: make_video_flags(true, true),
            width: 2560,
            height: 1440,
            timestamp_ms: 0x0102_0304,
            payload: vec![0x12, 0x34],
        };
        let mut encoded = frame.encode().unwrap();
        assert_eq!(&encoded[0..4], b"VMF2");
        assert_eq!(encoded[4], 3);
        assert_eq!(&encoded[5..8], b"s42");
        assert_eq!(encoded[8], 3); // av1
        assert_eq!(encoded[9], 0x03); // key + hw
        assert_eq!(u16::from_be_bytes([encoded[10], encoded[11]]), 2560);
        assert_eq!(u16::from_be_bytes([encoded[12], encoded[13]]), 1440);
        assert_eq!(
            u32::from_be_bytes([encoded[14], encoded[15], encoded[16], encoded[17]]),
            0x0102_0304
        );
        assert_eq!(&encoded[18..], &[0x12, 0x34]);
        assert_eq!(VmfPacket::decode(&encoded).unwrap(), VmfPacket::Vmf2(frame));

        // Corrupt codec ID to disallowed values (0, 4, 5, 255)
        for bad_id in [0u8, 4, 5, 99, 255] {
            encoded[8] = bad_id;
            assert_eq!(
                Vmf2Frame::decode(&encoded),
                Err(VmfError::UnsupportedCodecId(bad_id))
            );
        }
    }

    #[test]
    fn vh26_and_vvid_exact_wire_layout() {
        let vh26 = Vh26Frame {
            flags: make_video_flags(true, false),
            width: 1280,
            height: 720,
            timestamp_ms: 999,
            payload: vec![0, 0, 0, 1, 0x67],
        };
        let enc_vh26 = vh26.encode().unwrap();
        assert_eq!(enc_vh26.len(), 13 + 5);
        assert_eq!(&enc_vh26[0..4], b"VH26");
        assert_eq!(enc_vh26[4], 0x01);
        assert_eq!(u16::from_be_bytes([enc_vh26[5], enc_vh26[6]]), 1280);
        assert_eq!(u16::from_be_bytes([enc_vh26[7], enc_vh26[8]]), 720);
        assert_eq!(
            u32::from_be_bytes([enc_vh26[9], enc_vh26[10], enc_vh26[11], enc_vh26[12]]),
            999
        );
        assert_eq!(
            VmfPacket::decode(&enc_vh26).unwrap(),
            VmfPacket::Vh26(vh26)
        );

        let vvid = VvidFrame {
            codec: VideoCodecId::Vp9,
            flags: make_video_flags(false, true),
            width: 1920,
            height: 1080,
            timestamp_ms: 12345,
            payload: vec![0xAA, 0xBB, 0xCC],
        };
        let mut enc_vvid = vvid.encode().unwrap();
        assert_eq!(enc_vvid.len(), 14 + 3);
        assert_eq!(&enc_vvid[0..4], b"VVID");
        assert_eq!(enc_vvid[4], 2);
        assert_eq!(enc_vvid[5], 0x02);
        assert_eq!(u16::from_be_bytes([enc_vvid[6], enc_vvid[7]]), 1920);
        assert_eq!(u16::from_be_bytes([enc_vvid[8], enc_vvid[9]]), 1080);
        assert_eq!(
            u32::from_be_bytes([enc_vvid[10], enc_vvid[11], enc_vvid[12], enc_vvid[13]]),
            12345
        );
        assert_eq!(
            VmfPacket::decode(&enc_vvid).unwrap(),
            VmfPacket::Vvid(vvid)
        );

        // Disallowed codec ID in VVID must fail
        enc_vvid[4] = 4;
        assert_eq!(
            VvidFrame::decode(&enc_vvid),
            Err(VmfError::UnsupportedCodecId(4))
        );
    }

    #[test]
    fn codec_name_rejects_disallowed_codecs() {
        assert_eq!(VideoCodecId::from_codec_name("h264"), Ok(VideoCodecId::H264));
        assert_eq!(VideoCodecId::from_codec_name("VP9"), Ok(VideoCodecId::Vp9));
        assert_eq!(VideoCodecId::from_codec_name(" av1 "), Ok(VideoCodecId::Av1));
        assert!(VideoCodecId::from_codec_name("hevc").is_err());
        assert!(VideoCodecId::from_codec_name("h265").is_err());
        assert!(VideoCodecId::from_codec_name("h.265").is_err());
        assert!(VideoCodecId::from_codec_name("vp8").is_err());
    }
}
