//! `vitrine-companion` — Windows Background Companion Service, `--media-helper`
//! interactive session child (`TokenUIAccess = 1` + dual overlapped Named Pipes),
//! `--setup-codecs` FFmpeg provisioning, and `--self-test` diagnostics.

pub mod codecs;
pub mod fs_vft;
pub mod jpeg;
pub mod media;
pub mod ota_update;
pub mod privacy;
pub mod pty;
pub mod tasks;
pub mod telemetry;
pub mod tray_ipc;
pub mod worker;

use std::path::{Path, PathBuf};

use serde_json::json;
use vitrine_core::protocol::{VideoCodec, PROTOCOL_VERSION};
use vitrine_core::vft1::{decode_vft1_frame, encode_vft1_frame, VFT1_FLAG_EOF};
use vitrine_core::vmf::{make_video_flags, VideoCodecId, Vmf1Frame, Vmf2Frame};
use vitrine_win_common::rcdata::read_embedded_config_json;

/// Parsed CLI command for `vitrine-companion`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompanionCli {
    Service,
    UserMode {
        qs_dir: Option<PathBuf>,
    },
    MediaHelper {
        pipe_prefix: String,
        session_id: String,
        mode: String,
        fps: i32,
        max_width: i32,
        quality: i32,
        monitor_index: i32,
        codec_id: i32,
        show_cursor: bool,
    },
    SetupCodecs,
    SelfTest,
    CheckElevation,
    Uninstall {
        companion_only: bool,
    },
}

/// Parses `vitrine-companion.exe` CLI arguments.
#[must_use]
pub fn parse_companion_cli(args: &[String]) -> CompanionCli {
    if args.len() >= 8 && args[1].eq_ignore_ascii_case("--media-helper") {
        let mon = args.get(8).and_then(|s| s.parse().ok()).unwrap_or(0);
        let codec_id = args.get(9).and_then(|s| s.parse().ok()).unwrap_or(0);
        let show_cursor = args
            .get(10)
            .and_then(|s| s.parse::<i32>().ok())
            .map(|v| v != 0)
            .unwrap_or(true);
        return CompanionCli::MediaHelper {
            pipe_prefix: args[2].clone(),
            session_id: args[3].clone(),
            mode: args[4].clone(),
            fps: args[5].parse().unwrap_or(15),
            max_width: args[6].parse().unwrap_or(1920),
            quality: args[7].parse().unwrap_or(75),
            monitor_index: mon,
            codec_id,
            show_cursor,
        };
    }

    let mut user_mode = false;
    let mut qs_dir = None;
    let mut i = 1usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a.eq_ignore_ascii_case("--self-test") {
            return CompanionCli::SelfTest;
        }
        if a.eq_ignore_ascii_case("--setup-codecs") {
            return CompanionCli::SetupCodecs;
        }
        if a.eq_ignore_ascii_case("--check-elevation") {
            return CompanionCli::CheckElevation;
        }
        if a.eq_ignore_ascii_case("--uninstall") {
            return CompanionCli::Uninstall {
                companion_only: false,
            };
        }
        if a.eq_ignore_ascii_case("--remove-companion-only") {
            return CompanionCli::Uninstall {
                companion_only: true,
            };
        }
        if a.eq_ignore_ascii_case("--user-mode") {
            user_mode = true;
        } else if a.eq_ignore_ascii_case("--qs-dir") && i + 1 < args.len() {
            i += 1;
            qs_dir = Some(PathBuf::from(&args[i]));
        }
        i += 1;
    }

    if user_mode {
        CompanionCli::UserMode { qs_dir }
    } else {
        CompanionCli::Service
    }
}

/// Executes `--self-test` verifying embedded RCDATA, JPEG encoder, VMF1/VMF2/VFT1 codecs,
/// strict `h264`/`vp9`/`av1` codec probe, and WoL packet framing.
#[must_use]
pub fn run_self_test(self_dir: &Path) -> (bool, String) {
    let embedded_present = read_embedded_config_json().is_some();
    let encoders = codecs::enum_windows_video_encoders(self_dir);
    let decoders = codecs::enum_windows_video_decoders(self_dir);
    let codecs_strict = encoders
        .iter()
        .chain(decoders.iter())
        .all(|c| matches!(c.codec, VideoCodec::H264 | VideoCodec::Vp9 | VideoCodec::Av1));

    let bgra = vec![0x7Fu8; 16 * 16 * 4];
    let jpeg_ok = jpeg::encode_pixels_to_jpeg(&bgra, 16, 16, 64, 4, true, false, 75)
        .is_some_and(|j| j.starts_with(&[0xFF, 0xD8]) && j.ends_with(&[0xFF, 0xD9]));

    let vmf1_ok = Vmf1Frame {
        session_id: "selftest".into(),
        width: 16,
        height: 16,
        jpeg_payload: vec![0xFF, 0xD8, 0xFF, 0xD9],
    }
    .encode()
    .and_then(|b| Vmf1Frame::decode(&b))
    .is_ok();

    let vmf2_ok = Vmf2Frame {
        session_id: "selftest".into(),
        codec: VideoCodecId::H264,
        flags: make_video_flags(true, false),
        width: 1920,
        height: 1080,
        timestamp_ms: 1,
        payload: vec![0, 0, 0, 1, 0x67],
    }
    .encode()
    .and_then(|b| Vmf2Frame::decode(&b))
    .is_ok();

    let vft1_ok = encode_vft1_frame("selftest", VFT1_FLAG_EOF, 0, 0, b"ok")
        .and_then(|b| decode_vft1_frame(&b))
        .is_ok();

    let wol_ok = tasks::build_wol_magic_packet("00:11:22:33:44:55").is_ok();
    let ok = codecs_strict && jpeg_ok && vmf1_ok && vmf2_ok && vft1_ok && wol_ok;

    let report = json!({
        "ok": ok,
        "version": env!("CARGO_PKG_VERSION"),
        "protocolVersion": PROTOCOL_VERSION,
        "embeddedConfigPresent": embedded_present,
        "codecsStrict": codecs_strict,
        "encoderCount": encoders.len(),
        "decoderCount": decoders.len(),
        "jpegOk": jpeg_ok,
        "vmf1Ok": vmf1_ok,
        "vmf2Ok": vmf2_ok,
        "vft1Ok": vft1_ok,
        "wolOk": wol_ok,
    })
    .to_string();
    (ok, report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_companion_cli_modes_and_runs_self_test() {
        let mh = parse_companion_cli(&[
            "vitrine-companion.exe".into(),
            "--media-helper".into(),
            r"\\.\pipe\test".into(),
            "sess-1".into(),
            "ghost".into(),
            "20".into(),
            "1920".into(),
            "80".into(),
            "1".into(),
            "2".into(),
            "0".into(),
        ]);
        assert_eq!(
            mh,
            CompanionCli::MediaHelper {
                pipe_prefix: r"\\.\pipe\test".into(),
                session_id: "sess-1".into(),
                mode: "ghost".into(),
                fps: 20,
                max_width: 1920,
                quality: 80,
                monitor_index: 1,
                codec_id: 2,
                show_cursor: false,
            }
        );

        assert_eq!(
            parse_companion_cli(&["bin".into(), "--setup-codecs".into()]),
            CompanionCli::SetupCodecs
        );
        assert_eq!(
            parse_companion_cli(&["bin".into(), "--self-test".into()]),
            CompanionCli::SelfTest
        );

        let dir = tempfile::tempdir().unwrap();
        let (ok, report) = run_self_test(dir.path());
        assert!(ok, "self-test failed: {report}");
        assert!(report.contains("\"protocolVersion\":3"));
    }
}
