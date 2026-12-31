//! Video codec probing (Windows Media Foundation HW/SW MFTs + FFmpeg) and
//! `--setup-codecs` FFmpeg codec-pack provisioning.
//!
//! Strictly supports ONLY `h264`, `vp9`, and `av1` video codecs.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use vitrine_core::protocol::{VideoCodec, VideoCodecEntry};
use vitrine_win_common::path_util::{
    is_valid_pe_header, parse_expected_sha256_from_text, url_encode_ascii,
};
use vitrine_win_common::security::{
    grant_users_read_exec_acl, is_safe_directory_no_reparse, is_win_process_elevated, random_hex,
};
use vitrine_win_common::service::detect_windows_arch;
use vitrine_win_common::winhttp::{http_download_to_file, http_request};

/// Classifies a Media Foundation MFT friendly name into a hardware vendor backend
/// (`nvenc`, `amf`, `qsv`, `mf_hw`) or returns `None` if it is Microsoft's software MFT.
#[must_use]
pub fn classify_mft_vendor_backend(friendly_name: &str) -> Option<&'static str> {
    let low = friendly_name.to_ascii_lowercase();
    if low.contains("microsoft h264") || low.contains("microsoft h.264") {
        return None;
    }
    if low.contains("nvidia") || low.contains("nvenc") {
        Some("nvenc")
    } else if low.contains("amd") || low.contains("radeon") || low.contains("amf") {
        Some("amf")
    } else if low.contains("intel") || low.contains("quick sync") || low.contains("qsv") {
        Some("qsv")
    } else {
        Some("mf_hw")
    }
}

/// Checks if an FFmpeg `-encoders` or `-decoders` output lists a standalone codec token.
#[must_use]
pub fn has_ffmpeg_codec_token(output: &str, token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    let bytes = output.as_bytes();
    let t_bytes = token.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = output[pos..].find(token) {
        let idx = pos + rel;
        let left_ok = idx == 0 || matches!(bytes[idx - 1], b' ' | b'\t');
        let end = idx + t_bytes.len();
        let right_ok = end >= bytes.len() || matches!(bytes[end], b' ' | b'\t' | b'\r' | b'\n');
        if left_ok && right_ok {
            return true;
        }
        pos = end;
    }
    false
}

/// Parses FFmpeg `-encoders` text strictly for allowed codecs (`h264`, `vp9`, `av1`).
#[must_use]
pub fn parse_ffmpeg_encoders(enc_output: &str) -> Vec<VideoCodecEntry> {
    let mut out = Vec::new();
    let specs: &[(VideoCodec, &str, bool, &str)] = &[
        (VideoCodec::H264, "h264_nvenc", true, "nvenc"),
        (VideoCodec::H264, "h264_amf", true, "amf"),
        (VideoCodec::H264, "h264_qsv", true, "qsv"),
        (VideoCodec::H264, "libx264", false, "ffmpeg"),
        (VideoCodec::Vp9, "vp9_qsv", true, "qsv"),
        (VideoCodec::Vp9, "libvpx-vp9", false, "ffmpeg"),
        (VideoCodec::Av1, "av1_nvenc", true, "nvenc"),
        (VideoCodec::Av1, "av1_amf", true, "amf"),
        (VideoCodec::Av1, "av1_qsv", true, "qsv"),
        (VideoCodec::Av1, "libsvtav1", false, "ffmpeg"),
    ];
    for &(codec, ff_name, hw, backend) in specs {
        if has_ffmpeg_codec_token(enc_output, ff_name) {
            push_unique_codec(&mut out, codec, hw, backend);
        }
    }
    out
}

/// Parses FFmpeg `-decoders` text strictly for allowed codecs (`h264`, `vp9`, `av1`).
#[must_use]
pub fn parse_ffmpeg_decoders(dec_output: &str) -> Vec<VideoCodecEntry> {
    let mut out = Vec::new();
    let specs: &[(VideoCodec, &str, bool, &str)] = &[
        (VideoCodec::H264, "h264_cuvid", true, "nvdec"),
        (VideoCodec::H264, "h264_qsv", true, "qsv"),
        (VideoCodec::H264, "h264", false, "ffmpeg"),
        (VideoCodec::Vp9, "vp9_cuvid", true, "nvdec"),
        (VideoCodec::Vp9, "vp9_qsv", true, "qsv"),
        (VideoCodec::Vp9, "vp9", false, "ffmpeg"),
        (VideoCodec::Vp9, "libvpx-vp9", false, "ffmpeg"),
        (VideoCodec::Av1, "av1_cuvid", true, "nvdec"),
        (VideoCodec::Av1, "av1_qsv", true, "qsv"),
        (VideoCodec::Av1, "libdav1d", false, "ffmpeg"),
        (VideoCodec::Av1, "av1", false, "ffmpeg"),
    ];
    for &(codec, ff_name, hw, backend) in specs {
        if has_ffmpeg_codec_token(dec_output, ff_name) {
            push_unique_codec(&mut out, codec, hw, backend);
        }
    }
    out
}

fn push_unique_codec(
    list: &mut Vec<VideoCodecEntry>,
    codec: VideoCodec,
    hw: bool,
    backend: &str,
) {
    let dup = list
        .iter()
        .any(|e| e.codec == codec && e.hw == hw && e.backend.as_deref() == Some(backend));
    if !dup {
        list.push(VideoCodecEntry {
            codec,
            hw,
            backend: Some(backend.to_string()),
        });
    }
}

/// Locates `ffmpeg.exe` under `<self_dir>\codecs\ffmpeg.exe`, `<self_dir>\ffmpeg.exe`, or `PATH`.
#[must_use]
pub fn find_windows_ffmpeg_path(self_dir: &Path) -> Option<PathBuf> {
    let candidates = [
        self_dir.join("codecs").join("ffmpeg.exe"),
        self_dir.join("ffmpeg.exe"),
    ];
    for c in candidates {
        if c.is_file() {
            return Some(c);
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        let sep = if cfg!(windows) { ';' } else { ':' };
        for dir in path_env.split(sep) {
            let p = Path::new(dir).join(if cfg!(windows) { "ffmpeg.exe" } else { "ffmpeg" });
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// Probes available Windows video encoders (`h264`, `vp9`, `av1` ONLY) via Media Foundation
/// HW/SW MFT enumeration (`MFTEnumEx` in `mfplat.dll`) and optional `ffmpeg.exe`.
#[must_use]
pub fn enum_windows_video_encoders(self_dir: &Path) -> Vec<VideoCodecEntry> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        probe_mf_mfts(true, &mut out);
    }
    if let Some(ff) = find_windows_ffmpeg_path(self_dir) {
        if let Ok(output) = Command::new(&ff)
            .args(["-hide_banner", "-encoders"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                for entry in parse_ffmpeg_encoders(&text) {
                    push_unique_codec(
                        &mut out,
                        entry.codec,
                        entry.hw,
                        entry.backend.as_deref().unwrap_or("ffmpeg"),
                    );
                }
            }
        }
    }
    out
}

/// Probes available Windows video decoders (`h264`, `vp9`, `av1` ONLY) via Media Foundation
/// HW/SW MFT enumeration and optional `ffmpeg.exe`.
#[must_use]
pub fn enum_windows_video_decoders(self_dir: &Path) -> Vec<VideoCodecEntry> {
    let mut out = Vec::new();
    #[cfg(windows)]
    {
        probe_mf_mfts(false, &mut out);
    }
    if let Some(ff) = find_windows_ffmpeg_path(self_dir) {
        if let Ok(output) = Command::new(&ff)
            .args(["-hide_banner", "-decoders"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                for entry in parse_ffmpeg_decoders(&text) {
                    push_unique_codec(
                        &mut out,
                        entry.codec,
                        entry.hw,
                        entry.backend.as_deref().unwrap_or("ffmpeg"),
                    );
                }
            }
        }
    }
    out
}

/// Dynamically loads `mfplat.dll` and `ole32.dll` to enumerate HW and SW MFTs strictly
/// for `MFVideoFormat_H264`, `MFVideoFormat_VP90`, and `MFVideoFormat_AV1`.
#[cfg(windows)]
fn probe_mf_mfts(encoders: bool, out: &mut Vec<VideoCodecEntry>) {
    use core::ffi::c_void;
    use core::ptr;
    use vitrine_win_common::path_util::to_wide_null;
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };

    #[repr(C)]
    struct MftRegisterTypeInfo {
        guid_major_type: GUID,
        guid_subtype: GUID,
    }

    type FnMfStartup = unsafe extern "system" fn(u32, u32) -> i32;
    type FnMfShutdown = unsafe extern "system" fn() -> i32;
    type FnMftEnumEx = unsafe extern "system" fn(
        GUID,
        u32,
        *const MftRegisterTypeInfo,
        *const MftRegisterTypeInfo,
        *mut *mut *mut c_void,
        *mut u32,
    ) -> i32;
    type FnCoInitEx = unsafe extern "system" fn(*mut c_void, u32) -> i32;
    type FnCoUninit = unsafe extern "system" fn();
    type FnCoTaskMemFree = unsafe extern "system" fn(*mut c_void);

    const MF_VERSION: u32 = 0x0002_0070;
    const MFT_ENUM_FLAG_SYNCMFT: u32 = 0x01;
    const MFT_ENUM_FLAG_ASYNCMFT: u32 = 0x02;
    const MFT_ENUM_FLAG_HARDWARE: u32 = 0x04;
    const MFT_ENUM_FLAG_LOCALMFT: u32 = 0x10;
    const MFT_ENUM_FLAG_TRANSCODE_ONLY: u32 = 0x20;
    const MFT_ENUM_FLAG_SORTANDFILTER: u32 = 0x40;

    const MFT_CATEGORY_VIDEO_ENCODER: GUID = GUID {
        data1: 0xf79e_ac7d,
        data2: 0xe545,
        data3: 0x4387,
        data4: [0xbd, 0xee, 0xd6, 0x47, 0xd7, 0xbd, 0xe4, 0x2a],
    };
    const MFT_CATEGORY_VIDEO_DECODER: GUID = GUID {
        data1: 0xd6c0_2d4b,
        data2: 0x6833,
        data3: 0x45b4,
        data4: [0x97, 0x1a, 0x05, 0xa4, 0xb0, 0x4b, 0xab, 0x91],
    };
    const MF_MEDIA_TYPE_VIDEO: GUID = GUID {
        data1: 0x7364_6976,
        data2: 0x0000,
        data3: 0x0010,
        data4: [0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71],
    };
    const MF_VIDEO_FORMAT_H264: GUID = GUID {
        data1: 0x3436_3248,
        data2: 0x0000,
        data3: 0x0010,
        data4: [0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71],
    };
    const MF_VIDEO_FORMAT_VP90: GUID = GUID {
        data1: 0x3039_5056,
        data2: 0x0000,
        data3: 0x0010,
        data4: [0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71],
    };
    const MF_VIDEO_FORMAT_AV1: GUID = GUID {
        data1: 0x3130_5641,
        data2: 0x0000,
        data3: 0x0010,
        data4: [0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71],
    };

    unsafe {
        let h_mf = LoadLibraryExW(
            to_wide_null("mfplat.dll").as_ptr(),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        let h_ole = LoadLibraryExW(
            to_wide_null("ole32.dll").as_ptr(),
            ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if h_mf.is_null() || h_ole.is_null() {
            if !h_mf.is_null() {
                FreeLibrary(h_mf);
            }
            if !h_ole.is_null() {
                FreeLibrary(h_ole);
            }
            return;
        }

        let mf_startup: Option<FnMfStartup> =
            GetProcAddress(h_mf, c"MFStartup".as_ptr().cast()).map(|f| core::mem::transmute(f));
        let mf_shutdown: Option<FnMfShutdown> =
            GetProcAddress(h_mf, c"MFShutdown".as_ptr().cast()).map(|f| core::mem::transmute(f));
        let mft_enum_ex: Option<FnMftEnumEx> =
            GetProcAddress(h_mf, c"MFTEnumEx".as_ptr().cast()).map(|f| core::mem::transmute(f));
        let co_init: Option<FnCoInitEx> = GetProcAddress(h_ole, c"CoInitializeEx".as_ptr().cast())
            .map(|f| core::mem::transmute(f));
        let co_uninit: Option<FnCoUninit> =
            GetProcAddress(h_ole, c"CoUninitialize".as_ptr().cast())
                .map(|f| core::mem::transmute(f));
        let co_free: Option<FnCoTaskMemFree> =
            GetProcAddress(h_ole, c"CoTaskMemFree".as_ptr().cast())
                .map(|f| core::mem::transmute(f));

        if let (Some(startup), Some(shutdown), Some(enum_ex), Some(co_free)) =
            (mf_startup, mf_shutdown, mft_enum_ex, co_free)
        {
            let did_com = co_init.is_some_and(|f| f(ptr::null_mut(), 0) >= 0);
            if startup(MF_VERSION, 1) >= 0 {
                let category = if encoders {
                    MFT_CATEGORY_VIDEO_ENCODER
                } else {
                    MFT_CATEGORY_VIDEO_DECODER
                };
                let codecs = [
                    (VideoCodec::H264, MF_VIDEO_FORMAT_H264),
                    (VideoCodec::Vp9, MF_VIDEO_FORMAT_VP90),
                    (VideoCodec::Av1, MF_VIDEO_FORMAT_AV1),
                ];

                for (vc, subtype) in codecs {
                    let type_info = MftRegisterTypeInfo {
                        guid_major_type: MF_MEDIA_TYPE_VIDEO,
                        guid_subtype: subtype,
                    };
                    let (in_info, out_info) = if encoders {
                        (ptr::null(), &type_info as *const MftRegisterTypeInfo)
                    } else {
                        (&type_info as *const MftRegisterTypeInfo, ptr::null())
                    };

                    // Hardware MFT enumeration (MFT_ENUM_FLAG_HARDWARE only; never ASYNCMFT)
                    let mut pp_act: *mut *mut c_void = ptr::null_mut();
                    let mut count: u32 = 0;
                    let hw_flags = MFT_ENUM_FLAG_HARDWARE
                        | if encoders {
                            MFT_ENUM_FLAG_TRANSCODE_ONLY
                        } else {
                            0
                        };
                    if enum_ex(category, hw_flags, in_info, out_info, &mut pp_act, &mut count) >= 0
                        && count > 0
                        && !pp_act.is_null()
                    {
                        push_unique_codec(out, vc, true, "mf_hw");
                        release_mft_activates(pp_act, count, co_free);
                    }

                    // Software MFT enumeration
                    let mut pp_sw: *mut *mut c_void = ptr::null_mut();
                    let mut sw_count: u32 = 0;
                    let sw_flags = MFT_ENUM_FLAG_SYNCMFT
                        | MFT_ENUM_FLAG_ASYNCMFT
                        | MFT_ENUM_FLAG_LOCALMFT
                        | MFT_ENUM_FLAG_TRANSCODE_ONLY
                        | MFT_ENUM_FLAG_SORTANDFILTER;
                    if enum_ex(category, sw_flags, in_info, out_info, &mut pp_sw, &mut sw_count)
                        >= 0
                        && sw_count > 0
                        && !pp_sw.is_null()
                    {
                        push_unique_codec(out, vc, false, "mf_sw");
                        release_mft_activates(pp_sw, sw_count, co_free);
                    }
                }
                shutdown();
            }
            if did_com {
                if let Some(u) = co_uninit {
                    u();
                }
            }
        }

        FreeLibrary(h_mf);
        FreeLibrary(h_ole);
    }
}

#[cfg(windows)]
unsafe fn release_mft_activates(
    pp_act: *mut *mut core::ffi::c_void,
    count: u32,
    co_free: unsafe extern "system" fn(*mut core::ffi::c_void),
) {
    type FnRelease = unsafe extern "system" fn(*mut core::ffi::c_void) -> u32;
    for i in 0..count as usize {
        let obj = *pp_act.add(i);
        if !obj.is_null() {
            let vtbl = *(obj.cast::<*const *const core::ffi::c_void>());
            if !vtbl.is_null() {
                let release: FnRelease = core::mem::transmute(*vtbl.add(2));
                release(obj);
            }
        }
    }
    co_free(pp_act.cast());
}

/// Provisions `<self_dir>\codecs\ffmpeg.exe` from the Vitrine server codec-pack endpoint
/// (`/api/agent/codec-pack?os=windows&arch=...`) or SHA-256-verified upstream release,
/// matching `ensureWindowsFfmpegInstalled` in `vitrine-common.hpp`.
pub fn ensure_windows_ffmpeg_installed(
    self_dir: &Path,
    server_url: &str,
    auth_header_name: &str,
    auth_header_val: &str,
    allow_self_signed: bool,
) -> Result<String, String> {
    if !is_safe_directory_no_reparse(self_dir) {
        return Err("unsafe_self_dir".to_string());
    }

    let codecs_dir = self_dir.join("codecs");
    let final_path = codecs_dir.join("ffmpeg.exe");
    if final_path.is_file() {
        if let Ok(meta) = fs::metadata(&final_path) {
            if meta.len() >= 1024 * 1024 {
                if let Ok(hdr) = fs::read(&final_path).map(|v| v[..v.len().min(512)].to_vec()) {
                    if is_valid_pe_header(&hdr) {
                        return Ok("already_installed".to_string());
                    }
                }
            }
        }
    }

    fs::create_dir_all(&codecs_dir).map_err(|e| format!("codecs_dir_failed: {e}"))?;
    if !is_safe_directory_no_reparse(&codecs_dir) {
        return Err("codecs_dir_unsafe".to_string());
    }
    if is_win_process_elevated() {
        let _ = grant_users_read_exec_acl(&codecs_dir);
    }

    let arch = detect_windows_arch();
    let srv_base = server_url.trim().trim_end_matches('/');
    if !srv_base.is_empty() && !auth_header_val.is_empty() {
        let pack_url = format!(
            "{srv_base}/api/agent/codec-pack?os=windows&arch={}",
            url_encode_ascii(arch)
        );
        let stage_path = codecs_dir.join(format!("ffmpeg.exe.stage.{}", random_hex(4)));
        if let Ok((bytes, actual_sha, hdr_sha)) = http_download_to_file(
            &pack_url,
            &stage_path,
            &[(auth_header_name, auth_header_val)],
            allow_self_signed,
            160 * 1024 * 1024,
            60_000,
        ) {
            let sha_ok = hdr_sha
                .as_deref()
                .is_none_or(|expected| expected.eq_ignore_ascii_case(&actual_sha));
            let pe_ok = bytes >= 1024 * 1024
                && fs::read(&stage_path)
                    .map(|b| is_valid_pe_header(&b[..b.len().min(512)]))
                    .unwrap_or(false);
            if sha_ok && pe_ok && fs::rename(&stage_path, &final_path).is_ok() {
                if is_win_process_elevated() {
                    let _ = grant_users_read_exec_acl(&final_path);
                }
                return Ok("installed_from_server".to_string());
            }
            let _ = fs::remove_file(&stage_path);
        }
    }

    // Fallback: SHA-256-verified upstream release mirror (matches vitrine-common.hpp)
    let sources: &[(&str, &str, &str)] = if arch == "arm64" {
        &[(
            "https://github.com/BtbN/FFmpeg-Builds/releases/download/latest/ffmpeg-master-latest-winarm64-gpl.zip",
            "https://github.com/BtbN/FFmpeg-Builds/releases/download/latest/checksums.sha256",
            "ffmpeg-master-latest-winarm64-gpl.zip",
        )]
    } else {
        &[
            (
                "https://www.gyan.dev/ffmpeg/builds/ffmpeg-release-essentials.zip",
                "https://www.gyan.dev/ffmpeg/builds/ffmpeg-release-essentials.zip.sha256",
                "ffmpeg-release-essentials.zip",
            ),
            (
                "https://github.com/BtbN/FFmpeg-Builds/releases/download/latest/ffmpeg-master-latest-win64-gpl.zip",
                "https://github.com/BtbN/FFmpeg-Builds/releases/download/latest/checksums.sha256",
                "ffmpeg-master-latest-win64-gpl.zip",
            ),
        ]
    };

    for &(zip_url, sha_url, zip_name) in sources {
        let Ok(sha_resp) = http_request(sha_url, "GET", &[], &[], false, 15_000) else {
            continue;
        };
        if !(200..300).contains(&sha_resp.status_code) {
            continue;
        }
        let Some(expected_sha) = parse_expected_sha256_from_text(&sha_resp.body_text(), zip_name)
        else {
            continue;
        };
        let stage_dir = codecs_dir.join(format!("stage-{}", random_hex(6)));
        if fs::create_dir_all(&stage_dir).is_err() || !is_safe_directory_no_reparse(&stage_dir) {
            continue;
        }
        let zip_path = stage_dir.join("ffmpeg.zip");
        let unpack_dir = stage_dir.join("unpacked");
        let _ = fs::create_dir_all(&unpack_dir);

        let dl = http_download_to_file(
            zip_url,
            &zip_path,
            &[],
            false,
            240 * 1024 * 1024,
            180_000,
        );
        if let Ok((written, actual_sha, _)) = dl {
            if written >= 10 * 1024 * 1024 && actual_sha.eq_ignore_ascii_case(&expected_sha) {
                // Extract ffmpeg.exe via native Windows tar.exe (ships in System32 on Win10/11+)
                let tar_ok = Command::new("tar.exe")
                    .args(["-xf"])
                    .arg(&zip_path)
                    .arg("-C")
                    .arg(&unpack_dir)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false);
                if tar_ok {
                    if let Some(found_ff) = find_file_recursive(&unpack_dir, "ffmpeg.exe") {
                        if fs::copy(&found_ff, &final_path).is_ok() {
                            if is_win_process_elevated() {
                                let _ = grant_users_read_exec_acl(&final_path);
                            }
                            let _ = fs::remove_dir_all(&stage_dir);
                            return Ok("installed_from_upstream".to_string());
                        }
                    }
                }
            }
        }
        let _ = fs::remove_dir_all(&stage_dir);
    }

    Err("codec_pack_unavailable".to_string())
}

fn find_file_recursive(dir: &Path, target_name: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if let Some(found) = find_file_recursive(&p, target_name) {
                return Some(found);
            }
        } else if p
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case(target_name))
        {
            return Some(p);
        }
    }
    None
}

/// Returns FFmpeg encoder CLI arguments strictly for `h264`, `vp9`, or `av1`.
#[must_use]
pub fn ffmpeg_encoder_args(
    codec: VideoCodec,
    width: u16,
    height: u16,
    fps: u32,
    bitrate_kbps: u32,
    hw_backend: Option<&str>,
) -> Vec<String> {
    let enc = match (codec, hw_backend) {
        (VideoCodec::H264, Some("nvenc")) => "h264_nvenc",
        (VideoCodec::H264, Some("amf")) => "h264_amf",
        (VideoCodec::H264, Some("qsv")) => "h264_qsv",
        (VideoCodec::H264, _) => "libx264",
        (VideoCodec::Vp9, Some("qsv")) => "vp9_qsv",
        (VideoCodec::Vp9, _) => "libvpx-vp9",
        (VideoCodec::Av1, Some("nvenc")) => "av1_nvenc",
        (VideoCodec::Av1, Some("amf")) => "av1_amf",
        (VideoCodec::Av1, Some("qsv")) => "av1_qsv",
        (VideoCodec::Av1, _) => "libsvtav1",
    };
    let out_fmt = match codec {
        VideoCodec::H264 => "h264",
        VideoCodec::Vp9 | VideoCodec::Av1 => "ivf",
    };

    let mut args = vec![
        "-hide_banner".into(),
        "-loglevel".into(),
        "error".into(),
        "-f".into(),
        "rawvideo".into(),
        "-pix_fmt".into(),
        "bgra".into(),
        "-s".into(),
        format!("{width}x{height}"),
        "-r".into(),
        fps.clamp(2, 60).to_string(),
        "-i".into(),
        "pipe:0".into(),
        "-an".into(),
        "-pix_fmt".into(),
        "yuv420p".into(),
        "-c:v".into(),
        enc.into(),
        "-b:v".into(),
        format!("{}k", bitrate_kbps.clamp(300, 12_000)),
        "-g".into(),
        (fps.clamp(2, 60) * 2).to_string(),
    ];
    if enc == "libx264" {
        args.extend(["-preset".into(), "ultrafast".into(), "-tune".into(), "zerolatency".into()]);
    }
    args.extend(["-f".into(), out_fmt.into(), "pipe:1".into()]);
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_probing_strictly_allows_h264_vp9_av1_only() {
        let sample = " V..... libx264  H.264\n V..... h264_nvenc  NVIDIA\n V..... libvpx-vp9  VP9\n V..... libsvtav1  AV1\n V..... libx265  ignored\n V..... libvpx  ignored\n";
        let encs = parse_ffmpeg_encoders(sample);
        assert_eq!(encs.len(), 4);
        assert!(encs.iter().all(|e| matches!(
            e.codec,
            VideoCodec::H264 | VideoCodec::Vp9 | VideoCodec::Av1
        )));

        assert_eq!(classify_mft_vendor_backend("NVIDIA NVENC H264"), Some("nvenc"));
        assert_eq!(classify_mft_vendor_backend("AMD AMF AV1"), Some("amf"));
        assert_eq!(classify_mft_vendor_backend("Intel Quick Sync VP9"), Some("qsv"));
        assert_eq!(classify_mft_vendor_backend("Microsoft H264 Video Encoder MFT"), None);
    }

    #[test]
    fn ffmpeg_args_build_cleanly_for_all_three_codecs() {
        let h264 = ffmpeg_encoder_args(VideoCodec::H264, 1920, 1080, 30, 3000, None);
        assert!(h264.contains(&"libx264".to_string()));
        assert!(h264.contains(&"h264".to_string()));

        let vp9 = ffmpeg_encoder_args(VideoCodec::Vp9, 1280, 720, 15, 2000, None);
        assert!(vp9.contains(&"libvpx-vp9".to_string()));
        assert!(vp9.contains(&"ivf".to_string()));

        let av1 = ffmpeg_encoder_args(VideoCodec::Av1, 1920, 1080, 30, 2500, Some("nvenc"));
        assert!(av1.contains(&"av1_nvenc".to_string()));
    }
}
