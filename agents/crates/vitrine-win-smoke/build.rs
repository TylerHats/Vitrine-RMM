use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

/// Generates a minimal valid 16x16 32-bit RGBA ICO file matching the backend fallback format.
fn build_minimal_ico_16x16() -> Vec<u8> {
    let w: u32 = 16;
    let h: u32 = 16;
    let xor_bytes = (w * h * 4) as usize;
    let and_bytes = ((w * h) / 8) as usize;
    let dib_len = 40 + xor_bytes + and_bytes;

    let mut dib = vec![0u8; dib_len];
    dib[0..4].copy_from_slice(&40u32.to_le_bytes()); // biSize
    dib[4..8].copy_from_slice(&(w as i32).to_le_bytes()); // biWidth
    dib[8..12].copy_from_slice(&((h * 2) as i32).to_le_bytes()); // biHeight (XOR + AND)
    dib[12..14].copy_from_slice(&1u16.to_le_bytes()); // biPlanes
    dib[14..16].copy_from_slice(&32u16.to_le_bytes()); // biBitCount

    // Fill a crisp Vitrine teal square so icon viewers show a clean non-empty glyph
    for y in 0..h as usize {
        for x in 0..w as usize {
            let off = 40 + (y * w as usize + x) * 4;
            dib[off] = 0xE6; // B
            dib[off + 1] = 0xA8; // G
            dib[off + 2] = 0x10; // R
            dib[off + 3] = 0xFF; // A
        }
    }

    let mut out = Vec::with_capacity(22 + dib_len);
    // ICONDIR (6 bytes)
    out.extend_from_slice(&0u16.to_le_bytes()); // idReserved
    out.extend_from_slice(&1u16.to_le_bytes()); // idType = ICO
    out.extend_from_slice(&1u16.to_le_bytes()); // idCount = 1
    // ICONDIRENTRY (16 bytes)
    out.push(w as u8);
    out.push(h as u8);
    out.push(0); // bColorCount
    out.push(0); // bReserved
    out.extend_from_slice(&1u16.to_le_bytes()); // wPlanes
    out.extend_from_slice(&32u16.to_le_bytes()); // wBitCount
    out.extend_from_slice(&(dib_len as u32).to_le_bytes()); // dwBytesInRes
    out.extend_from_slice(&22u32.to_le_bytes()); // dwImageOffset
    out.extend_from_slice(&dib);
    out
}

fn main() {
    println!("cargo:rerun-if-changed=res/vitrine-smoke.rc");
    println!("cargo:rerun-if-changed=res/default-config.json");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let res_dir = manifest_dir.join("res");

    // Stage RC, default-config.json, and generated .ico inside OUT_DIR so we never pollute source tree
    let ico_path = out_dir.join("vitrine-smoke.ico");
    let rc_src = res_dir.join("vitrine-smoke.rc");
    let rc_dst = out_dir.join("vitrine-smoke.rc");
    let cfg_src = res_dir.join("default-config.json");
    let cfg_dst = out_dir.join("default-config.json");

    fs::write(&ico_path, build_minimal_ico_16x16()).expect("write vitrine-smoke.ico");
    fs::copy(&rc_src, &rc_dst).expect("copy vitrine-smoke.rc");
    fs::copy(&cfg_src, &cfg_dst).expect("copy default-config.json");

    let res_obj = out_dir.join("vitrine-smoke.res.o");
    let windres =
        env::var("VITRINE_WINDRES").unwrap_or_else(|_| "x86_64-w64-mingw32-windres".to_string());

    let status = Command::new(&windres)
        .current_dir(&out_dir)
        .args(["vitrine-smoke.rc", "-O", "coff", "-o"])
        .arg(&res_obj)
        .status()
        .unwrap_or_else(|e| panic!("failed to invoke {windres}: {e}"));

    assert!(status.success(), "{windres} failed with status {status}");

    println!("cargo:rustc-link-arg={}", res_obj.display());
}
