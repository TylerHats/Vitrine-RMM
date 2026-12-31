use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use vitrine_win_common::build_support::{
    compile_windows_resources, ManifestLevel, RcTemplateSpec,
};

const FALLBACK_STUB_COMPANION: &[u8] = b"VITRINE-QS-STUB-COMPANION";
const FALLBACK_STUB_TRAY: &[u8] = b"VITRINE-QS-STUB-TRAY";

fn stage_embedded_binary(
    embed_dir: Option<&Path>,
    filename: &str,
    out_path: &Path,
    fallback: &[u8],
) -> bool {
    if let Some(dir) = embed_dir {
        let src = dir.join(filename);
        println!("cargo:rerun-if-changed={}", src.display());
        if src.is_file() {
            let bytes = fs::read(&src).unwrap_or_else(|e| {
                panic!("failed reading embedded binary {}: {e}", src.display())
            });
            if !bytes.is_empty() {
                fs::write(out_path, &bytes).unwrap_or_else(|e| {
                    panic!("failed writing staged embed {}: {e}", out_path.display())
                });
                return true;
            }
        }
    }
    fs::write(out_path, fallback)
        .unwrap_or_else(|e| panic!("failed writing fallback stub {}: {e}", out_path.display()));
    false
}

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=VITRINE_QS_EMBED_DIR");
    println!("cargo::rustc-check-cfg=cfg(vitrine_qs_has_real_embeds)");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR must be set by Cargo"));
    let embed_dir = env::var_os("VITRINE_QS_EMBED_DIR").map(PathBuf::from);

    let comp_ok = stage_embedded_binary(
        embed_dir.as_deref(),
        "vitrine-companion-template.exe",
        &out_dir.join("embed-companion.exe"),
        FALLBACK_STUB_COMPANION,
    );
    let tray_ok = stage_embedded_binary(
        embed_dir.as_deref(),
        "vitrine-tray-template.exe",
        &out_dir.join("embed-tray.exe"),
        FALLBACK_STUB_TRAY,
    );
    if comp_ok && tray_ok {
        println!("cargo:rustc-cfg=vitrine_qs_has_real_embeds");
    }

    let spec = RcTemplateSpec {
        stem: "vitrine-quicksupport",
        bin_target: Some("vitrine-quicksupport-template"),
        manifest_level: ManifestLevel::AsInvoker,
        company_name: "Vitrine RMM",
        product_name: "Vitrine RMM",
        file_description: "Vitrine RMM QuickSupport On-Demand Launcher",
        internal_name: "QuickSupport-VitrineAgent.exe",
        original_filename: "QuickSupport-VitrineAgent.exe",
        legal_copyright: "GNU AGPL v3",
        version_quad: (3, 7, 0, 0),
        default_config_json: "{}\n",
    };
    compile_windows_resources(&spec);
}
