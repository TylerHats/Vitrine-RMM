use vitrine_win_common::build_support::{
    compile_windows_resources, ManifestLevel, RcTemplateSpec,
};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let spec = RcTemplateSpec {
        stem: "vitrine-tray",
        bin_target: Some("vitrine-tray-template"),
        manifest_level: ManifestLevel::AsInvoker,
        company_name: "Vitrine RMM",
        product_name: "Vitrine RMM",
        file_description: "Vitrine RMM Desktop Support Tray",
        internal_name: "vitrine-tray.exe",
        original_filename: "vitrine-tray.exe",
        legal_copyright: "GNU AGPL v3",
        version_quad: (3, 7, 0, 0),
        default_config_json: "{}\n",
    };
    compile_windows_resources(&spec);
}
