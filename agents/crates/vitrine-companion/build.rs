use vitrine_win_common::build_support::{
    compile_windows_resources, ManifestLevel, RcTemplateSpec,
};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let spec = RcTemplateSpec {
        stem: "vitrine-companion",
        bin_target: Some("vitrine-companion-template"),
        manifest_level: ManifestLevel::AsInvoker,
        company_name: "Vitrine RMM",
        product_name: "Vitrine RMM",
        file_description: "Vitrine RMM Background Companion Service",
        internal_name: "vitrine-companion.exe",
        original_filename: "vitrine-companion.exe",
        legal_copyright: "GNU AGPL v3",
        version_quad: (3, 7, 0, 0),
        default_config_json: "{}\n",
    };
    compile_windows_resources(&spec);
}
