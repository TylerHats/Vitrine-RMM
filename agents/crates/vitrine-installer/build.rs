use vitrine_win_common::build_support::{
    compile_windows_resources, ManifestLevel, RcTemplateSpec,
};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    let full_installer = RcTemplateSpec {
        stem: "vitrine-installer",
        bin_target: Some("vitrine-installer-template"),
        manifest_level: ManifestLevel::RequireAdministrator,
        company_name: "Vitrine RMM",
        product_name: "Vitrine RMM",
        file_description: "Vitrine RMM Endpoint Installer",
        internal_name: "Install-VitrineAgent.exe",
        original_filename: "Install-VitrineAgent.exe",
        legal_copyright: "GNU AGPL v3",
        version_quad: (3, 7, 0, 0),
        default_config_json: "{}\n",
    };
    compile_windows_resources(&full_installer);

    let companion_setup = RcTemplateSpec {
        stem: "vitrine-companion-setup",
        bin_target: Some("vitrine-companion-setup-template"),
        manifest_level: ManifestLevel::RequireAdministrator,
        company_name: "Vitrine RMM",
        product_name: "Vitrine RMM",
        file_description: "Vitrine RMM Companion Setup",
        internal_name: "CompanionSetup-VitrineAgent.exe",
        original_filename: "CompanionSetup-VitrineAgent.exe",
        legal_copyright: "GNU AGPL v3",
        version_quad: (3, 7, 0, 0),
        default_config_json: "{}\n",
    };
    compile_windows_resources(&companion_setup);
}
