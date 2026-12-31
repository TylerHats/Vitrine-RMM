//! Shared `build.rs` resource compiler helper invoking `x86_64-w64-mingw32-windres`
//! to embed `asInvoker` / `requireAdministrator` manifests, `vitrine-default.ico`
//! (`RT_GROUP_ICON` ID 1), `RT_RCDATA` ID 101 (`default-config.json`), and
//! `VS_VERSION_INFO` (`3.7.0.0`, `GNU AGPL v3`) compatible with `ResEdit`
//! (`backend/src/services/agent/windowsPeBuilder.ts`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// UAC execution level embedded in the Windows application manifest (RT_MANIFEST ID 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManifestLevel {
    AsInvoker,
    RequireAdministrator,
}

impl ManifestLevel {
    #[must_use]
    pub const fn level_attr(self) -> &'static str {
        match self {
            Self::AsInvoker => "asInvoker",
            Self::RequireAdministrator => "requireAdministrator",
        }
    }

    #[must_use]
    pub const fn filename(self) -> &'static str {
        match self {
            Self::AsInvoker => "asInvoker.manifest",
            Self::RequireAdministrator => "requireAdministrator.manifest",
        }
    }

    #[must_use]
    pub const fn assembly_name(self) -> &'static str {
        match self {
            Self::AsInvoker => "VitrineRMM.WindowsAgent",
            Self::RequireAdministrator => "VitrineRMM.WindowsInstaller",
        }
    }

    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::AsInvoker => "Vitrine RMM Windows Endpoint Component",
            Self::RequireAdministrator => "Vitrine RMM Windows Agent Installer",
        }
    }
}

/// Specification for generating and compiling a Windows `.rc` resource object.
#[derive(Debug, Clone)]
pub struct RcTemplateSpec<'a> {
    /// Base filename stem for staging inside `OUT_DIR` (e.g. `"vitrine-companion"`).
    pub stem: &'a str,
    /// Optional binary target name (`cargo:rustc-link-arg-bin=<bin>=<obj>`).
    /// When `None`, emits `cargo:rustc-link-arg=<obj>`.
    pub bin_target: Option<&'a str>,
    pub manifest_level: ManifestLevel,
    pub company_name: &'a str,
    pub product_name: &'a str,
    pub file_description: &'a str,
    pub internal_name: &'a str,
    pub original_filename: &'a str,
    pub legal_copyright: &'a str,
    /// Numeric version tuple `(major, minor, micro, rev)`.
    pub version_quad: (u16, u16, u16, u16),
    /// Default JSON embedded in `RT_RCDATA` ID 101 before ResEdit stamping.
    pub default_config_json: &'a str,
}

impl<'a> RcTemplateSpec<'a> {
    /// Standard version string `"major.minor.micro.rev"`.
    #[must_use]
    pub fn version_string(&self) -> String {
        let (a, b, c, d) = self.version_quad;
        format!("{a}.{b}.{c}.{d}")
    }
}

/// Builds the exact XML application manifest matching `backend/windows-agent/*.manifest`.
#[must_use]
pub fn render_manifest_xml(level: ManifestLevel) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="3.7.0.0" processorArchitecture="amd64" name="{name}" type="win32"/>
  <description>{desc}</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="{level_attr}" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}"/>
      <supportedOS Id="{{1f676c76-80e1-4239-95bb-83d0f6d0da78}}"/>
      <supportedOS Id="{{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}}"/>
      <supportedOS Id="{{35138b9a-5d96-4fbd-8e2d-a2440225f93a}}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true</dpiAware>
    </windowsSettings>
  </application>
</assembly>
"#,
        name = level.assembly_name(),
        desc = level.description(),
        level_attr = level.level_attr(),
    )
}

fn rc_escape(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\"\"")
}

/// Renders a windres-compatible `.rc` script with:
/// - `1 24 "<manifest>"` (RT_MANIFEST)
/// - `1 ICON "vitrine-default.ico"` (RT_GROUP_ICON ID 1)
/// - `101 RCDATA "<stem>-default-config.json"` (RT_RCDATA ID 101)
/// - `VS_VERSION_INFO` (`040904b0` / Lang 1033 / Codepage 1200)
#[must_use]
pub fn render_rc_script(spec: &RcTemplateSpec<'_>, config_filename: &str) -> String {
    let (v1, v2, v3, v4) = spec.version_quad;
    let ver_str = spec.version_string();
    format!(
        r#"#include <winver.h>
1 24 "{manifest}"
1 ICON "vitrine-default.ico"
101 RCDATA "{cfg_file}"

VS_VERSION_INFO VERSIONINFO
 FILEVERSION {v1},{v2},{v3},{v4}
 PRODUCTVERSION {v1},{v2},{v3},{v4}
 FILEFLAGSMASK 0x3fL
 FILEFLAGS 0x0L
 FILEOS VOS_NT_WINDOWS32
 FILETYPE VFT_APP
 FILESUBTYPE VFT2_UNKNOWN
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "CompanyName", "{company}"
            VALUE "FileDescription", "{desc}"
            VALUE "FileVersion", "{ver}"
            VALUE "InternalName", "{internal}"
            VALUE "LegalCopyright", "{copyright}"
            VALUE "OriginalFilename", "{orig}"
            VALUE "ProductName", "{product}"
            VALUE "ProductVersion", "{ver}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"#,
        manifest = spec.manifest_level.filename(),
        cfg_file = config_filename,
        company = rc_escape(spec.company_name),
        desc = rc_escape(spec.file_description),
        ver = ver_str,
        internal = rc_escape(spec.internal_name),
        copyright = rc_escape(spec.legal_copyright),
        orig = rc_escape(spec.original_filename),
        product = rc_escape(spec.product_name),
    )
}

/// Builds a compact, valid 2-entry (16x16 + 32x32 32-bit RGBA DIB) ICO file matching
/// `windowsPeBuilder.ts` expectations (`RT_GROUP_ICON` ID 1 replaceable via `ResEdit`).
#[must_use]
pub fn build_default_vitrine_ico() -> Vec<u8> {
    fn build_dib(size: u32) -> Vec<u8> {
        let xor_bytes = (size * size * 4) as usize;
        let and_row_bytes = size.div_ceil(32) * 4;
        let and_bytes = (and_row_bytes * size) as usize;
        let mut dib = vec![0u8; 40 + xor_bytes + and_bytes];
        dib[0..4].copy_from_slice(&40u32.to_le_bytes()); // biSize
        dib[4..8].copy_from_slice(&(size as i32).to_le_bytes()); // biWidth
        dib[8..12].copy_from_slice(&((size * 2) as i32).to_le_bytes()); // biHeight (XOR + AND)
        dib[12..14].copy_from_slice(&1u16.to_le_bytes()); // biPlanes
        dib[14..16].copy_from_slice(&32u16.to_le_bytes()); // biBitCount

        for y in 0..size {
            for x in 0..size {
                let border = x == 0 || y == 0 || x + 1 == size || y + 1 == size;
                let off = 40 + ((y * size + x) * 4) as usize;
                if border {
                    // Deep slate border (#0F172A in BGRA)
                    dib[off] = 0x2A;
                    dib[off + 1] = 0x17;
                    dib[off + 2] = 0x0F;
                    dib[off + 3] = 0xFF;
                } else {
                    // Vitrine teal/blue gradient (#10A8E6 -> #3B82F6)
                    dib[off] = 0xE6;
                    dib[off + 1] = 0xA8;
                    dib[off + 2] = 0x10;
                    dib[off + 3] = 0xFF;
                }
            }
        }
        dib
    }

    let dib16 = build_dib(16);
    let dib32 = build_dib(32);

    let header_len = 6u32 + 2 * 16u32;
    let off16 = header_len;
    let off32 = off16 + dib16.len() as u32;

    let mut out = Vec::with_capacity(header_len as usize + dib16.len() + dib32.len());
    // ICONDIR
    out.extend_from_slice(&0u16.to_le_bytes()); // idReserved
    out.extend_from_slice(&1u16.to_le_bytes()); // idType = 1 (ICO)
    out.extend_from_slice(&2u16.to_le_bytes()); // idCount = 2

    // Entry 1: 16x16
    out.push(16);
    out.push(16);
    out.push(0);
    out.push(0);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&(dib16.len() as u32).to_le_bytes());
    out.extend_from_slice(&off16.to_le_bytes());

    // Entry 2: 32x32
    out.push(32);
    out.push(32);
    out.push(0);
    out.push(0);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&(dib32.len() as u32).to_le_bytes());
    out.extend_from_slice(&off32.to_le_bytes());

    out.extend_from_slice(&dib16);
    out.extend_from_slice(&dib32);
    out
}

/// Stages `.rc`, manifest, `vitrine-default.ico`, and `default-config.json` into `OUT_DIR`,
/// compiles via `x86_64-w64-mingw32-windres`, and emits the appropriate Cargo link directives.
/// No-op when `CARGO_CFG_TARGET_OS != "windows"`.
pub fn compile_windows_resources(spec: &RcTemplateSpec<'_>) -> Option<PathBuf> {
    println!("cargo:rerun-if-env-changed=VITRINE_WINDRES");
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return None;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR must be set by Cargo"));
    compile_windows_resources_in_dir(spec, &out_dir)
}

/// Same as [`compile_windows_resources`] with an explicit staging directory.
pub fn compile_windows_resources_in_dir(
    spec: &RcTemplateSpec<'_>,
    out_dir: &Path,
) -> Option<PathBuf> {
    fs::create_dir_all(out_dir).expect("create OUT_DIR");

    let ico_path = out_dir.join("vitrine-default.ico");
    if !ico_path.exists() {
        fs::write(&ico_path, build_default_vitrine_ico()).expect("write vitrine-default.ico");
    }

    let manifest_path = out_dir.join(spec.manifest_level.filename());
    fs::write(&manifest_path, render_manifest_xml(spec.manifest_level))
        .expect("write Windows manifest");

    let cfg_filename = format!("{}-default-config.json", spec.stem);
    let cfg_path = out_dir.join(&cfg_filename);
    fs::write(&cfg_path, spec.default_config_json).expect("write default-config.json");

    let rc_filename = format!("{}.rc", spec.stem);
    let rc_path = out_dir.join(&rc_filename);
    fs::write(&rc_path, render_rc_script(spec, &cfg_filename)).expect("write .rc file");

    let res_obj = out_dir.join(format!("{}.res.o", spec.stem));
    let windres =
        env::var("VITRINE_WINDRES").unwrap_or_else(|_| "x86_64-w64-mingw32-windres".to_string());

    let status = Command::new(&windres)
        .current_dir(out_dir)
        .args([rc_filename.as_str(), "-O", "coff", "-o"])
        .arg(&res_obj)
        .status()
        .unwrap_or_else(|e| panic!("failed to invoke {windres}: {e}"));

    assert!(
        status.success(),
        "{windres} failed compiling {} with status {status}",
        rc_path.display()
    );

    if let Some(bin) = spec.bin_target {
        println!("cargo:rustc-link-arg-bin={bin}={}", res_obj.display());
    } else {
        println!("cargo:rustc-link-arg={}", res_obj.display());
    }

    Some(res_obj)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_manifests_rc_and_ico() {
        let invoker = render_manifest_xml(ManifestLevel::AsInvoker);
        assert!(invoker.contains(r#"level="asInvoker""#));
        assert!(invoker.contains("VitrineRMM.WindowsAgent"));

        let admin = render_manifest_xml(ManifestLevel::RequireAdministrator);
        assert!(admin.contains(r#"level="requireAdministrator""#));
        assert!(admin.contains("VitrineRMM.WindowsInstaller"));

        let spec = RcTemplateSpec {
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
        let rc = render_rc_script(&spec, "vitrine-installer-default-config.json");
        assert!(rc.contains(r#"1 24 "requireAdministrator.manifest""#));
        assert!(rc.contains(r#"1 ICON "vitrine-default.ico""#));
        assert!(rc.contains(r#"101 RCDATA "vitrine-installer-default-config.json""#));
        assert!(rc.contains("FILEVERSION 3,7,0,0"));
        assert!(rc.contains(r#"VALUE "LegalCopyright", "GNU AGPL v3""#));

        let ico = build_default_vitrine_ico();
        assert_eq!(&ico[0..6], &[0, 0, 1, 0, 2, 0]);
        assert_eq!(ico[6], 16);
        assert_eq!(ico[22], 32);
    }
}
