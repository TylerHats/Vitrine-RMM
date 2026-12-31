//! Windows `RT_RCDATA` ID 101 configuration resource reader matching
//! `backend/src/services/agent/windowsPeBuilder.ts`.
//!
//! When feature `core` is enabled (default), wraps `vitrine_core::config`
//! directly. Always provides zero-tokio raw resource loading for synchronous
//! binaries (`vitrine-installer`).

/// Standard Windows `RT_RCDATA` resource ID stamped by `windowsPeBuilder.ts`.
pub const EMBEDDED_CONFIG_RESOURCE_ID: u16 = 101;

/// Maximum embedded config payload size (1 MiB).
pub const MAX_EMBEDDED_CONFIG_BYTES: usize = 1024 * 1024;

/// Parses raw `RT_RCDATA` bytes into a UTF-8 JSON string, stripping any
/// leading UTF-8 BOM and trailing NUL padding while enforcing the 1 MiB bound.
pub fn parse_rcdata_utf8(bytes: &[u8]) -> Result<String, String> {
    if bytes.len() > MAX_EMBEDDED_CONFIG_BYTES {
        return Err(format!(
            "embedded RT_RCDATA resource exceeds {MAX_EMBEDDED_CONFIG_BYTES} bytes ({})",
            bytes.len()
        ));
    }
    let without_bom = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let end = without_bom
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(without_bom.len());
    std::str::from_utf8(&without_bom[..end])
        .map(str::to_string)
        .map_err(|e| format!("invalid UTF-8 in RT_RCDATA resource: {e}"))
}

/// Reads raw bytes from an embedded Win32 `RT_RCDATA` resource in the current module.
#[cfg(windows)]
pub fn read_embedded_rcdata_bytes(resource_id: u16) -> Option<Vec<u8>> {
    use core::ffi::c_void;

    const RT_RCDATA: *const u16 = 10 as *const u16;
    const LANG_EN_US: u16 = 0x0409;

    #[link(name = "kernel32")]
    extern "system" {
        fn FindResourceExW(
            hmodule: *mut c_void,
            lp_type: *const u16,
            lp_name: *const u16,
            w_language: u16,
        ) -> *mut c_void;
        fn FindResourceW(
            hmodule: *mut c_void,
            lp_name: *const u16,
            lp_type: *const u16,
        ) -> *mut c_void;
        fn SizeofResource(hmodule: *mut c_void, hres_info: *mut c_void) -> u32;
        fn LoadResource(hmodule: *mut c_void, hres_info: *mut c_void) -> *mut c_void;
        fn LockResource(hres_data: *mut c_void) -> *const u8;
    }

    unsafe {
        let res_id = resource_id as usize as *const u16;
        let mut hrsrc = FindResourceExW(core::ptr::null_mut(), RT_RCDATA, res_id, LANG_EN_US);
        if hrsrc.is_null() {
            hrsrc = FindResourceW(core::ptr::null_mut(), res_id, RT_RCDATA);
        }
        if hrsrc.is_null() {
            return None;
        }
        let size = SizeofResource(core::ptr::null_mut(), hrsrc) as usize;
        if size == 0 || size > MAX_EMBEDDED_CONFIG_BYTES {
            return None;
        }
        let hglobal = LoadResource(core::ptr::null_mut(), hrsrc);
        if hglobal.is_null() {
            return None;
        }
        let ptr = LockResource(hglobal);
        if ptr.is_null() {
            return None;
        }
        Some(core::slice::from_raw_parts(ptr, size).to_vec())
    }
}

/// Non-Windows stub returning `None`.
#[cfg(not(windows))]
pub fn read_embedded_rcdata_bytes(_resource_id: u16) -> Option<Vec<u8>> {
    None
}

/// Reads and decodes `RT_RCDATA` ID 101 as a UTF-8 JSON string from the current executable.
#[must_use]
pub fn read_embedded_config_json() -> Option<String> {
    let raw = read_embedded_rcdata_bytes(EMBEDDED_CONFIG_RESOURCE_ID)?;
    parse_rcdata_utf8(&raw).ok()
}

/// Parses `CompanionConfig` from raw `RT_RCDATA` bytes via `vitrine-core`.
#[cfg(feature = "core")]
pub fn parse_companion_config_from_rcdata_bytes(
    bytes: &[u8],
) -> Result<vitrine_core::config::CompanionConfig, vitrine_core::config::ConfigError> {
    vitrine_core::config::load_config_from_rt_rcdata_bytes(bytes)
}

/// Loads `CompanionConfig` from the current Windows module's `RT_RCDATA` ID 101 via `vitrine-core`.
#[cfg(all(feature = "core", windows))]
pub fn load_embedded_companion_config(
) -> Result<vitrine_core::config::CompanionConfig, vitrine_core::config::ConfigError> {
    vitrine_core::config::load_config_from_embedded_rcdata(EMBEDDED_CONFIG_RESOURCE_ID)
}

/// Non-Windows fallback returning `EmbeddedResourceMissing(101)`.
#[cfg(all(feature = "core", not(windows)))]
pub fn load_embedded_companion_config(
) -> Result<vitrine_core::config::CompanionConfig, vitrine_core::config::ConfigError> {
    Err(vitrine_core::config::ConfigError::EmbeddedResourceMissing(
        EMBEDDED_CONFIG_RESOURCE_ID,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rcdata_utf8_strips_bom_and_nul() {
        let mut raw = vec![0xEF, 0xBB, 0xBF];
        raw.extend_from_slice(br#"{"BrandName":"Vitrine","ServiceName":"VitrineAgent"}"#);
        raw.extend_from_slice(&[0, 0]);
        let s = parse_rcdata_utf8(&raw).unwrap();
        assert_eq!(s, r#"{"BrandName":"Vitrine","ServiceName":"VitrineAgent"}"#);
    }

    #[cfg(feature = "core")]
    #[test]
    fn wraps_vitrine_core_rcdata_parser() {
        let raw = br#"{"BrandName":"Acme","ServiceName":"AcmeSvc","VitrineServerUrl":"https://rmm.acme.test"}"#;
        let cfg = parse_companion_config_from_rcdata_bytes(raw).unwrap();
        assert_eq!(cfg.brand_name, "Acme");
        assert_eq!(cfg.service_name, "AcmeSvc");
    }
}
