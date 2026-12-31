#![cfg_attr(target_os = "windows", windows_subsystem = "console")]

#[cfg(target_os = "windows")]
mod win_rcdata {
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

    pub fn read_embedded_config_rcdata(resource_id: u16) -> Option<String> {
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
            if size == 0 {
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
            let bytes = core::slice::from_raw_parts(ptr, size);
            let trimmed = bytes
                .strip_prefix(&[0xEF, 0xBB, 0xBF])
                .unwrap_or(bytes);
            let end = trimmed.iter().position(|&b| b == 0).unwrap_or(trimmed.len());
            String::from_utf8(trimmed[..end].to_vec()).ok()
        }
    }
}

fn main() {
    #[cfg(target_os = "windows")]
    {
        match win_rcdata::read_embedded_config_rcdata(101) {
            Some(cfg) => println!("vitrine-win-smoke ok rcdata={cfg}"),
            None => println!("vitrine-win-smoke ok rcdata=<none>"),
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        println!("vitrine-win-smoke host stub");
    }
}
