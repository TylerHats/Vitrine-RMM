//! Synchronous WinHTTP client (zero `tokio`, zero `rustls`) for `vitrine-installer`
//! and lightweight synchronous Windows operations (`--setup-codecs` fallback).
//! Pure URL cracking and header helpers are unit-testable on Linux.

use std::path::Path;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum WinHttpError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),
    #[error("WinHTTP call '{func}' failed (Win32 {code})")]
    Win32 { func: &'static str, code: u32 },
    #[error("HTTP status {status}: {body}")]
    HttpStatus { status: u16, body: String },
    #[error("download exceeded max allowed size of {0} bytes")]
    TooLarge(u64),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("WinHTTP is only available on Windows")]
    UnsupportedPlatform,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status_code: u16,
    pub body: Vec<u8>,
    pub sha256_header: Option<String>,
}

impl HttpResponse {
    #[must_use]
    pub fn body_text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

/// Cracks an `http://` or `https://` URL into host, port, and path+query without
/// pulling in external URL crates. Rejects embedded credentials and control chars.
pub fn crack_http_url(raw: &str) -> Result<ParsedHttpUrl, WinHttpError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x21 || b == 0x7F) {
        return Err(WinHttpError::InvalidUrl(raw.to_string()));
    }
    let (https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(WinHttpError::InvalidUrl(raw.to_string()));
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };

    if authority.is_empty() || authority.contains('@') {
        return Err(WinHttpError::InvalidUrl(raw.to_string()));
    }

    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let close = stripped
            .find(']')
            .ok_or_else(|| WinHttpError::InvalidUrl(raw.to_string()))?;
        let h = &stripped[..close];
        let after = &stripped[close + 1..];
        let p = if let Some(port_s) = after.strip_prefix(':') {
            port_s
                .parse::<u16>()
                .map_err(|_| WinHttpError::InvalidUrl(raw.to_string()))?
        } else if after.is_empty() {
            default_port
        } else {
            return Err(WinHttpError::InvalidUrl(raw.to_string()));
        };
        (h.to_string(), p)
    } else if let Some(colon) = authority.rfind(':') {
        let h = &authority[..colon];
        let p = authority[colon + 1..]
            .parse::<u16>()
            .map_err(|_| WinHttpError::InvalidUrl(raw.to_string()))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };

    if host.is_empty() {
        return Err(WinHttpError::InvalidUrl(raw.to_string()));
    }

    Ok(ParsedHttpUrl {
        https,
        host,
        port,
        path_and_query,
    })
}

/// Performs a synchronous WinHTTP request returning status code and body bytes.
#[cfg(windows)]
pub fn http_request(
    url: &str,
    method: &str,
    body: &[u8],
    headers: &[(&str, &str)],
    allow_self_signed: bool,
    timeout_ms: i32,
) -> Result<HttpResponse, WinHttpError> {
    use core::ptr;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen,
        WinHttpOpenRequest, WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData,
        WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
        SECURITY_FLAG_IGNORE_CERT_CN_INVALID, SECURITY_FLAG_IGNORE_CERT_DATE_INVALID,
        SECURITY_FLAG_IGNORE_UNKNOWN_CA, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_ADDREQ_FLAG_REPLACE, WINHTTP_FLAG_SECURE,
        WINHTTP_OPTION_SECURITY_FLAGS, WINHTTP_QUERY_CUSTOM, WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_QUERY_STATUS_CODE,
    };

    use crate::path_util::{from_wide_slice, to_wide_null};

    let parsed = crack_http_url(url)?;
    let w_ua = to_wide_null("VitrineAgent/3.7.0");
    let w_host = to_wide_null(&parsed.host);
    let w_method = to_wide_null(method);
    let w_path = to_wide_null(&parsed.path_and_query);

    unsafe {
        let h_sess = WinHttpOpen(
            w_ua.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            ptr::null(),
            ptr::null(),
            0,
        );
        if h_sess.is_null() {
            return Err(WinHttpError::Win32 {
                func: "WinHttpOpen",
                code: GetLastError(),
            });
        }
        WinHttpSetTimeouts(h_sess, timeout_ms, timeout_ms, timeout_ms, timeout_ms);

        let h_conn = WinHttpConnect(h_sess, w_host.as_ptr(), parsed.port, 0);
        if h_conn.is_null() {
            let code = GetLastError();
            WinHttpCloseHandle(h_sess);
            return Err(WinHttpError::Win32 {
                func: "WinHttpConnect",
                code,
            });
        }

        let flags = if parsed.https { WINHTTP_FLAG_SECURE } else { 0 };
        let h_req = WinHttpOpenRequest(
            h_conn,
            w_method.as_ptr(),
            w_path.as_ptr(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            flags,
        );
        if h_req.is_null() {
            let code = GetLastError();
            WinHttpCloseHandle(h_conn);
            WinHttpCloseHandle(h_sess);
            return Err(WinHttpError::Win32 {
                func: "WinHttpOpenRequest",
                code,
            });
        }

        if parsed.https && allow_self_signed {
            let mut sec_flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA
                | SECURITY_FLAG_IGNORE_CERT_CN_INVALID
                | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
            let _ = WinHttpSetOption(
                h_req,
                WINHTTP_OPTION_SECURITY_FLAGS,
                (&mut sec_flags as *mut u32).cast(),
                core::mem::size_of::<u32>() as u32,
            );
        }

        for (k, v) in headers {
            let hdr_line = to_wide_null(&format!("{k}: {v}\r\n"));
            let _ = WinHttpAddRequestHeaders(
                h_req,
                hdr_line.as_ptr(),
                u32::MAX,
                WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
            );
        }

        let body_ptr = if body.is_empty() {
            ptr::null_mut()
        } else {
            body.as_ptr() as *mut core::ffi::c_void
        };
        if WinHttpSendRequest(
            h_req,
            ptr::null(),
            0,
            body_ptr,
            body.len() as u32,
            body.len() as u32,
            0,
        ) == 0
        {
            let code = GetLastError();
            WinHttpCloseHandle(h_req);
            WinHttpCloseHandle(h_conn);
            WinHttpCloseHandle(h_sess);
            return Err(WinHttpError::Win32 {
                func: "WinHttpSendRequest",
                code,
            });
        }

        if WinHttpReceiveResponse(h_req, ptr::null_mut()) == 0 {
            let code = GetLastError();
            WinHttpCloseHandle(h_req);
            WinHttpCloseHandle(h_conn);
            WinHttpCloseHandle(h_sess);
            return Err(WinHttpError::Win32 {
                func: "WinHttpReceiveResponse",
                code,
            });
        }

        let mut status_code: u32 = 0;
        let mut status_len = core::mem::size_of::<u32>() as u32;
        let _ = WinHttpQueryHeaders(
            h_req,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            ptr::null(),
            (&mut status_code as *mut u32).cast(),
            &mut status_len,
            ptr::null_mut(),
        );

        let w_sha_hdr = to_wide_null("x-vitrine-sha256");
        let mut sha_buf = [0u16; 128];
        let mut sha_bytes = (sha_buf.len() * 2) as u32;
        let sha256_header = if WinHttpQueryHeaders(
            h_req,
            WINHTTP_QUERY_CUSTOM,
            w_sha_hdr.as_ptr(),
            sha_buf.as_mut_ptr().cast(),
            &mut sha_bytes,
            ptr::null_mut(),
        ) != 0
        {
            let s = from_wide_slice(&sha_buf).trim().to_ascii_lowercase();
            if s.len() == 64 {
                Some(s)
            } else {
                None
            }
        } else {
            None
        };

        let mut out = Vec::new();
        loop {
            let mut avail = 0u32;
            if WinHttpQueryDataAvailable(h_req, &mut avail) == 0 || avail == 0 {
                break;
            }
            let chunk_len = avail.min(64 * 1024) as usize;
            if out.len() + chunk_len > 32 * 1024 * 1024 {
                WinHttpCloseHandle(h_req);
                WinHttpCloseHandle(h_conn);
                WinHttpCloseHandle(h_sess);
                return Err(WinHttpError::TooLarge(32 * 1024 * 1024));
            }
            let start = out.len();
            out.resize(start + chunk_len, 0);
            let mut read = 0u32;
            if WinHttpReadData(
                h_req,
                out[start..].as_mut_ptr().cast(),
                chunk_len as u32,
                &mut read,
            ) == 0
                || read == 0
            {
                out.truncate(start);
                break;
            }
            out.truncate(start + read as usize);
        }

        WinHttpCloseHandle(h_req);
        WinHttpCloseHandle(h_conn);
        WinHttpCloseHandle(h_sess);

        Ok(HttpResponse {
            status_code: status_code as u16,
            body: out,
            sha256_header,
        })
    }
}

#[cfg(not(windows))]
pub fn http_request(
    url: &str,
    _method: &str,
    _body: &[u8],
    _headers: &[(&str, &str)],
    _allow_self_signed: bool,
    _timeout_ms: i32,
) -> Result<HttpResponse, WinHttpError> {
    let _ = crack_http_url(url)?;
    Err(WinHttpError::UnsupportedPlatform)
}

/// Streams a synchronous WinHTTP GET download directly to `dest_path`, enforcing
/// `max_bytes` and returning `(bytes_written, lowercase_sha256_hex, optional_header_sha256)`.
#[cfg(windows)]
pub fn http_download_to_file(
    url: &str,
    dest_path: &Path,
    headers: &[(&str, &str)],
    allow_self_signed: bool,
    max_bytes: u64,
    timeout_ms: i32,
) -> Result<(u64, String, Option<String>), WinHttpError> {
    use core::ptr;
    use sha2::{Digest, Sha256};
    use std::io::Write;
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::Networking::WinHttp::{
        WinHttpAddRequestHeaders, WinHttpCloseHandle, WinHttpConnect, WinHttpOpen,
        WinHttpOpenRequest, WinHttpQueryDataAvailable, WinHttpQueryHeaders, WinHttpReadData,
        WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption, WinHttpSetTimeouts,
        SECURITY_FLAG_IGNORE_CERT_CN_INVALID, SECURITY_FLAG_IGNORE_CERT_DATE_INVALID,
        SECURITY_FLAG_IGNORE_UNKNOWN_CA, WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_ADDREQ_FLAG_ADD, WINHTTP_ADDREQ_FLAG_REPLACE, WINHTTP_FLAG_SECURE,
        WINHTTP_OPTION_SECURITY_FLAGS, WINHTTP_QUERY_CUSTOM, WINHTTP_QUERY_FLAG_NUMBER,
        WINHTTP_QUERY_STATUS_CODE,
    };

    use crate::path_util::{from_wide_slice, to_wide_null};

    let parsed = crack_http_url(url)?;
    let w_ua = to_wide_null("VitrineAgent/3.7.0");
    let w_host = to_wide_null(&parsed.host);
    let w_get = to_wide_null("GET");
    let w_path = to_wide_null(&parsed.path_and_query);

    unsafe {
        let h_sess = WinHttpOpen(
            w_ua.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            ptr::null(),
            ptr::null(),
            0,
        );
        if h_sess.is_null() {
            return Err(WinHttpError::Win32 {
                func: "WinHttpOpen",
                code: GetLastError(),
            });
        }
        WinHttpSetTimeouts(h_sess, timeout_ms, timeout_ms, timeout_ms, timeout_ms);

        let h_conn = WinHttpConnect(h_sess, w_host.as_ptr(), parsed.port, 0);
        if h_conn.is_null() {
            let code = GetLastError();
            WinHttpCloseHandle(h_sess);
            return Err(WinHttpError::Win32 {
                func: "WinHttpConnect",
                code,
            });
        }

        let flags = if parsed.https { WINHTTP_FLAG_SECURE } else { 0 };
        let h_req = WinHttpOpenRequest(
            h_conn,
            w_get.as_ptr(),
            w_path.as_ptr(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            flags,
        );
        if h_req.is_null() {
            let code = GetLastError();
            WinHttpCloseHandle(h_conn);
            WinHttpCloseHandle(h_sess);
            return Err(WinHttpError::Win32 {
                func: "WinHttpOpenRequest",
                code,
            });
        }

        if parsed.https && allow_self_signed {
            let mut sec_flags = SECURITY_FLAG_IGNORE_UNKNOWN_CA
                | SECURITY_FLAG_IGNORE_CERT_CN_INVALID
                | SECURITY_FLAG_IGNORE_CERT_DATE_INVALID;
            let _ = WinHttpSetOption(
                h_req,
                WINHTTP_OPTION_SECURITY_FLAGS,
                (&mut sec_flags as *mut u32).cast(),
                core::mem::size_of::<u32>() as u32,
            );
        }

        for (k, v) in headers {
            let hdr_line = to_wide_null(&format!("{k}: {v}\r\n"));
            let _ = WinHttpAddRequestHeaders(
                h_req,
                hdr_line.as_ptr(),
                u32::MAX,
                WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE,
            );
        }

        if WinHttpSendRequest(h_req, ptr::null(), 0, ptr::null_mut(), 0, 0, 0) == 0 {
            let code = GetLastError();
            WinHttpCloseHandle(h_req);
            WinHttpCloseHandle(h_conn);
            WinHttpCloseHandle(h_sess);
            return Err(WinHttpError::Win32 {
                func: "WinHttpSendRequest",
                code,
            });
        }

        if WinHttpReceiveResponse(h_req, ptr::null_mut()) == 0 {
            let code = GetLastError();
            WinHttpCloseHandle(h_req);
            WinHttpCloseHandle(h_conn);
            WinHttpCloseHandle(h_sess);
            return Err(WinHttpError::Win32 {
                func: "WinHttpReceiveResponse",
                code,
            });
        }

        let mut status_code: u32 = 0;
        let mut status_len = core::mem::size_of::<u32>() as u32;
        let _ = WinHttpQueryHeaders(
            h_req,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            ptr::null(),
            (&mut status_code as *mut u32).cast(),
            &mut status_len,
            ptr::null_mut(),
        );
        if !(200..300).contains(&status_code) {
            WinHttpCloseHandle(h_req);
            WinHttpCloseHandle(h_conn);
            WinHttpCloseHandle(h_sess);
            return Err(WinHttpError::HttpStatus {
                status: status_code as u16,
                body: String::new(),
            });
        }

        let w_sha_hdr = to_wide_null("x-vitrine-sha256");
        let mut sha_buf = [0u16; 128];
        let mut sha_bytes = (sha_buf.len() * 2) as u32;
        let header_sha = if WinHttpQueryHeaders(
            h_req,
            WINHTTP_QUERY_CUSTOM,
            w_sha_hdr.as_ptr(),
            sha_buf.as_mut_ptr().cast(),
            &mut sha_bytes,
            ptr::null_mut(),
        ) != 0
        {
            let s = from_wide_slice(&sha_buf).trim().to_ascii_lowercase();
            if s.len() == 64 {
                Some(s)
            } else {
                None
            }
        } else {
            None
        };

        if let Some(parent) = dest_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut file = match std::fs::File::create(dest_path) {
            Ok(f) => f,
            Err(e) => {
                WinHttpCloseHandle(h_req);
                WinHttpCloseHandle(h_conn);
                WinHttpCloseHandle(h_sess);
                return Err(WinHttpError::Io(e));
            }
        };

        let mut hasher = Sha256::new();
        let mut written: u64 = 0;
        let mut buf = [0u8; 64 * 1024];

        loop {
            let mut avail = 0u32;
            if WinHttpQueryDataAvailable(h_req, &mut avail) == 0 || avail == 0 {
                break;
            }
            let to_read = (avail as usize).min(buf.len()) as u32;
            let mut got = 0u32;
            if WinHttpReadData(h_req, buf.as_mut_ptr().cast(), to_read, &mut got) == 0 || got == 0
            {
                break;
            }
            let chunk = &buf[..got as usize];
            written = written.saturating_add(chunk.len() as u64);
            if written > max_bytes {
                drop(file);
                let _ = std::fs::remove_file(dest_path);
                WinHttpCloseHandle(h_req);
                WinHttpCloseHandle(h_conn);
                WinHttpCloseHandle(h_sess);
                return Err(WinHttpError::TooLarge(max_bytes));
            }
            hasher.update(chunk);
            if let Err(e) = file.write_all(chunk) {
                drop(file);
                let _ = std::fs::remove_file(dest_path);
                WinHttpCloseHandle(h_req);
                WinHttpCloseHandle(h_conn);
                WinHttpCloseHandle(h_sess);
                return Err(WinHttpError::Io(e));
            }
        }
        let _ = file.flush();

        WinHttpCloseHandle(h_req);
        WinHttpCloseHandle(h_conn);
        WinHttpCloseHandle(h_sess);

        let digest = hex::encode(hasher.finalize());
        Ok((written, digest, header_sha))
    }
}

#[cfg(not(windows))]
pub fn http_download_to_file(
    url: &str,
    _dest_path: &Path,
    _headers: &[(&str, &str)],
    _allow_self_signed: bool,
    _max_bytes: u64,
    _timeout_ms: i32,
) -> Result<(u64, String, Option<String>), WinHttpError> {
    let _ = crack_http_url(url)?;
    Err(WinHttpError::UnsupportedPlatform)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_cracking_validates_schemes_ports_ipv6_and_rejects_creds() {
        let u1 = crack_http_url("https://rmm.example.com:8443/api/agent/enroll?x=1").unwrap();
        assert!(u1.https);
        assert_eq!(u1.host, "rmm.example.com");
        assert_eq!(u1.port, 8443);
        assert_eq!(u1.path_and_query, "/api/agent/enroll?x=1");

        let u2 = crack_http_url("http://[::1]:3001/health").unwrap();
        assert!(!u2.https);
        assert_eq!(u2.host, "::1");
        assert_eq!(u2.port, 3001);

        assert!(crack_http_url("ftp://example.com").is_err());
        assert!(crack_http_url("https://user:pass@example.com/").is_err());
        assert!(crack_http_url("https://example.com\r\nBad: 1").is_err());
    }
}
