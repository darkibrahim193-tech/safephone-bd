/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! WebAssembly binding for the browser (Phase 07).
//!
//! Minimal hand-written ABI, no wasm-bindgen dependency (the crate stays
//! pure std): the host allocates input bytes with `sp_alloc`, calls
//! `sp_analyze`, then reads `sp_result_len` bytes from the returned
//! pointer. Analysis itself is the exact same `analyze_json` used by
//! the Android JNI path — one engine, two bindings.
//!
//! Only compiled for `wasm32`; Android/native builds are unaffected.

use std::cell::RefCell;

thread_local! {
    static RESULT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

/// Engine ABI version (same handshake value as Android).
#[no_mangle]
pub extern "C" fn sp_engine_version() -> i32 {
    crate::ENGINE_VERSION
}

/// Allocate `len` bytes for host input. Returns null for absurd sizes.
#[no_mangle]
pub extern "C" fn sp_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > crate::error::MAX_INPUT_BYTES {
        return std::ptr::null_mut();
    }
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// Free a buffer from `sp_alloc` with the same `len`.
///
/// # Safety
/// `ptr`/`len` must come from a previous `sp_alloc(len)` call.
#[no_mangle]
pub unsafe extern "C" fn sp_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        drop(Vec::from_raw_parts(ptr, 0, len));
    }
}

/// Analyse UTF-8 text at `ptr..ptr+len`; returns a pointer to the JSON
/// verdict (read `sp_result_len` bytes). The result buffer is owned by
/// the module and valid until the next `sp_analyze` call.
///
/// # Safety
/// `ptr` must point to `len` readable bytes (e.g. from `sp_alloc`).
#[no_mangle]
pub unsafe extern "C" fn sp_analyze(ptr: *const u8, len: usize) -> *const u8 {
    let json = if ptr.is_null() || len > crate::error::MAX_INPUT_BYTES {
        "{\"error\":\"invalid_input\"}".to_string()
    } else {
        let bytes = std::slice::from_raw_parts(ptr, len);
        match std::str::from_utf8(bytes) {
            Ok(text) => crate::analyze_json(text)
                .unwrap_or_else(|_| "{\"error\":\"analysis_failed\"}".to_string()),
            Err(_) => "{\"error\":\"invalid_utf8\"}".to_string(),
        }
    };
    RESULT.with(|r| {
        let mut r = r.borrow_mut();
        *r = json.into_bytes();
        r.as_ptr()
    })
}

/// Length of the last `sp_analyze` JSON result.
#[no_mangle]
pub extern "C" fn sp_result_len() -> usize {
    RESULT.with(|r| r.borrow().len())
}

/// Shared-schema JSON verdict (Phase 09): same input contract as
/// `sp_analyze`, result conforms to schema/result.schema.json v1.0.0.
///
/// # Safety
/// `ptr` must point to `len` readable bytes (e.g. from `sp_alloc`).
#[no_mangle]
pub unsafe extern "C" fn sp_analyze_schema(ptr: *const u8, len: usize) -> *const u8 {
    let json = if ptr.is_null() || len > crate::error::MAX_INPUT_BYTES {
        "{\"error\":\"invalid_input\"}".to_string()
    } else {
        let bytes = std::slice::from_raw_parts(ptr, len);
        match std::str::from_utf8(bytes) {
            Ok(text) => crate::analyze_schema_json(text)
                .unwrap_or_else(|_| "{\"error\":\"analysis_failed\"}".to_string()),
            Err(_) => "{\"error\":\"invalid_utf8\"}".to_string(),
        }
    };
    RESULT.with(|r| {
        let mut r = r.borrow_mut();
        *r = json.into_bytes();
        r.as_ptr()
    })
}

/// SHA-512 hex of UTF-8 text at `ptr..ptr+len` (Phase 09); read the
/// result with `sp_result_len`.
///
/// # Safety
/// `ptr` must point to `len` readable bytes (e.g. from `sp_alloc`).
#[no_mangle]
pub unsafe extern "C" fn sp_sha512(ptr: *const u8, len: usize) -> *const u8 {
    let out = if ptr.is_null() || len > crate::error::MAX_INPUT_BYTES {
        "{\"error\":\"invalid_input\"}".to_string()
    } else {
        let bytes = std::slice::from_raw_parts(ptr, len);
        let mut h = crate::hashing::Sha512::new();
        h.update(bytes);
        h.finalize_hex()
    };
    RESULT.with(|r| {
        let mut r = r.borrow_mut();
        *r = out.into_bytes();
        r.as_ptr()
    })
}
