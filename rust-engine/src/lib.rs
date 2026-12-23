/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! SafePhone BD native security engine.
//!
//! Pure-std Rust implementation of the URL/phishing analysis that also
//! exists in Kotlin (`ScamChecker`). Kotlin remains responsible for the
//! Android lifecycle, installed-app metadata, permissions and UI; this
//! engine only does computational analysis of pasted text and returns a
//! structured JSON verdict. If the native library cannot load, the app
//! falls back to the Kotlin engine.
//!
//! There is no LLM, no model and no network access in this crate.

pub mod core;
pub mod domain_analysis;
pub mod file_integrity;
pub mod error;
pub mod hashing;
pub mod input_validation;
pub mod models;
pub mod pattern_engine;
pub mod phishing_detection;
pub mod result_schema;
pub mod risk_scoring;
pub mod threat_intel;
pub mod url_analysis;

// Phase 09 module-boundary aliases: the suggested architecture names
// mapped onto the existing, tested modules instead of renaming files
// for its own sake. `hash_engine` is hashing.rs (SHA-256 + SHA-512),
// `security_scoring` is risk_scoring.rs, `threat_rules` is the pattern
// + threat-intel pair, and `platform_adapters` documents the two
// bindings (JNI below, WASM in wasm.rs).
pub use hashing as hash_engine;
pub use risk_scoring as security_scoring;
pub mod threat_rules {
    pub use crate::pattern_engine;
    pub use crate::threat_intel;
}
pub mod platform_adapters {
    //! Android: the hand-written JNI exports in `lib.rs`.
    //! Browser: `crate::wasm` (wasm32 only).
    //! Both call the same `analyze_json` / `analyze_schema_json`.
    #[cfg(target_arch = "wasm32")]
    pub use crate::wasm;
}

/// Browser binding (Phase 07); Android JNI below is unchanged.
#[cfg(target_arch = "wasm32")]
pub mod wasm;

use error::{EngineError, EngineResult, MAX_INPUT_BYTES};

/// Engine ABI version (single source: `core::ENGINE_VERSION`). Kotlin
/// refuses to use the native engine unless this matches the version it
/// was built against (version handshake).
pub const ENGINE_VERSION: i32 = core::ENGINE_VERSION;

/// Analyse pasted text and return the verdict as ASCII JSON.
pub fn analyze_json(text: &str) -> EngineResult<String> {
    input_validation::validate_text(text)?;
    Ok(phishing_detection::analyze(text).to_json(ENGINE_VERSION))
}

/// Analyse pasted text and return the shared-schema JSON
/// (schema/result.schema.json v1.0.0) consumed by Android and Web.
pub fn analyze_schema_json(text: &str) -> EngineResult<String> {
    input_validation::validate_text(text)?;
    Ok(result_schema::verdict_to_schema_json(
        &phishing_detection::analyze(text),
    ))
}

/// Analyse with user/imported domain lists (Phase 4).
pub fn analyze_json_with_lists(
    text: &str,
    lists: &threat_intel::DomainLists,
) -> EngineResult<String> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(EngineError::InputTooLarge(text.len()));
    }
    Ok(phishing_detection::analyze_with_lists(text, lists).to_json(ENGINE_VERSION))
}

// ---------------------------------------------------------------------------
// JNI boundary (hand-written, no jni crate).
//
// Function-table indices were verified against the Android NDK r27d
// jni.h JNINativeInterface layout:
//   GetVersion = 4, NewStringUTF = 167, GetStringUTFChars = 169,
//   ReleaseStringUTFChars = 170, ExceptionCheck = 228.
//
// `unsafe` is confined to this module: reading the JNIEnv function table,
// calling through it, and reading the NUL-terminated modified-UTF-8 buffer
// that GetStringUTFChars hands us (released on every path). All analysis
// code above this boundary is safe Rust. Every export is wrapped in
// catch_unwind so a Rust panic can never unwind into the JVM; on any
// failure we return null / -1 and Kotlin falls back to its own engine.
// ---------------------------------------------------------------------------

use std::ffi::{c_char, c_void, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};

const IDX_NEW_STRING_UTF: usize = 167;
const IDX_GET_STRING_UTF_CHARS: usize = 169;
const IDX_RELEASE_STRING_UTF_CHARS: usize = 170;

type JNIEnv = *mut c_void;
type JObject = *mut c_void;
type JString = *mut c_void;
type NewStringUtfFn = unsafe extern "C" fn(JNIEnv, *const c_char) -> JString;
type GetStringUtfCharsFn =
    unsafe extern "C" fn(JNIEnv, JString, *mut u8) -> *const c_char;
type ReleaseStringUtfCharsFn = unsafe extern "C" fn(JNIEnv, JString, *const c_char);

/// Read one function pointer out of the JNIEnv table.
///
/// # Safety
/// `env` must be a valid JNIEnv pointer supplied by the JVM and `index`
/// must be a valid JNINativeInterface index (see the verified list above).
unsafe fn jni_fn<T>(env: JNIEnv, index: usize) -> T {
    // SAFETY: env points to a struct whose first member is the function
    // table pointer; the table is an array of function pointers.
    let table = *(env as *const *const usize);
    let entry = *table.add(index);
    std::mem::transmute_copy(&entry)
}

/// Decode Java modified UTF-8 (as returned by GetStringUTFChars) into a
/// Rust String. Handles the C0 80 encoding of NUL and surrogate pairs for
/// characters above the BMP. Invalid sequences are an error, never a
/// panic, because the input is untrusted.
fn decode_modified_utf8(bytes: &[u8]) -> EngineResult<String> {
    let mut units: Vec<u16> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x80 {
            units.push(b as u16);
            i += 1;
        } else if b & 0xE0 == 0xC0 {
            if i + 1 >= bytes.len() || bytes[i + 1] & 0xC0 != 0x80 {
                return Err(EngineError::JniStringRead);
            }
            let unit = (((b & 0x1F) as u16) << 6) | ((bytes[i + 1] & 0x3F) as u16);
            units.push(unit);
            i += 2;
        } else if b & 0xF0 == 0xE0 {
            if i + 2 >= bytes.len()
                || bytes[i + 1] & 0xC0 != 0x80
                || bytes[i + 2] & 0xC0 != 0x80
            {
                return Err(EngineError::JniStringRead);
            }
            let unit = (((b & 0x0F) as u16) << 12)
                | (((bytes[i + 1] & 0x3F) as u16) << 6)
                | ((bytes[i + 2] & 0x3F) as u16);
            units.push(unit);
            i += 3;
        } else {
            return Err(EngineError::JniStringRead);
        }
    }
    String::from_utf16(&units).map_err(|_| EngineError::JniStringRead)
}

/// Read a Java string into a Rust String via GetStringUTFChars.
///
/// # Safety
/// `env` and `input` must be valid JNI handles from the JVM.
unsafe fn read_java_string(env: JNIEnv, input: JString) -> EngineResult<String> {
    if env.is_null() || input.is_null() {
        return Err(EngineError::JniStringRead);
    }
    // SAFETY: indices verified against NDK jni.h; handles come from the JVM.
    let get_chars: GetStringUtfCharsFn = jni_fn(env, IDX_GET_STRING_UTF_CHARS);
    let release_chars: ReleaseStringUtfCharsFn =
        jni_fn(env, IDX_RELEASE_STRING_UTF_CHARS);
    // SAFETY: input is a live jstring; isCopy may be null.
    let ptr = get_chars(env, input, std::ptr::null_mut());
    if ptr.is_null() {
        return Err(EngineError::JniStringRead);
    }
    // SAFETY: ptr is a NUL-terminated modified-UTF-8 buffer owned by the
    // JVM until ReleaseStringUTFChars; we copy it out before releasing.
    let bytes = std::ffi::CStr::from_ptr(ptr).to_bytes().to_vec();
    // SAFETY: same ptr/input pair as obtained above; released exactly once.
    release_chars(env, input, ptr);
    decode_modified_utf8(&bytes)
}

/// Create a Java string from ASCII text (our JSON / hex output is ASCII,
/// which is valid modified UTF-8). Returns null on failure.
///
/// # Safety
/// `env` must be a valid JNIEnv pointer from the JVM.
unsafe fn new_java_string(env: JNIEnv, text: &str) -> JString {
    let Ok(c_text) = CString::new(text) else {
        return std::ptr::null_mut();
    };
    // SAFETY: index verified against NDK jni.h; c_text is NUL-terminated
    // and lives for the duration of the call.
    let new_string: NewStringUtfFn = jni_fn(env, IDX_NEW_STRING_UTF);
    new_string(env, c_text.as_ptr())
}

/// Version handshake for Kotlin. Returns ENGINE_VERSION, or -1 if anything
/// unexpected happens.
#[no_mangle]
pub extern "C" fn Java_com_darkibrahim_safephone_NativeEngine_nativeVersion(
    _env: JNIEnv,
    _class: JObject,
) -> i32 {
    catch_unwind(|| ENGINE_VERSION).unwrap_or(-1)
}

/// Analyse pasted text; returns ASCII JSON, or null on any failure so
/// Kotlin can fall back to its own engine.
#[no_mangle]
pub extern "C" fn Java_com_darkibrahim_safephone_NativeEngine_nativeAnalyze(
    env: JNIEnv,
    _class: JObject,
    input: JString,
) -> JString {
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: env/input are JVM-supplied JNI handles for this call.
        let text = unsafe { read_java_string(env, input) }?;
        let json = analyze_json(&text)?;
        // SAFETY: env is the JVM-supplied JNIEnv for this call.
        Ok::<JString, EngineError>(unsafe { new_java_string(env, &json) })
    }));
    match result {
        Ok(Ok(jstring)) => jstring,
        _ => std::ptr::null_mut(),
    }
}

/// SHA-256 hex of the input text, or null on failure. Exposed so Kotlin
/// (and tests) can verify the native hashing path end to end.
#[no_mangle]
pub extern "C" fn Java_com_darkibrahim_safephone_NativeEngine_nativeSha256(
    env: JNIEnv,
    _class: JObject,
    input: JString,
) -> JString {
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: env/input are JVM-supplied JNI handles for this call.
        let text = unsafe { read_java_string(env, input) }?;
        if text.len() > MAX_INPUT_BYTES {
            return Err(EngineError::InputTooLarge(text.len()));
        }
        // SAFETY: env is the JVM-supplied JNIEnv for this call.
        Ok::<JString, EngineError>(unsafe {
            new_java_string(env, &hashing::sha256_hex(&text))
        })
    }));
    match result {
        Ok(Ok(jstring)) => jstring,
        _ => std::ptr::null_mut(),
    }
}

// ---------------------------------------------------------------------------
// Phase 4 JNI additions: analysis with domain lists, and incremental
// file hashing. Byte-array indices verified against NDK r27d jni.h
// (reserved0..3 shift the table by 4): GetArrayLength = 171,
// GetByteArrayElements = 184, ReleaseByteArrayElements = 192.
// ---------------------------------------------------------------------------

const IDX_GET_ARRAY_LENGTH: usize = 171;
const IDX_GET_BYTE_ARRAY_ELEMENTS: usize = 184;
const IDX_RELEASE_BYTE_ARRAY_ELEMENTS: usize = 192;

type GetArrayLengthFn = unsafe extern "C" fn(JNIEnv, JObject) -> i32;
type GetByteArrayElementsFn =
    unsafe extern "C" fn(JNIEnv, JObject, *mut u8) -> *mut i8;
type ReleaseByteArrayElementsFn =
    unsafe extern "C" fn(JNIEnv, JObject, *mut i8, i32);

/// Registry of in-flight streaming hashers, keyed by an opaque handle
/// handed to Kotlin. A Mutex keeps it safe if Kotlin ever calls from
/// several threads; entries are removed on finalise/free, and the map
/// is capped so a leaked handle cannot grow memory without bound.
mod hash_registry {
    use crate::hashing::Sha256;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::sync::{Mutex, OnceLock};

    pub const MAX_ACTIVE_HASHERS: usize = 8;

    fn registry() -> &'static Mutex<HashMap<i64, Sha256>> {
        static REGISTRY: OnceLock<Mutex<HashMap<i64, Sha256>>> = OnceLock::new();
        REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
    }

    static NEXT_HANDLE: AtomicI64 = AtomicI64::new(1);

    pub fn create() -> i64 {
        let mut map = match registry().lock() {
            Ok(map) => map,
            Err(_) => return -1,
        };
        if map.len() >= MAX_ACTIVE_HASHERS {
            return -1;
        }
        let handle = NEXT_HANDLE.fetch_add(1, Ordering::SeqCst);
        map.insert(handle, Sha256::new());
        handle
    }

    /// Update in place under the registry lock. Phase 6: the JNI layer
    /// hashes the JVM byte array slice directly through this, instead
    /// of copying every 256 KiB chunk into a fresh Vec first.
    pub fn update_with<F: FnOnce(&mut Sha256)>(handle: i64, f: F) -> bool {
        match registry().lock() {
            Ok(mut map) => match map.get_mut(&handle) {
                Some(hasher) => {
                    f(hasher);
                    true
                }
                None => false,
            },
            Err(_) => false,
        }
    }

    pub fn finish(handle: i64) -> Option<String> {
        let hasher = registry().lock().ok()?.remove(&handle)?;
        Some(hasher.finalize_hex())
    }

    pub fn free(handle: i64) {
        if let Ok(mut map) = registry().lock() {
            map.remove(&handle);
        }
    }

    #[allow(dead_code)]
    pub fn active_count() -> usize {
        registry().lock().map(|m| m.len()).unwrap_or(0)
    }
}

/// Analyse text with user/imported domain lists (newline-separated).
/// Any list may be empty. Returns ASCII JSON or null on failure.
#[no_mangle]
pub extern "C" fn Java_com_darkibrahim_safephone_NativeEngine_nativeAnalyzeWithLists(
    env: JNIEnv,
    _class: JObject,
    input: JString,
    user_allow: JString,
    user_block: JString,
    threat_block: JString,
) -> JString {
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: all handles are JVM-supplied for this call.
        let text = unsafe { read_java_string(env, input) }?;
        // SAFETY: same as above; null list strings are treated as empty.
        let allow = unsafe { read_java_string(env, user_allow) }.unwrap_or_default();
        // SAFETY: same as above.
        let block = unsafe { read_java_string(env, user_block) }.unwrap_or_default();
        // SAFETY: same as above.
        let threat = unsafe { read_java_string(env, threat_block) }.unwrap_or_default();
        if text.len() > MAX_INPUT_BYTES {
            return Err(EngineError::InputTooLarge(text.len()));
        }
        let lists = threat_intel::DomainLists::from_lines(&allow, &block, &threat);
        let json = phishing_detection::analyze_with_lists(&text, &lists)
            .to_json(ENGINE_VERSION);
        // SAFETY: env is the JVM-supplied JNIEnv for this call.
        Ok::<JString, EngineError>(unsafe { new_java_string(env, &json) })
    }));
    match result {
        Ok(Ok(jstring)) => jstring,
        _ => std::ptr::null_mut(),
    }
}

/// Start a streaming SHA-256. Returns an opaque handle, or -1.
#[no_mangle]
pub extern "C" fn Java_com_darkibrahim_safephone_NativeEngine_nativeHashInit(
    _env: JNIEnv,
    _class: JObject,
) -> i64 {
    catch_unwind(hash_registry::create).unwrap_or(-1)
}

/// Feed one chunk (Kotlin sends 256 KiB pieces) into a streaming hash.
/// Returns false on any failure so Kotlin can fall back / report.
#[no_mangle]
pub extern "C" fn Java_com_darkibrahim_safephone_NativeEngine_nativeHashUpdate(
    env: JNIEnv,
    _class: JObject,
    handle: i64,
    chunk: JObject,
    length: i32,
) -> bool {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if env.is_null() || chunk.is_null() || length < 0 {
            return false;
        }
        // SAFETY: indices verified against NDK jni.h; handles from JVM.
        let get_length: GetArrayLengthFn = unsafe { jni_fn(env, IDX_GET_ARRAY_LENGTH) };
        // SAFETY: chunk is a live jbyteArray for this call.
        let array_len = unsafe { get_length(env, chunk) };
        if length > array_len {
            return false;
        }
        // SAFETY: verified index; chunk is a live jbyteArray.
        let get_elements: GetByteArrayElementsFn =
            unsafe { jni_fn(env, IDX_GET_BYTE_ARRAY_ELEMENTS) };
        // SAFETY: verified index; paired with the get below.
        let release_elements: ReleaseByteArrayElementsFn =
            unsafe { jni_fn(env, IDX_RELEASE_BYTE_ARRAY_ELEMENTS) };
        // SAFETY: chunk is live; isCopy may be null.
        let ptr = unsafe { get_elements(env, chunk, std::ptr::null_mut()) };
        if ptr.is_null() {
            return false;
        }
        // SAFETY: ptr covers array_len bytes owned by the JVM until
        // release. Phase 6: hash the slice in place (no per-chunk Vec
        // copy) while the elements are still pinned, then release.
        // The slice never escapes this call.
        let updated = hash_registry::update_with(handle, |hasher| {
            // SAFETY: length <= array_len was checked above and ptr is
            // valid until release_elements below.
            let data = unsafe {
                std::slice::from_raw_parts(ptr as *const u8, length as usize)
            };
            hasher.update(data);
        });
        // SAFETY: same ptr/chunk pair; mode 0 = copy back (no changes
        // were made, so this is a no-op) and free the buffer.
        unsafe { release_elements(env, chunk, ptr, 0) };
        updated
    }));
    result.unwrap_or(false)
}

/// Finish a streaming hash; returns lowercase hex or null. The handle
/// is consumed either way.
#[no_mangle]
pub extern "C" fn Java_com_darkibrahim_safephone_NativeEngine_nativeHashFinal(
    env: JNIEnv,
    _class: JObject,
    handle: i64,
) -> JString {
    let result = catch_unwind(AssertUnwindSafe(|| {
        let hex = hash_registry::finish(handle)?;
        // SAFETY: env is the JVM-supplied JNIEnv for this call.
        Some(unsafe { new_java_string(env, &hex) })
    }));
    match result {
        Ok(Some(jstring)) => jstring,
        _ => std::ptr::null_mut(),
    }
}

/// Abandon a streaming hash (user cancelled). Safe to call twice.
#[no_mangle]
pub extern "C" fn Java_com_darkibrahim_safephone_NativeEngine_nativeHashFree(
    _env: JNIEnv,
    _class: JObject,
    handle: i64,
) {
    let _ = catch_unwind(|| hash_registry::free(handle));
}

/// Shared-schema JSON verdict (Phase 09), or null on failure.
#[no_mangle]
pub extern "C" fn Java_com_darkibrahim_safephone_NativeEngine_nativeAnalyzeSchema(
    env: JNIEnv,
    _class: JObject,
    input: JString,
) -> JString {
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: env/input are JVM-supplied JNI handles for this call.
        let text = unsafe { read_java_string(env, input) }?;
        let json = analyze_schema_json(&text)?;
        // SAFETY: env is the JVM-supplied JNIEnv for this call.
        Ok::<JString, EngineError>(unsafe { new_java_string(env, &json) })
    }));
    match result {
        Ok(Ok(jstring)) => jstring,
        _ => std::ptr::null_mut(),
    }
}

/// SHA-512 hex of the input text (Phase 09), or null on failure.
#[no_mangle]
pub extern "C" fn Java_com_darkibrahim_safephone_NativeEngine_nativeSha512(
    env: JNIEnv,
    _class: JObject,
    input: JString,
) -> JString {
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: env/input are JVM-supplied JNI handles for this call.
        let text = unsafe { read_java_string(env, input) }?;
        input_validation::validate_text(&text)?;
        // SAFETY: env is the JVM-supplied JNIEnv for this call.
        Ok::<JString, EngineError>(unsafe {
            new_java_string(env, &hashing::sha512_hex(&text))
        })
    }));
    match result {
        Ok(Ok(jstring)) => jstring,
        _ => std::ptr::null_mut(),
    }
}
