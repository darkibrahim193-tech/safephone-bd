/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! Rust engine tests: URL parsing, Unicode/homograph, suspicious
//! detection, false positives, invalid input, SHA-256 vectors, JSON
//! escaping and the JNI boundary (with a fabricated JNIEnv table).

use safephone_engine::domain_analysis::{
    edit_distance, host_to_ascii, is_mixed_script, leet_normalize, punycode_encode_label,
    registrable_domain,
};
use safephone_engine::hashing::{sha256, sha256_hex};
use safephone_engine::models::{json_escape, Classification, RiskLevel};
use safephone_engine::phishing_detection::analyze;
use safephone_engine::url_analysis::{extract_links, parse_url};
use safephone_engine::{analyze_json, ENGINE_VERSION};
use std::ffi::CString;

fn codes(text: &str) -> Vec<String> {
    analyze(text).findings.iter().map(|f| f.code.clone()).collect()
}

// --- SHA-256 published vectors (FIPS 180-4 examples) -----------------------

#[test]
fn sha256_empty() {
    assert_eq!(
        sha256_hex(""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn sha256_abc() {
    assert_eq!(
        sha256_hex("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn sha256_two_block_message() {
    assert_eq!(
        sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn sha256_million_a() {
    let data = vec![b'a'; 1_000_000];
    let digest = sha256(&data);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
    );
}

// --- JSON escaping ----------------------------------------------------------

#[test]
fn json_escape_quotes_backslash_controls() {
    assert_eq!(json_escape("a\"b\\c\nd\te"), "a\\\"b\\\\c\\nd\\te");
    assert_eq!(json_escape("\u{0001}"), "\\u0001");
}

#[test]
fn json_escape_bengali_and_emoji_is_ascii() {
    let escaped = json_escape("বাংলা 😀");
    assert!(escaped.is_ascii(), "escaped output must be ASCII: {escaped}");
    assert!(escaped.contains("\\u09ac")); // ব
    assert!(escaped.contains("\\ud83d\\ude00")); // 😀 surrogate pair
}

#[test]
fn analyze_json_shape_and_ascii() {
    let json = analyze_json("http://bkash-offer.xyz/login").unwrap();
    assert!(json.is_ascii());
    assert!(json.contains("\"engine\":\"rust\""));
    assert!(json.contains(&format!("\"engineVersion\":{ENGINE_VERSION}")));
    assert!(json.contains("\"classification\":\"CONFIRMED_RISK_SIGNS\""));
    assert!(json.contains("\"code\":\"fake_brand_domain\""));
}

// --- URL parsing / normalisation -------------------------------------------

#[test]
fn parse_normalises_case_www_and_trailing_dot() {
    let parsed = parse_url("HTTPS://WWW.Bkash.COM./path").unwrap();
    assert_eq!(parsed.scheme, "https");
    assert_eq!(parsed.host, "bkash.com");
}

#[test]
fn parse_credentials_port_and_ipv6() {
    let parsed = parse_url("https://bkash.com@evil.xyz:8080/x").unwrap();
    assert_eq!(parsed.user_info, "bkash.com");
    assert_eq!(parsed.host, "evil.xyz");
    assert_eq!(parsed.port, Some(8080));
    let v6 = parse_url("http://[2001:db8::1]:8080/").unwrap();
    assert!(v6.is_ipv6);
    assert_eq!(v6.host, "2001:db8::1");
    assert_eq!(v6.port, Some(8080));
}

#[test]
fn extract_links_from_message() {
    let links = extract_links("দেখুন www.example.com/a, আর https://test.org/b। শেষ");
    assert_eq!(links.len(), 2);
    assert_eq!(links[0], "www.example.com/a");
    assert_eq!(links[1], "https://test.org/b");
}

#[test]
fn extract_bare_domain() {
    let links = extract_links("bkash-offer.xyz/login এ যান");
    assert_eq!(links, vec!["bkash-offer.xyz/login".to_string()]);
}

#[test]
fn extract_ignores_plain_words_and_emails_like_text() {
    assert!(extract_links("কাল সকালে দেখা হবে, ঠিক আছে").is_empty());
    assert!(extract_links("version 1.2.3 released").is_empty());
}

// --- Domain analysis --------------------------------------------------------

#[test]
fn registrable_domain_two_level_suffix() {
    let labels: Vec<String> = vec!["www".into(), "nagad".into(), "com".into(), "bd".into()];
    assert_eq!(registrable_domain(&labels), "nagad.com.bd");
    let labels: Vec<String> = vec!["a".into(), "b".into(), "example".into(), "com".into()];
    assert_eq!(registrable_domain(&labels), "example.com");
}

#[test]
fn leet_and_edit_distance() {
    assert_eq!(leet_normalize("bk4sh"), "bkash");
    assert_eq!(leet_normalize("faceb00k"), "facebook");
    assert_eq!(edit_distance("bkash", "bkash"), 0);
    assert_eq!(edit_distance("bkash", "bkahs"), 1); // transposition
    assert_eq!(edit_distance("bkash", "xyz"), 2);
}

#[test]
fn punycode_known_values() {
    assert_eq!(punycode_encode_label("bücher"), "bcher-kva");
    assert_eq!(punycode_encode_label("münchen"), "mnchen-3ya");
    assert_eq!(host_to_ascii("bücher.de"), "xn--bcher-kva.de");
    assert_eq!(host_to_ascii("example.com"), "example.com");
}

#[test]
fn mixed_script_detection() {
    // Cyrillic к inside a Latin-looking brand.
    assert!(is_mixed_script("b\u{043A}ash.com"));
    assert!(!is_mixed_script("bkash.com"));
    assert!(!is_mixed_script("বাংলা.com"));
}

// --- Detection behaviour (parity with the Kotlin engine) --------------------

#[test]
fn official_bkash_is_clean() {
    let verdict = analyze("https://www.bkash.com");
    assert_eq!(verdict.score, 0);
    assert_eq!(verdict.classification, Classification::FewSigns);
    assert!(codes("https://www.bkash.com").contains(&"allowlisted_official".to_string()));
}

#[test]
fn fake_bkash_domain_is_confirmed() {
    let verdict = analyze("http://bkash-offer.xyz/login");
    assert_eq!(verdict.classification, Classification::ConfirmedRiskSigns);
    assert_eq!(verdict.level, RiskLevel::High);
    assert!(codes("http://bkash-offer.xyz/login").contains(&"fake_brand_domain".to_string()));
}

#[test]
fn brand_in_subdomain_is_confirmed() {
    let verdict = analyze("https://bkash.com.evil-site.xyz/login");
    assert_eq!(verdict.classification, Classification::ConfirmedRiskSigns);
    assert!(verdict.findings.iter().any(|f| f.code == "brand_in_subdomain"));
}

#[test]
fn leetspeak_brand_is_caught() {
    assert!(codes("https://bk4sh-login.xyz").contains(&"fake_brand_domain".to_string()));
}

#[test]
fn typosquat_is_suspected_not_confirmed() {
    let verdict = analyze("https://bkahs.com/login");
    assert!(verdict.findings.iter().any(|f| f.code == "typosquat"));
    assert_ne!(verdict.classification, Classification::ConfirmedRiskSigns);
}

#[test]
fn keyword_alone_is_never_confirmed() {
    let verdict = analyze("আপনার OTP আর PIN এখনই দিন, অ্যাকাউন্ট বন্ধ হয়ে যাবে");
    assert!(verdict.score > 0);
    assert_ne!(verdict.classification, Classification::ConfirmedRiskSigns);
}

#[test]
fn pin_inside_word_does_not_fire() {
    // "shipping" contains "pin" but must not trigger keyword_secret.
    assert!(!codes("your shipping is on the way").contains(&"keyword_secret".to_string()));
}

#[test]
fn dangerous_scheme_is_confirmed() {
    let verdict = analyze("javascript:alert(1)");
    assert_eq!(verdict.classification, Classification::ConfirmedRiskSigns);
    assert!(verdict.findings.iter().any(|f| f.code == "dangerous_scheme"));
}

#[test]
fn shortener_is_suspected_only() {
    let verdict = analyze("https://bit.ly/abc123");
    assert!(verdict.findings.iter().any(|f| f.code == "shortener"));
    assert_ne!(verdict.classification, Classification::ConfirmedRiskSigns);
}

#[test]
fn ip_host_and_credentials() {
    let found = codes("http://bkash.com@192.168.0.1/login");
    assert!(found.contains(&"credentials_in_url".to_string()));
    assert!(found.contains(&"ip_host".to_string()));
}

#[test]
fn blocklist_seed_match_is_confirmed() {
    let verdict = analyze("https://phishing.example/login");
    assert_eq!(verdict.classification, Classification::ConfirmedRiskSigns);
}

#[test]
fn gov_bd_is_allowlisted() {
    let verdict = analyze("https://www.bangladesh.gov.bd");
    assert_eq!(verdict.score, 0);
}

#[test]
fn unicode_host_flagged_with_punycode() {
    let verdict = analyze("https://b\u{043A}ash.com/login");
    let found: Vec<&str> = verdict.findings.iter().map(|f| f.code.as_str()).collect();
    assert!(found.contains(&"non_ascii_host"), "findings: {found:?}");
    assert!(found.contains(&"punycode_host"), "findings: {found:?}");
    assert!(found.contains(&"homograph_mixed_script"), "findings: {found:?}");
    assert!(verdict.hosts[0].starts_with("xn--"), "host: {}", verdict.hosts[0]);
}

#[test]
fn executable_download_and_unusual_port() {
    let found = codes("https://files.example.net:8443/update.apk");
    assert!(found.contains(&"executable_download".to_string()));
    assert!(found.contains(&"unusual_port".to_string()));
}

// --- False positives / invalid input ----------------------------------------

#[test]
fn plain_bengali_message_scores_zero() {
    let verdict = analyze("আসসালামু আলাইকুম, কাল সকালে অফিসে দেখা হবে ইনশাআল্লাহ।");
    assert_eq!(verdict.score, 0);
    assert_eq!(verdict.classification, Classification::FewSigns);
}

#[test]
fn empty_and_garbage_input_do_not_panic() {
    for input in ["", "   ", "://", "http://", "....", "\u{0}\u{1}garbage", "a".repeat(5000).as_str()] {
        let verdict = analyze(input);
        assert!(verdict.score >= 0 && verdict.score <= 100);
    }
}

#[test]
fn oversized_input_is_rejected_not_analysed() {
    let big = "a".repeat(safephone_engine::error::MAX_INPUT_BYTES + 1);
    assert!(analyze_json(&big).is_err());
}

#[test]
fn duplicate_findings_not_double_counted() {
    let once = analyze("https://bit.ly/a").score;
    let twice = analyze("https://bit.ly/a https://bit.ly/b").score;
    assert_eq!(once, twice);
}

// --- JNI boundary with a fabricated JNIEnv table ----------------------------
// The fake table implements GetStringUTFChars / ReleaseStringUTFChars /
// NewStringUTF at the verified indices, so the exported symbols are
// exercised end to end on the host without a JVM.

mod jni_boundary {
    use std::ffi::{c_char, c_void, CString};
    use std::sync::Mutex;

    pub static INPUT: Mutex<Option<CString>> = Mutex::new(None);
    pub static OUTPUT: Mutex<Option<String>> = Mutex::new(None);

    pub unsafe extern "C" fn fake_get_chars(
        _env: *mut c_void,
        _input: *mut c_void,
        _is_copy: *mut u8,
    ) -> *const c_char {
        let guard = INPUT.lock().unwrap();
        match guard.as_ref() {
            Some(s) => s.as_ptr(),
            None => std::ptr::null(),
        }
    }

    pub unsafe extern "C" fn fake_release_chars(
        _env: *mut c_void,
        _input: *mut c_void,
        _ptr: *const c_char,
    ) {
    }

    pub unsafe extern "C" fn fake_new_string(
        _env: *mut c_void,
        bytes: *const c_char,
    ) -> *mut c_void {
        // SAFETY: the engine passes a NUL-terminated ASCII string.
        let text = unsafe { std::ffi::CStr::from_ptr(bytes) }
            .to_string_lossy()
            .into_owned();
        *OUTPUT.lock().unwrap() = Some(text);
        // Non-null sentinel standing in for a jstring.
        0x1234usize as *mut c_void
    }

    pub fn make_env() -> (*mut c_void, Box<Vec<usize>>) {
        let mut table = vec![0usize; 233];
        table[167] = fake_new_string as usize; // NewStringUTF
        table[169] = fake_get_chars as usize; // GetStringUTFChars
        table[170] = fake_release_chars as usize; // ReleaseStringUTFChars
        let table = Box::new(table);
        // JNIEnv is a pointer to the table pointer.
        let env_struct = Box::new(table.as_ptr());
        let env = Box::into_raw(env_struct) as *mut c_void;
        (env, table)
    }
}

#[test]
fn jni_version_handshake() {
    let version = safephone_engine::Java_com_darkibrahim_safephone_NativeEngine_nativeVersion(
        std::ptr::null_mut(),
        std::ptr::null_mut(),
    );
    assert_eq!(version, ENGINE_VERSION);
}

#[test]
fn jni_analyze_round_trip() {
    let (env, _table) = jni_boundary::make_env();
    *jni_boundary::INPUT.lock().unwrap() =
        Some(CString::new("http://bkash-offer.xyz/login").unwrap());
    let result = safephone_engine::Java_com_darkibrahim_safephone_NativeEngine_nativeAnalyze(
        env,
        std::ptr::null_mut(),
        0x5678usize as *mut std::ffi::c_void,
    );
    assert!(!result.is_null());
    let output = jni_boundary::OUTPUT.lock().unwrap().clone().unwrap();
    assert!(output.contains("\"classification\":\"CONFIRMED_RISK_SIGNS\""), "{output}");
}

#[test]
fn jni_analyze_null_input_returns_null() {
    let (env, _table) = jni_boundary::make_env();
    let result = safephone_engine::Java_com_darkibrahim_safephone_NativeEngine_nativeAnalyze(
        env,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
    );
    assert!(result.is_null());
}

#[test]
fn jni_sha256_round_trip() {
    let (env, _table) = jni_boundary::make_env();
    *jni_boundary::INPUT.lock().unwrap() = Some(CString::new("abc").unwrap());
    let result = safephone_engine::Java_com_darkibrahim_safephone_NativeEngine_nativeSha256(
        env,
        std::ptr::null_mut(),
        0x5678usize as *mut std::ffi::c_void,
    );
    assert!(!result.is_null());
    let output = jni_boundary::OUTPUT.lock().unwrap().clone().unwrap();
    assert_eq!(
        output,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}
