/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! Phase 6 native-safety tests: concurrent hashing, oversized input,
//! and malformed text must never panic or corrupt results.

use safephone_engine::hashing::{sha256_hex, Sha256};
use safephone_engine::{analyze_json, analyze_json_with_lists, threat_intel::DomainLists};

#[test]
fn concurrent_hashers_produce_independent_digests() {
    let handles: Vec<_> = (0..8)
        .map(|i| {
            std::thread::spawn(move || {
                let mut hasher = Sha256::new();
                let chunk = vec![b'a' + i as u8; 4096];
                for _ in 0..64 {
                    hasher.update(&chunk);
                }
                hasher.finalize_hex()
            })
        })
        .collect();
    for (i, handle) in handles.into_iter().enumerate() {
        let expected = {
            let mut hasher = Sha256::new();
            hasher.update(&vec![b'a' + i as u8; 4096 * 64]);
            hasher.finalize_hex()
        };
        assert_eq!(handle.join().unwrap(), expected);
    }
}

#[test]
fn oversized_input_is_rejected_not_processed() {
    let huge = "a".repeat(1024 * 1024);
    assert!(analyze_json(&huge).is_err());
    let lists = DomainLists::from_lines("", "", "");
    assert!(analyze_json_with_lists(&huge, &lists).is_err());
}

#[test]
fn malformed_text_never_panics() {
    for text in [
        "",
        "\u{0}\u{1}\u{2}",
        "http://",
        "http://[::1",
        "https://xn--.example/%zz%zz",
        "OTP দিন http://bkash-offer.xyz/login",
        &"http://a.".repeat(500),
        &"\u{202e}".repeat(1000),
    ] {
        let json = analyze_json(text).expect("bounded input must analyse");
        assert!(json.contains("\"engine\""));
    }
}

#[test]
fn large_domain_lists_stay_correct() {
    let threat: Vec<String> = (0..50_000)
        .map(|i| format!("evil{}.example.com", i))
        .collect();
    let lists = DomainLists::from_lines("", "", &threat.join("\n"));
    let json = analyze_json_with_lists("http://evil49999.example.com/login", &lists)
        .expect("analysis with large list");
    assert!(json.contains("evil49999"));
    assert_eq!(sha256_hex("abc").len(), 64);
}
