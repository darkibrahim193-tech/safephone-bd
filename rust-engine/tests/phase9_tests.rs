/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! Phase 09 tests: SHA-512 known answers, shared schema output,
//! redaction, file signature, certainty discipline, and a
//! deterministic pseudo-random fuzz harness (no cargo-fuzz dependency;
//! fixed seed so failures reproduce).

use safephone_engine::file_integrity::{
    detect_signature, hash_reader_dual, FileSignature,
};
use safephone_engine::hashing::{sha512_hex, Sha512};
use safephone_engine::input_validation::redact_evidence;
use safephone_engine::{analyze_json, analyze_schema_json};

#[test]
fn sha512_known_answers() {
    // FIPS 180-4 / NIST examples.
    assert_eq!(
        sha512_hex(""),
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
    );
    assert_eq!(
        sha512_hex("abc"),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
    assert_eq!(
        sha512_hex("The quick brown fox jumps over the lazy dog"),
        "07e547d9586f6a73f73fbac0435ed76951218fb7d0c8d788a309d785436bbb642e93a252a954f23912547d1e8a3b5ed6e1bfd7097821233fa0538f3db854fee6"
    );
}

#[test]
fn sha512_streaming_matches_one_shot_across_boundaries() {
    let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let mut one = Sha512::new();
    one.update(&data);
    let expected = one.finalize_hex();
    for chunk in [1usize, 63, 64, 111, 112, 113, 127, 128, 129, 4096] {
        let mut h = Sha512::new();
        for piece in data.chunks(chunk) {
            h.update(piece);
        }
        assert_eq!(h.finalize_hex(), expected, "chunk {chunk}");
    }
}

#[test]
fn dual_hash_reader_and_signature() {
    let mut elf: Vec<u8> = b"\x7fELF".to_vec();
    elf.extend(std::iter::repeat(0u8).take(1_000_000));
    let result = hash_reader_dual(&mut &elf[..]).unwrap();
    assert_eq!(result.bytes_hashed, elf.len() as u64);
    assert_eq!(result.signature, FileSignature::Elf);
    assert!(result.signature.is_executable_like());
    assert_eq!(result.sha256_hex.len(), 64);
    assert_eq!(result.sha512_hex.len(), 128);
}

#[test]
fn signature_detection_and_truncation() {
    assert_eq!(detect_signature(b"MZ\x90\x00"), FileSignature::PeExecutable);
    assert_eq!(detect_signature(b"PK\x03\x04rest"), FileSignature::ZipArchive);
    assert_eq!(detect_signature(b"%PDF-1.7"), FileSignature::Pdf);
    assert_eq!(detect_signature(b"\x89PNG\r\n\x1a\n"), FileSignature::Png);
    assert_eq!(detect_signature(b"\xff\xd8\xff\xe0"), FileSignature::Jpeg);
    assert_eq!(detect_signature(b"#!/bin/sh\n"), FileSignature::Script);
    assert_eq!(detect_signature(b"hello world\n"), FileSignature::Text);
    assert_eq!(detect_signature(b""), FileSignature::Unknown);
    assert_eq!(detect_signature(b"\x7fEL"), FileSignature::Unknown);
    assert_eq!(detect_signature(b"\x00\x01\x02"), FileSignature::Unknown);
}

#[test]
fn schema_json_shape_and_redaction() {
    let json = analyze_schema_json("http://bkash-offer.xyz/login").unwrap();
    for needle in [
        "\"schemaVersion\":\"1.0.0\"",
        "\"scannerId\":\"rust-url\"",
        "\"engineVersion\":\"2.0.0\"",
        "\"findingId\":\"URL-",
        "\"severity\":\"",
        "\"confidence\":",
        "\"reference\":{\"kind\":\"url\"",
        "\"evidence\":\"",
        "\"explanation\":{\"bn\":\"",
        "\"remediation\":{\"bn\":\"",
    ] {
        assert!(json.contains(needle), "missing {needle} in {json}");
    }
    assert!(json.is_ascii());
    // A pasted secret must never be echoed in schema output.
    let secret = "check http://example.com/?password=hunter2secret token=abcdef0123456789abcdef0123456789";
    let json = analyze_schema_json(secret).unwrap();
    assert!(!json.contains("hunter2secret"), "{json}");
    assert!(!json.contains("abcdef0123456789abcdef0123456789"), "{json}");
}

#[test]
fn redact_evidence_masks_secrets() {
    assert!(!redact_evidence("password=hunter2 ok").contains("hunter2"));
    assert!(!redact_evidence("Authorization: Bearer abcdef0123456789abcdef")
        .contains("abcdef0123456789abcdef"));
    assert!(redact_evidence("host bkash-offer.xyz").contains("bkash-offer.xyz"));
    assert!(redact_evidence(&"a".repeat(5000)).chars().count() <= 513);
}

#[test]
fn certainty_discipline_weak_signals_never_confirmed() {
    // One weak heuristic (http only) must not reach CONFIRMED.
    let json = analyze_json("http://example.com/page").unwrap();
    assert!(!json.contains("CONFIRMED_RISK_SIGNS"), "{json}");
    // Clean official-looking link stays clean.
    let json = analyze_json("https://www.bkash.com").unwrap();
    assert!(json.contains("\"score\":0"), "{json}");
    // Invalid / malformed inputs produce a verdict, never a panic.
    for input in ["", " ", "http://", "://", "http://[::1", "\u{1f600}",
                  "http://xn--nxasmq6b.example/", "javascript:alert(1)",
                  "http://user:pass@127.0.0.1:8080/x"] {
        assert!(analyze_json(input).is_ok(), "{input:?}");
        assert!(analyze_schema_json(input).is_ok(), "{input:?}");
    }
    // Oversized input is rejected, not analysed.
    let big = "a".repeat(64 * 1024 + 1);
    assert!(analyze_json(&big).is_err());
    assert!(analyze_schema_json(&big).is_err());
}

/// Deterministic xorshift64* — same sequence every run.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
}

#[test]
fn fuzz_random_inputs_never_panic() {
    let alphabet: Vec<char> =
        "abchttps:/.?#@[]%_-=0123456789xyz\u{09ac}\u{1f600}\u{202e} \n\t\"'\\"
            .chars()
            .collect();
    let mut rng = Rng(0x5AFE_2026_1222);
    for _ in 0..20_000 {
        let len = (rng.next() % 300) as usize;
        let mut s = String::new();
        for _ in 0..len {
            s.push(alphabet[(rng.next() as usize) % alphabet.len()]);
        }
        let json = analyze_json(&s).unwrap();
        assert!(json.is_ascii());
        let schema = analyze_schema_json(&s).unwrap();
        assert!(schema.contains("\"schemaVersion\":\"1.0.0\""));
        // Random binary heads into signature detection.
        let head: Vec<u8> = (0..(rng.next() % 32))
            .map(|_| (rng.next() % 256) as u8)
            .collect();
        let _ = detect_signature(&head);
    }
}
