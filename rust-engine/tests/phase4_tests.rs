/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! Phase 4 tests: canonicalization, encoded IPs, redirect indicators,
//! double encoding, configurable lists, streaming file hashing and
//! structured finding metadata.

use safephone_engine::file_integrity::{compare_expected, hash_reader, HashComparison};
use safephone_engine::hashing::{sha256, Sha256};
use safephone_engine::models::{finding_confidence, finding_meta, finding_source, Certainty, Severity};
use safephone_engine::phishing_detection::{analyze, analyze_with_lists};
use safephone_engine::threat_intel::{decide, normalize_domain, DomainLists, ListDecision};
use safephone_engine::url_analysis::{canonicalize, decode_numeric_ip, parse_url, percent_decode, resolve_dot_segments};
use std::io::Cursor;

fn codes(text: &str) -> Vec<String> {
    analyze(text).findings.iter().map(|f| f.code.clone()).collect()
}

#[test]
fn canonicalization_normalises_case_port_dots_and_fragment() {
    let parsed = parse_url("HTTPS://WWW.Example.COM.:443/a/b/../c/./d?x=%7euser#frag").unwrap();
    assert_eq!(parsed.canonical, "https://example.com/a/c/d?x=~user#frag");
    assert_eq!(parsed.fragment, "frag");
    let parsed = parse_url("http://example.com:80/%2f%41").unwrap();
    assert_eq!(parsed.canonical, "http://example.com/%2FA");
    // Non-default port and credentials: port kept, credentials dropped.
    let parsed = parse_url("https://user:pass@example.com:8443/login").unwrap();
    assert_eq!(parsed.canonical, "https://example.com:8443/login");
    assert_eq!(canonicalize(&parsed), parsed.canonical);
}

#[test]
fn dot_segments_never_escape_root() {
    assert_eq!(resolve_dot_segments("/../../etc/passwd"), "/etc/passwd");
    assert_eq!(resolve_dot_segments("a/./b/"), "/a/b/");
    assert_eq!(resolve_dot_segments(""), "/");
}

#[test]
fn percent_decode_layers() {
    assert_eq!(percent_decode("%68%74%74%70%73%3A%2F%2Fexample.com"), "https://example.com");
    assert_eq!(percent_decode("%252f"), "%2f");
    assert_eq!(percent_decode("100% sure %zz"), "100% sure %zz");
}

#[test]
fn encoded_ip_forms_are_decoded() {
    assert_eq!(decode_numeric_ip("2130706433").as_deref(), Some("127.0.0.1"));
    assert_eq!(decode_numeric_ip("0x7f000001").as_deref(), Some("127.0.0.1"));
    assert_eq!(decode_numeric_ip("0177.0.0.1").as_deref(), Some("127.0.0.1"));
    assert_eq!(decode_numeric_ip("127.1").as_deref(), Some("127.0.0.1"));
    assert_eq!(decode_numeric_ip("0x7f.1").as_deref(), Some("127.0.0.1"));
    // Plain quad and normal domains are not "encoded".
    assert_eq!(decode_numeric_ip("127.0.0.1"), None);
    assert_eq!(decode_numeric_ip("example.com"), None);
    assert_eq!(decode_numeric_ip("999.999.999.999"), None);
    assert!(codes("login http://2130706433/admin").contains(&"encoded_ip_host".to_string()));
}

#[test]
fn redirect_param_to_other_host_is_flagged() {
    let text = "https://example.com/go?next=https%3A%2F%2Fevil.example%2Flogin";
    assert!(codes(text).contains(&"redirect_param".to_string()));
    // Same-host redirect is normal behaviour.
    let same = "https://example.com/go?next=https%3A%2F%2Fexample.com%2Fhome";
    assert!(!codes(same).contains(&"redirect_param".to_string()));
    // Plain path redirect is not flagged.
    let path = "https://example.com/go?next=/dashboard";
    assert!(!codes(path).contains(&"redirect_param".to_string()));
}

#[test]
fn double_encoding_is_flagged() {
    assert!(codes("https://example.com/%252f..%252fadmin").contains(&"double_encoding".to_string()));
    assert!(!codes("https://example.com/a%2Fb").contains(&"double_encoding".to_string()));
}

#[test]
fn user_lists_follow_documented_policy() {
    let lists = DomainLists::from_lines("scam.example", "mybank.example\nscam.example", "evil.example");
    // User block beats user allow for the same domain.
    assert_eq!(decide(&lists, "scam.example"), ListDecision::UserBlocked);
    let lists2 = DomainLists::from_lines("scam.example", "", "evil.example");
    assert_eq!(decide(&lists2, "scam.example"), ListDecision::UserAllowed);
    assert_eq!(decide(&lists2, "evil.example"), ListDecision::ThreatBlocked);

    // User allow suppresses the built-in blocklist match...
    let verdict = analyze_with_lists("go https://scam.example/login", &lists2);
    let found: Vec<&str> = verdict.findings.iter().map(|f| f.code.as_str()).collect();
    assert!(found.contains(&"user_allowlisted"));
    assert!(!found.contains(&"blocklist_match"));
    // ...but keyword findings still apply.
    let verdict = analyze_with_lists("send otp https://scam.example/login", &lists2);
    assert!(verdict.findings.iter().any(|f| f.code == "keyword_secret"));

    // Imported threat list and user block produce confirmed findings.
    let verdict = analyze_with_lists("go https://evil.example/x", &lists2);
    assert!(verdict.findings.iter().any(|f| f.code == "threat_blocklist_match"));
    let verdict = analyze_with_lists("go https://mybank.example/x", &lists);
    assert!(verdict.findings.iter().any(|f| f.code == "user_blocklist_match"));
}

#[test]
fn list_entry_normalisation() {
    assert_eq!(normalize_domain("HTTPS://WWW.Example.COM/path?x=1").as_deref(), Some("example.com"));
    assert_eq!(normalize_domain("user@example.com:8443").as_deref(), Some("example.com"));
    assert_eq!(normalize_domain("not a domain"), None);
    assert_eq!(normalize_domain("127.0.0.1"), None);
    assert_eq!(normalize_domain("-bad.com"), None);
    assert_eq!(normalize_domain(""), None);
}

#[test]
fn streaming_hasher_matches_one_shot_across_chunk_boundaries() {
    // Deterministic pseudo-random data, hashed in awkward chunk sizes.
    let mut data = Vec::with_capacity(200_000);
    let mut state: u32 = 0x1234_5678;
    for _ in 0..200_000 {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        data.push((state >> 24) as u8);
    }
    let expected = sha256(&data);
    for chunk in [1usize, 63, 64, 65, 1000, 65536] {
        let mut hasher = Sha256::new();
        for piece in data.chunks(chunk) {
            hasher.update(piece);
        }
        assert_eq!(hasher.finalize(), expected, "chunk size {chunk}");
    }
}

#[test]
fn hash_reader_streams_and_counts_bytes() {
    // 8 MiB through a Cursor: proves chunked reading and byte counting
    // without the test itself needing a huge file.
    let data = vec![0xABu8; 8 * 1024 * 1024];
    let mut cursor = Cursor::new(data.clone());
    let result = hash_reader(&mut cursor).unwrap();
    assert_eq!(result.bytes_hashed, data.len() as u64);
    assert_eq!(result.sha256_hex, safephone_engine::hashing::hex_of(&sha256(&data)));
    // Empty file is valid and hashes to the empty digest.
    let mut empty = Cursor::new(Vec::<u8>::new());
    let result = hash_reader(&mut empty).unwrap();
    assert_eq!(result.bytes_hashed, 0);
    assert_eq!(
        result.sha256_hex,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn hash_reader_reports_read_errors() {
    struct Failing;
    impl std::io::Read for Failing {
        fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "denied"))
        }
    }
    assert!(hash_reader(&mut Failing).is_err());
}

#[test]
fn expected_hash_comparison() {
    let digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    assert_eq!(compare_expected(digest, Some(digest)), HashComparison::Match);
    assert_eq!(
        compare_expected(digest, Some(&digest.to_uppercase())),
        HashComparison::Match
    );
    assert_eq!(
        compare_expected(digest, Some("0".repeat(64).as_str())),
        HashComparison::Mismatch
    );
    assert_eq!(compare_expected(digest, Some("not-a-hash")), HashComparison::ExpectedMalformed);
    assert_eq!(compare_expected(digest, None), HashComparison::NoExpected);
    assert_eq!(compare_expected(digest, Some("  ")), HashComparison::NoExpected);
}

#[test]
fn finding_metadata_is_structured() {
    assert_eq!(finding_meta("blocklist_match"), ("TI-001", "threat_intel"));
    assert_eq!(finding_meta("redirect_param").0, "URL-019");
    assert_eq!(Severity::from_points(60), Severity::Critical);
    assert_eq!(Severity::from_points(40), Severity::Critical);
    assert_eq!(Severity::from_points(20), Severity::High);
    assert_eq!(Severity::from_points(10), Severity::Medium);
    assert_eq!(Severity::from_points(5), Severity::Low);
    assert_eq!(Severity::from_points(0), Severity::Info);
    assert_eq!(finding_source("threat_blocklist_match").as_str(), "THREAT_INTEL");
    assert_eq!(finding_source("typosquat").as_str(), "HEURISTIC");
    assert!(finding_confidence("blocklist_match", Certainty::Detected)
        > finding_confidence("typosquat", Certainty::Suspected));
    // JSON carries the structured fields.
    let json = safephone_engine::analyze_json("go https://scam.example/x").unwrap();
    assert!(json.contains("\"id\":\"TI-001\""));
    assert!(json.contains("\"severity\":\"CRITICAL\""));
    assert!(json.contains("\"source\":\"THREAT_INTEL\""));
    assert!(json.contains("\"canonicalUrls\":[\"https://scam.example/x\"]"));
    assert!(json.contains("\"engineVersion\":2"));
}

#[test]
fn heuristic_alone_is_never_confirmed() {
    // Redirect + double encoding + risky TLD: strong suspicion, but no
    // list match / impersonation, so never the confirmed tier.
    let verdict = analyze("https://example.xyz/go?next=https%3A%2F%2Fother.example%2F%252f");
    assert_ne!(
        verdict.classification,
        safephone_engine::models::Classification::ConfirmedRiskSigns
    );
}
