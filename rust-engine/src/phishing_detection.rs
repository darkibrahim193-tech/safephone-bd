/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! Top-level phishing/scam analysis of a pasted link or message.
//! Orchestrates keyword rules, dangerous-scheme rejection and per-link
//! structural analysis into one explainable verdict.

use crate::hashing::sha256_hex;
use crate::models::{Certainty, Verdict};
use crate::pattern_engine::{keyword_present, DANGEROUS_SCHEMES, KEYWORD_RULES};
use crate::risk_scoring::{classify, level_for, total_score, FindingCollector};
use crate::threat_intel::DomainLists;
use crate::url_analysis::{check_link, extract_links, parse_url};

/// Analyse pasted text. Total function: any input (including empty or
/// invalid) yields a verdict; it never panics on untrusted input.
pub fn analyze(text: &str) -> Verdict {
    analyze_with_lists(text, &DomainLists::default())
}

/// Analyse with user/imported domain lists applied (Phase 4).
pub fn analyze_with_lists(text: &str, lists: &DomainLists) -> Verdict {
    let mut out = FindingCollector::default();
    let lower = text.to_lowercase();

    for rule in KEYWORD_RULES {
        if rule.words.iter().any(|w| keyword_present(&lower, w)) {
            out.add_simple(
                rule.code,
                rule.points,
                if rule.detected {
                    Certainty::Detected
                } else {
                    Certainty::Suspected
                },
                "",
            );
        }
    }

    check_schemes(&lower, &mut out);

    let mut hosts: Vec<String> = Vec::new();
    let mut canonical_urls: Vec<String> = Vec::new();
    for link in extract_links(text) {
        check_link(&link, lists, &mut hosts, &mut out);
        if let Some(parsed) = parse_url(&link) {
            if !canonical_urls.contains(&parsed.canonical) {
                canonical_urls.push(parsed.canonical);
            }
        }
    }
    // Preserve first-seen order for display parity with the Kotlin engine.
    let mut ordered_hosts: Vec<String> = Vec::new();
    for host in hosts {
        if !ordered_hosts.contains(&host) {
            ordered_hosts.push(host);
        }
    }

    let findings = out.sorted();
    let score = total_score(&findings);
    Verdict {
        score,
        level: level_for(score),
        classification: classify(&findings, score),
        findings,
        hosts: ordered_hosts,
        canonical_urls,
        input_sha256: sha256_hex(text),
    }
}

/// Reject dangerous schemes (javascript:, data:, file:, intent:, ...)
/// anywhere in the text, and flag ftp: as unusual. A scheme is a run of
/// [a-z][a-z0-9+.-]* immediately followed by ':' at a word boundary.
fn check_schemes(lower: &str, out: &mut FindingCollector) {
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let boundary = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
        if boundary && bytes[i].is_ascii_lowercase() {
            let start = i;
            let mut j = i + 1;
            while j < bytes.len()
                && (bytes[j].is_ascii_lowercase()
                    || bytes[j].is_ascii_digit()
                    || matches!(bytes[j], b'+' | b'.' | b'-'))
            {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b':' {
                let scheme = &lower[start..j];
                if DANGEROUS_SCHEMES.contains(&scheme) {
                    out.add_simple("dangerous_scheme", 50, Certainty::Detected, scheme);
                } else if scheme == "ftp" {
                    out.add_simple("unusual_scheme", 15, Certainty::Suspected, scheme);
                }
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
}
