/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! Local threat-intelligence lists (Phase 4).
//!
//! Everything here is local: the built-in seed, lists the user typed in
//! the app, and a threat-data file the user imported themselves. There
//! is no network source, no paid API and no automatic download anywhere
//! in this design; a future remote source would be optional, off by
//! default, and is deliberately not implemented.
//!
//! List policy (also shown in the app UI and docs), highest first:
//!   1. user blocklist      -> blocked, even if also user-allowlisted
//!   2. user allowlist      -> list matches suppressed (keyword and
//!                             brand-impersonation findings still apply)
//!   3. imported threat list / built-in blocklist seed -> blocked
//!   4. built-in allowlist  -> weak domain-shape warnings suppressed

use std::collections::BTreeSet;

/// Domain lists handed to one analysis run. Domains are registrable
/// domains ("example.com", "example.com.bd"), lowercased, no scheme,
/// no trailing dot. Kotlin validates/normalises entries before they
/// reach the engine; the engine re-normalises defensively.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainLists {
    pub user_allow: BTreeSet<String>,
    pub user_block: BTreeSet<String>,
    /// Domains from the user-imported, versioned threat-data file.
    pub threat_block: BTreeSet<String>,
}

impl DomainLists {
    /// Build from newline-separated lists (the JNI transport format).
    /// Entries are capped so a hostile list cannot exhaust memory.
    pub fn from_lines(user_allow: &str, user_block: &str, threat_block: &str) -> DomainLists {
        DomainLists {
            user_allow: parse_lines(user_allow),
            user_block: parse_lines(user_block),
            threat_block: parse_lines(threat_block),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.user_allow.is_empty() && self.user_block.is_empty() && self.threat_block.is_empty()
    }
}

/// Hard cap per list, mirrored in the Kotlin importer.
pub const MAX_LIST_ENTRIES: usize = 50_000;
pub const MAX_DOMAIN_LEN: usize = 253;

fn parse_lines(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in text.lines() {
        if out.len() >= MAX_LIST_ENTRIES {
            break;
        }
        if let Some(domain) = normalize_domain(line) {
            out.insert(domain);
        }
    }
    out
}

/// Normalise one list entry to a registrable-domain-shaped string, or
/// None when it cannot be a domain. Accepts entries pasted with a
/// scheme/path/www. prefix and reduces them to the host part.
pub fn normalize_domain(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_lowercase();
    if let Some(rest) = s.split("://").nth(1) {
        s = rest.to_string();
    }
    // Strip user-info, path, query, fragment and port.
    if let Some((_, after_at)) = s.rsplit_once('@') {
        s = after_at.to_string();
    }
    s = s
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .split(':')
        .next()
        .unwrap_or("")
        .trim()
        .trim_end_matches('.')
        .to_string();
    if let Some(stripped) = s.strip_prefix("www.") {
        s = stripped.to_string();
    }
    if s.is_empty() || s.len() > MAX_DOMAIN_LEN || !s.contains('.') {
        return None;
    }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2
        || labels.iter().any(|l| {
            l.is_empty()
                || l.len() > 63
                || l.starts_with('-')
                || l.ends_with('-')
                || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    // Final label must contain a letter (rejects bare IPs as list entries).
    if !labels.last().unwrap().bytes().any(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    Some(s)
}

/// Outcome of checking one registrable domain against the lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListDecision {
    /// In the user's own blocklist (highest priority).
    UserBlocked,
    /// In the user's allowlist: list matches are suppressed.
    UserAllowed,
    /// In the imported threat-data blocklist.
    ThreatBlocked,
    /// No list decision; built-in seed/allowlist rules apply.
    None,
}

pub fn decide(lists: &DomainLists, registrable: &str) -> ListDecision {
    if lists.user_block.contains(registrable) {
        ListDecision::UserBlocked
    } else if lists.user_allow.contains(registrable) {
        ListDecision::UserAllowed
    } else if lists.threat_block.contains(registrable) {
        ListDecision::ThreatBlocked
    } else {
        ListDecision::None
    }
}

/// Hash-based lookup: exact SHA-256 match against a local hash list.
/// An unknown hash is *not* evidence of malware and produces no finding
/// by itself; only an exact list match is reported, labelled as
/// threat-intel (or user list) rather than heuristic.
pub fn hash_listed<'a>(hashes: &'a BTreeSet<String>, sha256_hex: &str) -> Option<&'a str> {
    let needle = sha256_hex.trim().to_lowercase();
    hashes.get(&needle).map(|s| s.as_str())
}

/// Validate a SHA-256 hex string (64 hex chars, any case).
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}
