/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! Domain-level analysis: registrable domain, leetspeak normalisation,
//! typosquat distance, IDNA/punycode encoding and mixed-script (homograph)
//! detection.

use crate::models::{Certainty, Finding};
use crate::pattern_engine::{BRANDS, TWO_LEVEL_SUFFIXES};

/// The registrable domain ("eTLD+1") using a small built-in two-level
/// suffix list (com.bd, gov.bd, co.uk, ...). This is intentionally a
/// heuristic, not the full public suffix list.
pub fn registrable_domain(labels: &[String]) -> String {
    if labels.len() <= 2 {
        return labels.join(".");
    }
    let last_two = labels[labels.len() - 2..].join(".");
    if TWO_LEVEL_SUFFIXES.contains(&last_two.as_str()) {
        labels[labels.len() - 3..].join(".")
    } else {
        last_two
    }
}

/// Normalise common look-alike substitutions (0→o, 1→l, rn→m, vv→w, ...)
/// so "bk4sh" or "faceb00k" still match the brand they imitate.
pub fn leet_normalize(label: &str) -> String {
    let mapped: String = label
        .to_lowercase()
        .chars()
        .map(|c| match c {
            '0' => 'o',
            '1' => 'l',
            '3' => 'e',
            '4' => 'a',
            '5' => 's',
            '7' => 't',
            '@' => 'a',
            '$' => 's',
            other => other,
        })
        .collect();
    mapped.replace("rn", "m").replace("vv", "w")
}

/// Damerau-Levenshtein distance, capped: returns 2 when the length
/// difference alone proves the distance is above 1 (all callers need).
pub fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.len().abs_diff(b.len()) > 1 {
        return 2;
    }
    let mut dp = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in 0..=a.len() {
        dp[i][0] = i;
    }
    for j in 0..=b.len() {
        dp[0][j] = j;
    }
    for i in 1..=a.len() {
        for j in 1..=b.len() {
            let cost = if a[i - 1] == b[j - 1] { 0 } else { 1 };
            dp[i][j] = (dp[i - 1][j] + 1)
                .min(dp[i][j - 1] + 1)
                .min(dp[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                dp[i][j] = dp[i][j].min(dp[i - 2][j - 2] + 1);
            }
        }
    }
    dp[a.len()][b.len()]
}

/// Brand impersonation checks for one host. Appends findings via `add`.
pub fn check_brands(
    host: &str,
    labels: &[String],
    sub_labels: &[String],
    registrable: &str,
    add: &mut dyn FnMut(Finding),
) {
    let normalized: Vec<String> = labels.iter().map(|l| leet_normalize(l)).collect();
    let normalized_sub: Vec<String> = sub_labels.iter().map(|l| leet_normalize(l)).collect();
    for brand in BRANDS {
        if brand.official.contains(&registrable) {
            continue;
        }
        let token = brand.token;
        let matches = |label: &str| -> bool {
            if brand.distinctive {
                label.replace('-', "").contains(token)
            } else {
                label.split('-').any(|part| part == token)
            }
        };
        if normalized_sub.iter().any(|l| matches(l)) {
            add(Finding {
                code: "brand_in_subdomain".to_string(),
                points: 40,
                certainty: Certainty::Detected,
                detail: format!("{token}|{host}"),
            });
        } else if normalized.iter().any(|l| matches(l)) {
            add(Finding {
                code: "fake_brand_domain".to_string(),
                points: 40,
                certainty: Certainty::Detected,
                detail: format!("{token}|{}|{host}", brand.official[0]),
            });
        } else if brand.distinctive
            && token.len() >= 5
            && normalized
                .iter()
                .any(|l| edit_distance(&l.replace('-', ""), token) == 1)
        {
            add(Finding {
                code: "typosquat".to_string(),
                points: 35,
                certainty: Certainty::Suspected,
                detail: format!("{token}|{host}"),
            });
        }
    }
}

// ---------------------------------------------------------------------------
// IDNA / punycode (RFC 3492) encoding, implemented in-tree.
// ---------------------------------------------------------------------------

const PUNY_BASE: u32 = 36;
const PUNY_TMIN: u32 = 1;
const PUNY_TMAX: u32 = 26;
const PUNY_SKEW: u32 = 38;
const PUNY_DAMP: u32 = 700;
const PUNY_INITIAL_BIAS: u32 = 72;
const PUNY_INITIAL_N: u32 = 128;

fn adapt(mut delta: u32, num_points: u32, first_time: bool) -> u32 {
    delta = if first_time {
        delta / PUNY_DAMP
    } else {
        delta / 2
    };
    delta += delta / num_points;
    let mut k = 0;
    while delta > ((PUNY_BASE - PUNY_TMIN) * PUNY_TMAX) / 2 {
        delta /= PUNY_BASE - PUNY_TMIN;
        k += PUNY_BASE;
    }
    k + ((PUNY_BASE - PUNY_TMIN + 1) * delta) / (delta + PUNY_SKEW)
}

fn encode_digit(d: u32) -> char {
    // 0-25 -> a-z, 26-35 -> 0-9
    if d < 26 {
        (b'a' + d as u8) as char
    } else {
        (b'0' + (d - 26) as u8) as char
    }
}

/// Punycode-encode one label (without the "xn--" prefix). ASCII input is
/// returned unchanged.
pub fn punycode_encode_label(label: &str) -> String {
    if label.is_ascii() {
        return label.to_string();
    }
    let chars: Vec<char> = label.chars().collect();
    let mut output: String = chars.iter().filter(|c| c.is_ascii()).collect();
    let basic_len = output.chars().count() as u32;
    if basic_len > 0 {
        output.push('-');
    }

    let mut n = PUNY_INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = PUNY_INITIAL_BIAS;
    let mut handled = basic_len;
    let total = chars.len() as u32;

    while handled < total {
        // Smallest code point >= n present in the input.
        let mut m = u32::MAX;
        for c in &chars {
            let cp = *c as u32;
            if cp >= n && cp < m {
                m = cp;
            }
        }
        delta = delta.saturating_add((m - n).saturating_mul(handled + 1));
        n = m;
        for c in &chars {
            let cp = *c as u32;
            if cp < n {
                delta += 1;
            } else if cp == n {
                let mut q = delta;
                let mut k = PUNY_BASE;
                loop {
                    let t = if k <= bias {
                        PUNY_TMIN
                    } else if k >= bias + PUNY_TMAX {
                        PUNY_TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    output.push(encode_digit(t + (q - t) % (PUNY_BASE - t)));
                    q = (q - t) / (PUNY_BASE - t);
                    k += PUNY_BASE;
                }
                output.push(encode_digit(q));
                bias = adapt(delta, handled + 1, handled == basic_len);
                delta = 0;
                handled += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    output
}

/// Convert a (possibly Unicode) host to its ASCII form: each non-ASCII
/// label becomes "xn--<punycode>", mirroring java.net.IDN.toASCII for the
/// cases this app encounters. Already-ASCII hosts pass through unchanged.
pub fn host_to_ascii(host: &str) -> String {
    if host.is_ascii() {
        return host.to_string();
    }
    host.split('.')
        .map(|label| {
            if label.is_ascii() {
                label.to_string()
            } else {
                format!("xn--{}", punycode_encode_label(label))
            }
        })
        .collect::<Vec<_>>()
        .join(".")
}

// ---------------------------------------------------------------------------
// Mixed-script (homograph) detection.
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Script {
    Latin,
    Cyrillic,
    Greek,
    Bengali,
    Arabic,
    Devanagari,
    Han,
    Other,
}

pub fn script_of(ch: char) -> Option<Script> {
    let cp = ch as u32;
    match cp {
        0x41..=0x5A | 0x61..=0x7A | 0xC0..=0x24F => Some(Script::Latin),
        0x370..=0x3FF => Some(Script::Greek),
        0x400..=0x4FF => Some(Script::Cyrillic),
        0x900..=0x97F => Some(Script::Devanagari),
        0x980..=0x9FF => Some(Script::Bengali),
        0x600..=0x6FF => Some(Script::Arabic),
        0x4E00..=0x9FFF => Some(Script::Han),
        _ if ch.is_alphabetic() => Some(Script::Other),
        _ => None,
    }
}

/// Scripts used by the alphabetic characters of a host, de-duplicated.
/// A host mixing e.g. Latin and Cyrillic letters is a classic homograph
/// signal ("bкash" with a Cyrillic к).
pub fn host_scripts(host: &str) -> Vec<Script> {
    let mut scripts: Vec<Script> = Vec::new();
    for ch in host.chars() {
        if let Some(script) = script_of(ch) {
            if !scripts.contains(&script) {
                scripts.push(script);
            }
        }
    }
    scripts
}

/// True when a single label mixes scripts. Checked per label so a Bengali
/// name under a Latin TLD ("বাংলা.com") is not flagged, while "bкash"
/// (Latin + Cyrillic in one label) is.
pub fn is_mixed_script(host: &str) -> bool {
    host.split('.').any(|label| host_scripts(label).len() > 1)
}
