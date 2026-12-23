/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! URL extraction from free text, normalisation and structural risk
//! analysis. No network request is ever made: a short link's destination
//! stays unverified and is reported as suspicion, never as confirmed.

use crate::domain_analysis::{check_brands, host_to_ascii, is_mixed_script, registrable_domain};
use crate::models::Certainty;
use crate::pattern_engine::{
    is_allowlisted, BARE_DOMAIN_TLDS, BLOCKLIST, RISKY_TLDS, SHORTENERS,
};
use crate::threat_intel::{decide, DomainLists, ListDecision};
use crate::risk_scoring::FindingCollector;

fn is_link_char(ch: char) -> bool {
    !ch.is_whitespace() && !matches!(ch, '<' | '>' | '"' | '\'')
}

/// Extract candidate links from free text: http(s):// URLs, www. hosts and
/// bare domains ending in a recognised TLD (e.g. "bkash-offer.xyz/login").
/// Bare two-label domains are recognised too, which the previous Kotlin
/// regex missed; this only ever adds findings, never removes them.
pub fn extract_links(text: &str) -> Vec<String> {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let lower = text.to_lowercase();
    let mut links = Vec::new();
    let mut i = 0usize;

    let starts_with_ci = |pos: usize, pat: &str| -> bool {
        lower[pos..].starts_with(pat)
    };

    while i < chars.len() {
        let (byte_pos, ch) = chars[i];
        let prev_ok = i == 0 || {
            let p = chars[i - 1].1;
            !(p.is_ascii_alphanumeric() || p == '.' || p == '-' || p == '/')
        };

        if prev_ok
            && (starts_with_ci(byte_pos, "http://")
                || starts_with_ci(byte_pos, "https://")
                || starts_with_ci(byte_pos, "www."))
        {
            let mut end = byte_pos;
            for (bp, c) in &chars[i..] {
                if is_link_char(*c) {
                    end = bp + c.len_utf8();
                } else {
                    break;
                }
            }
            links.push(trim_link(&text[byte_pos..end]));
            // Advance past this link.
            while i < chars.len() && chars[i].0 < end {
                i += 1;
            }
            continue;
        }

        if prev_ok && ch.is_ascii_alphanumeric() {
            if let Some((link, consumed)) = parse_bare_domain(&text[byte_pos..]) {
                links.push(trim_link(&link));
                let target = byte_pos + consumed;
                while i < chars.len() && chars[i].0 < target {
                    i += 1;
                }
                continue;
            }
        }
        i += 1;
    }
    links.retain(|l| !l.is_empty());
    links
}

/// Parse "label(.label)+(/path)?" at the start of `s`; succeeds only when
/// the final label is a recognised TLD. Returns the link and bytes used.
fn parse_bare_domain(s: &str) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    let mut pos = 0usize;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let start = pos;
        while pos < bytes.len()
            && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'-')
        {
            pos += 1;
        }
        if pos == start {
            return None;
        }
        let label = &s[start..pos];
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        labels.push(label.to_ascii_lowercase());
        if pos < bytes.len() && bytes[pos] == b'.' {
            // Only continue if another label follows.
            if pos + 1 < bytes.len() && bytes[pos + 1].is_ascii_alphanumeric() {
                pos += 1;
                continue;
            }
        }
        break;
    }
    if labels.len() < 2 {
        return None;
    }
    let tld = labels.last().unwrap();
    if !BARE_DOMAIN_TLDS.contains(&tld.as_str()) {
        return None;
    }
    // Optional path/query/fragment.
    let mut end = pos;
    if end < bytes.len() && matches!(bytes[end], b'/' | b'?' | b'#') {
        while end < bytes.len() {
            let ch = s[end..].chars().next().unwrap();
            if is_link_char(ch) {
                end += ch.len_utf8();
            } else {
                break;
            }
        }
    }
    Some((s[..end].to_string(), end))
}

/// Strip trailing punctuation that is almost certainly sentence punctuation,
/// not part of the link (mirrors the Kotlin trimLink).
pub fn trim_link(value: &str) -> String {
    let mut result = value.trim().to_string();
    let trailing = [
        '.', ',', ';', ':', '!', '?', '"', '\'', '”', '’', '।', '>', ']', '}',
    ];
    while result.chars().last().map(|c| trailing.contains(&c)).unwrap_or(false) {
        result.pop();
    }
    while result.ends_with(')')
        && result.matches('(').count() < result.matches(')').count()
    {
        result.pop();
    }
    result
}

pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub host_raw: String,
    pub path: String,
    pub query: String,
    pub fragment: String,
    pub user_info: String,
    pub port: Option<u16>,
    pub is_ipv6: bool,
    pub had_non_ascii: bool,
    pub mixed_script: bool,
    /// Canonical form (see canonicalize): what the link really points
    /// at after normalisation, shown to the user for comparison.
    pub canonical: String,
}

/// Percent-decode one layer (%XX -> byte), leaving invalid sequences
/// untouched. Operates on bytes; the result is lossy UTF-8.
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && (bytes[i + 1] as char).is_ascii_hexdigit()
            && (bytes[i + 2] as char).is_ascii_hexdigit()
        {
            let hi = (bytes[i + 1] as char).to_digit(16).unwrap() as u8;
            let lo = (bytes[i + 2] as char).to_digit(16).unwrap() as u8;
            out.push(hi * 16 + lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Resolve `.` and `..` dot-segments in a path (RFC 3986 style),
/// never escaping above the root.
pub fn resolve_dot_segments(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let mut resolved = String::from("/");
    resolved.push_str(&parts.join("/"));
    if (path.ends_with('/') || path.ends_with("/.") || path.ends_with("/.."))
        && !resolved.ends_with('/')
    {
        resolved.push('/');
    }
    resolved
}

/// Canonicalise a parsed URL: lowercase scheme/host (host already
/// punycode), default port removed, dot-segments resolved, unreserved
/// percent-escapes decoded and remaining escapes uppercased, fragment
/// kept separate at the end so it is visible but clearly not part of
/// the server address. User-info is never included: a canonical URL
/// must not carry credentials.
pub fn canonicalize(url: &ParsedUrl) -> String {
    let mut out = String::new();
    out.push_str(&url.scheme);
    out.push_str("://");
    if url.is_ipv6 {
        out.push('[');
        out.push_str(&url.host);
        out.push(']');
    } else {
        out.push_str(&url.host);
    }
    let default_port = match url.scheme.as_str() {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        _ => None,
    };
    if let Some(port) = url.port {
        if Some(port) != default_port {
            out.push(':');
            out.push_str(&port.to_string());
        }
    }
    out.push_str(&resolve_dot_segments(&normalize_percent(&url.path)));
    if !url.query.is_empty() {
        out.push('?');
        out.push_str(&normalize_percent(&url.query));
    }
    if !url.fragment.is_empty() {
        out.push('#');
        out.push_str(&url.fragment);
    }
    out
}

/// Decode percent-escapes of unreserved characters and uppercase the
/// hex of the rest, so %2f and %2F compare equal but stay encoded.
fn normalize_percent(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && (bytes[i + 1] as char).is_ascii_hexdigit()
            && (bytes[i + 2] as char).is_ascii_hexdigit()
        {
            let hi = (bytes[i + 1] as char).to_digit(16).unwrap() as u8;
            let lo = (bytes[i + 2] as char).to_digit(16).unwrap() as u8;
            let byte = hi * 16 + lo;
            let unreserved = byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'.' | b'_' | b'~');
            if unreserved {
                out.push(byte as char);
            } else {
                out.push_str(&format!("%{byte:02X}"));
            }
            i += 3;
        } else {
            // Copy one full UTF-8 character.
            let ch_len = input[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
            out.push_str(&input[i..i + ch_len]);
            i += ch_len;
        }
    }
    out
}

/// Detect IP hosts written in disguised numeric forms browsers accept:
/// one big decimal number (2130706433), hex (0x7f000001), or dotted
/// parts in octal/hex/short forms (0177.0.0.1, 127.1). Returns the
/// dotted-quad it resolves to when it can be computed safely.
pub fn decode_numeric_ip(host: &str) -> Option<String> {
    fn parse_part(part: &str) -> Option<u64> {
        if part.is_empty() || part.len() > 12 {
            return None;
        }
        if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u64::from_str_radix(hex, 16).ok()
        } else if part.len() > 1 && part.starts_with('0') {
            if !part.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
                return None;
            }
            u64::from_str_radix(part, 8).ok()
        } else {
            if !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            part.parse::<u64>().ok()
        }
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() > 4 {
        return None;
    }
    let values: Option<Vec<u64>> = parts.iter().map(|p| parse_part(p)).collect();
    let values = values?;
    // A plain dotted quad is the normal form, handled as ip_host.
    let plain_quad = parts.len() == 4
        && parts.iter().all(|p| {
            !p.starts_with('0') || p.len() == 1
        })
        && values.iter().all(|v| *v <= 255);
    if plain_quad {
        return None;
    }
    // inet_aton semantics: last part fills the remaining bytes.
    let mut addr: u32 = 0;
    for (i, value) in values.iter().enumerate() {
        if i + 1 == values.len() {
            let remaining = 4 - i;
            if *value >= (1u64 << (8 * remaining)) {
                return None;
            }
            addr |= *value as u32;
        } else {
            if *value > 255 {
                return None;
            }
            addr |= (*value as u32) << (24 - 8 * i);
        }
    }
    Some(format!(
        "{}.{}.{}.{}",
        (addr >> 24) & 0xFF,
        (addr >> 16) & 0xFF,
        (addr >> 8) & 0xFF,
        addr & 0xFF
    ))
}

/// Normalise and split one raw link. Returns None when there is no usable
/// host. Normalisation: scheme assumed https for bare hosts, host
/// lowercased, trailing dot and leading www. removed, Unicode host labels
/// converted to punycode.
pub fn parse_url(raw: &str) -> Option<ParsedUrl> {
    let with_scheme = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    let (scheme, after_scheme) = with_scheme.split_once("://")?;
    let scheme = scheme.to_lowercase();
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let rest = &after_scheme[authority_end..];
    let (before_fragment, fragment) = match rest.split_once('#') {
        Some((before, frag)) => (before, frag.to_string()),
        None => (rest, String::new()),
    };
    let (path_part, query) = match before_fragment.split_once('?') {
        Some((path, query)) => (path, query.to_string()),
        None => (before_fragment, String::new()),
    };
    let path = path_part.trim_start_matches('/').to_string();

    let (user_info, host_port) = match authority.rsplit_once('@') {
        Some((ui, hp)) => (ui.to_string(), hp),
        None => (String::new(), authority),
    };

    let is_ipv6 = host_port.starts_with('[');
    let (host_raw, port) = if is_ipv6 {
        let host = host_port
            .split(']')
            .next()
            .unwrap_or("")
            .trim_start_matches('[')
            .to_string();
        let port = host_port
            .split("]:")
            .nth(1)
            .and_then(|p| p.parse::<u16>().ok());
        (host, port)
    } else {
        match host_port.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()),
            None => (host_port.to_string(), None),
        }
    };

    let lowered = host_raw.trim().to_lowercase();
    let lowered = lowered.strip_suffix('.').unwrap_or(&lowered).to_string();
    let had_non_ascii = !lowered.is_ascii();
    let mixed_script = had_non_ascii && is_mixed_script(&lowered);
    let mut host = host_to_ascii(&lowered);
    if let Some(stripped) = host.strip_prefix("www.") {
        host = stripped.to_string();
    }
    if host.is_empty() {
        return None;
    }

    let mut parsed = ParsedUrl {
        scheme,
        host,
        host_raw,
        path,
        query,
        fragment,
        user_info,
        port,
        is_ipv6,
        had_non_ascii,
        mixed_script,
        canonical: String::new(),
    };
    parsed.canonical = canonicalize(&parsed);
    Some(parsed)
}

fn is_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u16>().map(|v| v <= 255).unwrap_or(false)
        })
}

/// Structural checks for one raw link; appends findings and the checked
/// host. Mirrors Kotlin ScamChecker.checkLink point-for-point, plus a
/// zero-point mixed-script (homograph) note.
pub fn check_link(raw: &str, lists: &DomainLists, hosts: &mut Vec<String>, out: &mut FindingCollector) {
    let Some(url) = parse_url(raw) else {
        return;
    };
    let host = url.host.clone();
    hosts.push(host.clone());

    if url.scheme == "http" {
        out.add_simple("http_not_encrypted", 10, Certainty::Suspected, &host);
    }
    if !url.user_info.is_empty() {
        out.add_simple("credentials_in_url", 30, Certainty::Detected, &host);
    }
    if url.host_raw.contains('%') {
        out.add_simple("encoded_host", 20, Certainty::Suspected, &host);
    }
    if url.had_non_ascii {
        out.add_simple("non_ascii_host", 25, Certainty::Suspected, &host);
    }
    if url.mixed_script {
        // Informational: explains *why* the non-ASCII host is suspicious.
        // Zero points so the score stays identical to the Kotlin engine.
        out.add_simple("homograph_mixed_script", 0, Certainty::Detected, &host);
    }

    let labels: Vec<String> = host
        .split('.')
        .filter(|l| !l.is_empty())
        .map(|l| l.to_string())
        .collect();
    if labels.iter().any(|l| l.starts_with("xn--")) {
        out.add_simple("punycode_host", 25, Certainty::Suspected, &host);
    }
    let is_ip = url.is_ipv6 || is_ipv4(&host);
    if is_ip {
        out.add_simple("ip_host", 25, Certainty::Suspected, &host);
    }

    let registrable = registrable_domain(&labels);
    // List policy: user block > user allow > imported/built-in block >
    // built-in allow (see threat_intel module docs).
    let decision = if is_ip { ListDecision::None } else { decide(lists, &registrable) };
    match decision {
        ListDecision::UserBlocked => {
            out.add_simple("user_blocklist_match", 60, Certainty::Detected, &registrable);
        }
        ListDecision::UserAllowed => {
            out.add_simple("user_allowlisted", 0, Certainty::Detected, &registrable);
        }
        ListDecision::ThreatBlocked => {
            out.add_simple("threat_blocklist_match", 60, Certainty::Detected, &registrable);
        }
        ListDecision::None => {
            if !is_ip && BLOCKLIST.contains(&registrable.as_str()) {
                out.add_simple("blocklist_match", 60, Certainty::Detected, &registrable);
            }
        }
    }
    let last_two = if labels.len() >= 2 {
        labels[labels.len() - 2..].join(".")
    } else {
        String::new()
    };
    let allowlisted = decision == ListDecision::UserAllowed
        || (!is_ip && (is_allowlisted(&registrable) || last_two == "gov.bd"));
    if decision == ListDecision::None && allowlisted {
        out.add_simple("allowlisted_official", 0, Certainty::Detected, &registrable);
    }
    if !is_ip && SHORTENERS.contains(&registrable.as_str()) {
        out.add_simple("shortener", 20, Certainty::Suspected, &registrable);
    }
    let tld = labels.last().cloned().unwrap_or_default();
    if !allowlisted && !is_ip && RISKY_TLDS.contains(&tld.as_str()) {
        out.add_simple("risky_tld", 10, Certainty::Suspected, &host);
    }

    let registrable_label_count = registrable.split('.').count();
    let sub_labels: Vec<String> = if labels.len() > registrable_label_count {
        labels[..labels.len() - registrable_label_count].to_vec()
    } else {
        Vec::new()
    };
    if !allowlisted && sub_labels.len() >= 3 {
        out.add_simple("many_subdomains", 10, Certainty::Suspected, &host);
    }
    if !allowlisted && host.len() > 40 {
        out.add_simple("long_host", 5, Certainty::Suspected, &host);
    }
    if !allowlisted
        && labels.iter().any(|l| {
            l.matches('-').count() >= 3
                || (l.len() >= 8 && l.bytes().filter(|b| b.is_ascii_digit()).count() >= 4)
        })
    {
        out.add_simple("messy_label", 10, Certainty::Suspected, &host);
    }
    if let Some(port) = url.port {
        if port != 80 && port != 443 {
            out.add_simple(
                "unusual_port",
                15,
                Certainty::Suspected,
                &format!("{host}:{port}"),
            );
        }
    }
    let lower_path = url.path.to_lowercase();
    if [".apk", ".exe", ".scr", ".bat", ".jar", ".msi"]
        .iter()
        .any(|ext| lower_path.ends_with(ext))
    {
        out.add_simple("executable_download", 20, Certainty::Suspected, &host);
    }
    if raw.chars().count() > 140 {
        out.add_simple("very_long_url", 5, Certainty::Suspected, &host);
    }

    // Disguised numeric IP (decimal/octal/hex/short forms).
    if !url.is_ipv6 {
        if let Some(decoded) = decode_numeric_ip(&host) {
            out.add_simple(
                "encoded_ip_host",
                30,
                Certainty::Detected,
                &format!("{host}|{decoded}"),
            );
        }
    }
    // Redirect indicators: a query parameter whose decoded value is
    // itself an absolute URL to a different host.
    if let Some(target_host) = redirect_target_host(&url) {
        out.add_simple(
            "redirect_param",
            20,
            Certainty::Suspected,
            &format!("{host}|{target_host}"),
        );
    }
    // Double encoding: decoding once still leaves %XX escapes that
    // decode to structural characters (/, @, :, .).
    if has_double_encoding(raw) {
        out.add_simple("double_encoding", 15, Certainty::Suspected, &host);
    }

    if !is_ip {
        let mut add = |f: crate::models::Finding| out.add(f);
        check_brands(&host, &labels, &sub_labels, &registrable, &mut add);
    }
}

/// Query keys commonly used to bounce the visitor to another address.
const REDIRECT_KEYS: &[&str] = &[
    "redirect", "redirect_uri", "redirect_url", "url", "next", "return",
    "returnurl", "return_url", "continue", "dest", "destination", "target",
    "goto", "link", "out", "ref_url", "callback",
];

/// If a redirect-style query parameter decodes to an absolute http(s)
/// URL on a different host, return that host. Same-host redirects and
/// plain paths are normal web behaviour and are not flagged.
fn redirect_target_host(url: &ParsedUrl) -> Option<String> {
    for pair in url.query.split('&') {
        let Some((key, value)) = pair.split_once('=') else { continue };
        if !REDIRECT_KEYS.contains(&key.to_lowercase().as_str()) {
            continue;
        }
        let decoded = percent_decode(&percent_decode(value));
        let lower = decoded.to_lowercase();
        if lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("//") {
            let candidate = if lower.starts_with("//") {
                format!("https:{decoded}")
            } else {
                decoded.clone()
            };
            if let Some(target) = parse_url(&candidate) {
                if target.host != url.host {
                    return Some(target.host);
                }
            }
        }
    }
    None
}

/// True when the raw link contains %25XX (an encoded percent sign
/// followed by hex), i.e. something was encoded twice, and the inner
/// escape decodes to a structural character.
fn has_double_encoding(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i + 4 < bytes.len() {
        if bytes[i] == b'%'
            && &raw[i + 1..i + 3] == "25"
            && (bytes[i + 3] as char).is_ascii_hexdigit()
            && (bytes[i + 4] as char).is_ascii_hexdigit()
        {
            let hi = (bytes[i + 3] as char).to_digit(16).unwrap() as u8;
            let lo = (bytes[i + 4] as char).to_digit(16).unwrap() as u8;
            let inner = hi * 16 + lo;
            if matches!(inner, b'/' | b'@' | b':' | b'.' | b'?' | b'#' | b'\\') {
                return true;
            }
        }
        i += 1;
    }
    false
}
