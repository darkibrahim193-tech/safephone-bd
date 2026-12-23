/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! Result model and hand-rolled JSON serialization.
//!
//! The JSON output is pure ASCII (non-ASCII is emitted as \uXXXX escapes,
//! with surrogate pairs above the BMP) so it can cross the JNI boundary via
//! `NewStringUTF`, which expects modified UTF-8, without any transcoding
//! surprises. Escaping is covered by unit tests.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Certainty {
    Detected,
    Suspected,
}

impl Certainty {
    pub fn as_str(self) -> &'static str {
        match self {
            Certainty::Detected => "DETECTED",
            Certainty::Suspected => "SUSPECTED",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classification {
    ConfirmedRiskSigns,
    ProbablyDangerous,
    Suspicious,
    FewSigns,
}

impl Classification {
    pub fn as_str(self) -> &'static str {
        match self {
            Classification::ConfirmedRiskSigns => "CONFIRMED_RISK_SIGNS",
            Classification::ProbablyDangerous => "PROBABLY_DANGEROUS",
            Classification::Suspicious => "SUSPICIOUS",
            Classification::FewSigns => "FEW_SIGNS",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

impl RiskLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            RiskLevel::Low => "LOW",
            RiskLevel::Medium => "MEDIUM",
            RiskLevel::High => "HIGH",
        }
    }
}

/// Consistent severity scale used by every finding in the app
/// (URL, app audit and file integrity), Phase 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity { Info, Low, Medium, High, Critical }

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
    pub fn from_points(points: i32) -> Severity {
        match points {
            i32::MIN..=0 => Severity::Info,
            1..=9 => Severity::Low,
            10..=19 => Severity::Medium,
            20..=39 => Severity::High,
            _ => Severity::Critical,
        }
    }
}

/// Where a finding came from. Heuristic findings are the engine's own
/// judgement; threat-intel findings are exact matches against a local
/// list the user imported or the built-in seed. The UI labels them
/// differently so a heuristic is never presented as verified intel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindingSource { Heuristic, ThreatIntel, Allowlist, UserList }

impl FindingSource {
    pub fn as_str(self) -> &'static str {
        match self {
            FindingSource::Heuristic => "HEURISTIC",
            FindingSource::ThreatIntel => "THREAT_INTEL",
            FindingSource::Allowlist => "ALLOWLIST",
            FindingSource::UserList => "USER_LIST",
        }
    }
}

/// Stable finding ID + category for a finding code. IDs never change
/// meaning once shipped, so reports can be compared across versions.
pub fn finding_meta(code: &str) -> (&'static str, &'static str) {
    match code {
        "dangerous_scheme" => ("URL-001", "url_scheme"),
        "unusual_scheme" => ("URL-002", "url_scheme"),
        "credentials_in_url" => ("URL-003", "url_deception"),
        "encoded_host" => ("URL-004", "url_deception"),
        "non_ascii_host" => ("URL-005", "unicode_domain"),
        "punycode_host" => ("URL-006", "unicode_domain"),
        "homograph_mixed_script" => ("URL-007", "unicode_domain"),
        "ip_host" => ("URL-008", "ip_url"),
        "encoded_ip_host" => ("URL-009", "ip_url"),
        "shortener" => ("URL-010", "url_shortener"),
        "risky_tld" => ("URL-011", "domain_shape"),
        "many_subdomains" => ("URL-012", "domain_shape"),
        "long_host" => ("URL-013", "domain_shape"),
        "messy_label" => ("URL-014", "domain_shape"),
        "unusual_port" => ("URL-015", "url_structure"),
        "executable_download" => ("URL-016", "download"),
        "very_long_url" => ("URL-017", "url_structure"),
        "http_not_encrypted" => ("URL-018", "transport"),
        "redirect_param" => ("URL-019", "redirect"),
        "double_encoding" => ("URL-020", "url_deception"),
        "brand_in_subdomain" => ("URL-021", "brand_impersonation"),
        "fake_brand_domain" => ("URL-022", "brand_impersonation"),
        "typosquat" => ("URL-023", "brand_impersonation"),
        "blocklist_match" => ("TI-001", "threat_intel"),
        "threat_blocklist_match" => ("TI-002", "threat_intel"),
        "user_blocklist_match" => ("TI-003", "user_list"),
        "allowlisted_official" => ("TI-004", "allowlist"),
        "user_allowlisted" => ("TI-005", "user_list"),
        "keyword_secret" => ("MSG-001", "message"),
        "keyword_prize" => ("MSG-002", "message"),
        "keyword_urgent" => ("MSG-003", "message"),
        "keyword_money" => ("MSG-004", "message"),
        "keyword_job" => ("MSG-005", "message"),
        _ => ("GEN-000", "general"),
    }
}

pub fn finding_source(code: &str) -> FindingSource {
    match code {
        "blocklist_match" | "threat_blocklist_match" => FindingSource::ThreatIntel,
        "user_blocklist_match" | "user_allowlisted" => FindingSource::UserList,
        "allowlisted_official" => FindingSource::Allowlist,
        _ => FindingSource::Heuristic,
    }
}

/// Confidence 0..=100 derived from certainty and source: exact list
/// matches and detected facts are high, suspicions are lower. This is a
/// display aid, not a probability claim.
pub fn finding_confidence(code: &str, certainty: Certainty) -> i32 {
    match finding_source(code) {
        FindingSource::ThreatIntel | FindingSource::UserList => 95,
        FindingSource::Allowlist => 90,
        FindingSource::Heuristic => match certainty {
            Certainty::Detected => 85,
            Certainty::Suspected => 55,
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub code: String,
    pub points: i32,
    pub certainty: Certainty,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub score: i32,
    pub level: RiskLevel,
    pub classification: Classification,
    pub findings: Vec<Finding>,
    pub hosts: Vec<String>,
    /// Canonical form of each checked link (scheme/host lowercased,
    /// default port removed, dot-segments resolved, fragment separated).
    pub canonical_urls: Vec<String>,
    /// SHA-256 of the analysed input, so a result can be tied to exactly
    /// what was checked without storing the pasted text itself.
    pub input_sha256: String,
}

/// Escape a string for inclusion inside a JSON string literal.
/// Output is guaranteed pure ASCII.
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 8);
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x7F => out.push(c),
            c => {
                let cp = c as u32;
                if cp <= 0xFFFF {
                    out.push_str(&format!("\\u{cp:04x}"));
                } else {
                    // Encode as a UTF-16 surrogate pair, as JSON parsers expect.
                    let v = cp - 0x10000;
                    let hi = 0xD800 + (v >> 10);
                    let lo = 0xDC00 + (v & 0x3FF);
                    out.push_str(&format!("\\u{hi:04x}\\u{lo:04x}"));
                }
            }
        }
    }
    out
}

impl Verdict {
    pub fn to_json(&self, engine_version: i32) -> String {
        let mut s = String::with_capacity(512);
        s.push_str("{\"engine\":\"rust\",\"engineVersion\":");
        s.push_str(&engine_version.to_string());
        s.push_str(",\"score\":");
        s.push_str(&self.score.to_string());
        s.push_str(",\"levelCode\":\"");
        s.push_str(self.level.as_str());
        s.push_str("\",\"classification\":\"");
        s.push_str(self.classification.as_str());
        s.push_str("\",\"inputSha256\":\"");
        s.push_str(&self.input_sha256);
        s.push_str("\",\"hosts\":[");
        for (i, host) in self.hosts.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push('"');
            s.push_str(&json_escape(host));
            s.push('"');
        }
        s.push_str("],\"canonicalUrls\":[");
        for (i, url) in self.canonical_urls.iter().enumerate() {
            if i > 0 { s.push(','); }
            s.push('"');
            s.push_str(&json_escape(url));
            s.push('"');
        }
        s.push_str("],\"findings\":[");
        for (i, f) in self.findings.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let (fid, category) = finding_meta(&f.code);
            s.push_str("{\"id\":\"");
            s.push_str(fid);
            s.push_str("\",\"category\":\"");
            s.push_str(category);
            s.push_str("\",\"severity\":\"");
            s.push_str(Severity::from_points(f.points).as_str());
            s.push_str("\",\"confidence\":");
            s.push_str(&finding_confidence(&f.code, f.certainty).to_string());
            s.push_str(",\"source\":\"");
            s.push_str(finding_source(&f.code).as_str());
            s.push_str("\",\"code\":\"");
            s.push_str(&json_escape(&f.code));
            s.push_str("\",\"points\":");
            s.push_str(&f.points.to_string());
            s.push_str(",\"certainty\":\"");
            s.push_str(f.certainty.as_str());
            s.push_str("\",\"detail\":\"");
            s.push_str(&json_escape(&f.detail));
            s.push_str("\"}");
        }
        s.push_str("]}");
        s
    }
}
