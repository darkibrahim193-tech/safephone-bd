/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! Shared result schema serialization (Phase 09).
//!
//! Converts the engine's internal `Verdict` into the versioned shared
//! format (`schema/result.schema.json`, schemaVersion 1.0.0) that the
//! Android app, the web app and report generators all consume. The
//! legacy verdict JSON (`Verdict::to_json`) is kept unchanged so
//! existing Android/Web consumers do not break; this is an additional,
//! schema-conformant view of the same findings.
//!
//! Evidence is always passed through `redact_evidence` — a secret the
//! user pasted must never be echoed into a report.

use crate::core::{ENGINE_VERSION_STR, SCANNER_ID_URL, SCHEMA_VERSION};
use crate::input_validation::redact_evidence;
use crate::models::{
    finding_confidence, finding_meta, finding_source, json_escape, Severity,
    Verdict,
};

/// BN/EN explanation + remediation for a finding code. Specific text
/// for the codes users actually meet; a safe generic pair otherwise.
/// The web UI carries the same wording (web/src/i18n.ts).
fn finding_text(code: &str) -> ((&'static str, &'static str), (&'static str, &'static str)) {
    let generic = (
        ("লিংকটিতে ঝুঁকির একটি চিহ্ন পাওয়া গেছে।",
         "A risk sign was found in this link."),
        ("নিশ্চিত না হয়ে লিংকটি খুলবেন না, PIN/OTP দেবেন না।",
         "Do not open it until sure, and never enter a PIN/OTP."),
    );
    match code {
        "dangerous_scheme" => (
            ("লিংকটি বিপজ্জনক ধরনের (সাধারণ ওয়েব লিংক নয়)।",
             "The link uses a dangerous scheme, not a normal web link."),
            ("লিংকটি খুলবেন না।", "Do not open this link."),
        ),
        "credentials_in_url" => (
            ("লিংকের ভিতরে পাসওয়ার্ড-জাতীয় তথ্য লুকানো আছে — প্রতারণার কৌশল।",
             "Credentials are hidden inside the URL — a deception trick."),
            ("লিংকটি খুলবেন না।", "Do not open this link."),
        ),
        "fake_brand_domain" | "brand_in_subdomain" | "typosquat" => (
            ("ঠিকানাটি পরিচিত ব্র্যান্ডের নাম নকল করে বানানো মনে হচ্ছে।",
             "The address appears to imitate a known brand."),
            ("অফিসিয়াল অ্যাপ/ওয়েবসাইট নিজে টাইপ করে যান, এই লিংক থেকে নয়।",
             "Go to the official app/site by typing it yourself, not via this link."),
        ),
        "ip_host" | "encoded_ip_host" => (
            ("লিংকে নামের বদলে সরাসরি IP ঠিকানা ব্যবহার করা হয়েছে।",
             "The link uses a raw IP address instead of a name."),
            ("নিশ্চিত না হয়ে খুলবেন না।", "Do not open it until sure."),
        ),
        "shortener" => (
            ("ছোট করা লিংক — আসল গন্তব্য দেখা যাচ্ছে না।",
             "A shortened link — the real destination is hidden."),
            ("কার কাছ থেকে এসেছে নিশ্চিত হয়ে তবেই খুলুন।",
             "Only open it if you trust who sent it."),
        ),
        "punycode_host" | "non_ascii_host" | "homograph_mixed_script" => (
            ("ঠিকানায় অস্বাভাবিক অক্ষর আছে, দেখতে আসলের মতো নকল হতে পারে।",
             "The address has unusual characters and may imitate a real one."),
            ("অফিসিয়াল ঠিকানা নিজে টাইপ করুন।",
             "Type the official address yourself."),
        ),
        "http_not_encrypted" => (
            ("লিংকটি এনক্রিপ্ট করা নয় (http), তথ্য মাঝপথে পড়া যেতে পারে।",
             "The link is not encrypted (http); data can be read in transit."),
            ("এই লিংকে পাসওয়ার্ড/PIN দেবেন না।",
             "Never enter a password/PIN on this link."),
        ),
        "executable_download" => (
            ("লিংকটি সরাসরি একটি প্রোগ্রাম/অ্যাপ ফাইল নামাতে চায়।",
             "The link downloads a program/app file directly."),
            ("অপরিচিত উৎসের ফাইল install করবেন না।",
             "Do not install files from unknown sources."),
        ),
        "blocklist_match" | "threat_blocklist_match" | "user_blocklist_match" => (
            ("ঠিকানাটি আপনার/আমদানি করা blocklist-এ আছে।",
             "The address is on your/imported blocklist."),
            ("লিংকটি খুলবেন না।", "Do not open this link."),
        ),
        "allowlisted_official" | "user_allowlisted" => (
            ("ঠিকানাটি allowlist-এ আছে। তবু সতর্ক থাকুন।",
             "The address is allowlisted. Still stay careful."),
            ("PIN/OTP কারো সাথে শেয়ার করবেন না।",
             "Never share a PIN/OTP with anyone."),
        ),
        "keyword_secret" | "keyword_prize" | "keyword_urgent" | "keyword_money"
        | "keyword_job" => (
            ("মেসেজের ভাষায় প্রতারণার পরিচিত কৌশল দেখা যাচ্ছে।",
             "The message wording matches known scam tactics."),
            ("টাকা/PIN/OTP চাইলে থামুন, অফিসিয়াল নম্বরে নিজে ফোন করুন।",
             "If money/PIN/OTP is asked, stop and call the official number yourself."),
        ),
        _ => generic,
    }
}

/// Serialize a verdict in the shared schema format. Pure ASCII JSON
/// (Bengali text is \u-escaped) so it crosses JNI/WASM unchanged.
pub fn verdict_to_schema_json(verdict: &Verdict) -> String {
    let reference = verdict
        .canonical_urls
        .first()
        .or_else(|| verdict.hosts.first())
        .cloned()
        .unwrap_or_default();
    let reference: String = reference.chars().take(2048).collect();
    let mut s = String::with_capacity(1024);
    s.push_str("{\"schemaVersion\":\"");
    s.push_str(SCHEMA_VERSION);
    s.push_str("\",\"scannerId\":\"");
    s.push_str(SCANNER_ID_URL);
    s.push_str("\",\"engineVersion\":\"");
    s.push_str(ENGINE_VERSION_STR);
    s.push_str("\",\"summary\":{\"score\":");
    s.push_str(&verdict.score.to_string());
    s.push_str(",\"level\":\"");
    s.push_str(verdict.level.as_str());
    s.push_str("\",\"classification\":\"");
    s.push_str(verdict.classification.as_str());
    s.push_str("\",\"findingCount\":");
    s.push_str(&verdict.findings.len().to_string());
    s.push_str("},\"findings\":[");
    for (i, f) in verdict.findings.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let (fid, category) = finding_meta(&f.code);
        let ((exp_bn, exp_en), (rem_bn, rem_en)) = finding_text(&f.code);
        s.push_str("{\"findingId\":\"");
        s.push_str(fid);
        s.push_str("\",\"scannerId\":\"");
        s.push_str(SCANNER_ID_URL);
        s.push_str("\",\"category\":\"");
        s.push_str(category);
        s.push_str("\",\"severity\":\"");
        s.push_str(Severity::from_points(f.points).as_str());
        s.push_str("\",\"confidence\":");
        s.push_str(&finding_confidence(&f.code, f.certainty).to_string());
        s.push_str(",\"reference\":{\"kind\":\"url\",\"value\":\"");
        s.push_str(&json_escape(&redact_evidence(&reference)));
        s.push_str("\"},\"evidence\":\"");
        s.push_str(&json_escape(&redact_evidence(&f.detail)));
        s.push_str("\",\"explanation\":{\"bn\":\"");
        s.push_str(&json_escape(exp_bn));
        s.push_str("\",\"en\":\"");
        s.push_str(&json_escape(exp_en));
        s.push_str("\"},\"remediation\":{\"bn\":\"");
        s.push_str(&json_escape(rem_bn));
        s.push_str("\",\"en\":\"");
        s.push_str(&json_escape(rem_en));
        s.push_str("\"},\"engineVersion\":\"");
        s.push_str(ENGINE_VERSION_STR);
        s.push_str("\",\"source\":\"");
        s.push_str(finding_source(&f.code).as_str());
        s.push_str("\",\"code\":\"");
        s.push_str(&json_escape(&f.code));
        s.push_str("\"}");
    }
    s.push_str("]}");
    s
}
