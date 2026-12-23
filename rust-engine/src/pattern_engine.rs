/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! Static pattern tables shared by the analysis modules.
//!
//! These mirror the Kotlin `ScamChecker` tables so both engines reach the
//! same verdicts; parity is checked by tests on both sides. The allowlist
//! only suppresses weak domain-shape warnings, never keyword warnings. The
//! blocklist seed contains only reserved `*.example` domains because this
//! build has no verified external threat feed to populate it honestly.

pub struct Brand {
    pub token: &'static str,
    pub official: &'static [&'static str],
    /// Distinctive tokens may match as a substring; common words (rocket,
    /// ebl, imo) must match a whole hyphen-separated part.
    pub distinctive: bool,
}

pub const BRANDS: &[Brand] = &[
    Brand { token: "bkash", official: &["bkash.com"], distinctive: true },
    Brand { token: "bikash", official: &["bkash.com"], distinctive: true },
    Brand { token: "nagad", official: &["nagad.com.bd"], distinctive: true },
    Brand { token: "upay", official: &["upaybd.com"], distinctive: true },
    Brand { token: "rocket", official: &["dutchbanglabank.com"], distinctive: false },
    Brand { token: "dutchbangla", official: &["dutchbanglabank.com"], distinctive: true },
    Brand { token: "dbbl", official: &["dutchbanglabank.com"], distinctive: false },
    Brand { token: "islamibank", official: &["islamibankbd.com"], distinctive: true },
    Brand { token: "bracbank", official: &["bracbank.com"], distinctive: true },
    Brand { token: "citybank", official: &["citybankplc.com", "thecitybank.com"], distinctive: true },
    Brand { token: "ebl", official: &["ebl.com.bd"], distinctive: false },
    Brand { token: "easternbank", official: &["ebl.com.bd"], distinctive: true },
    Brand { token: "pubalibank", official: &["pubalibankbd.com"], distinctive: true },
    Brand { token: "sonalibank", official: &["sonalibank.com.bd"], distinctive: true },
    Brand { token: "agranibank", official: &["agranibank.org"], distinctive: true },
    Brand { token: "janatabank", official: &["jb.com.bd"], distinctive: true },
    Brand { token: "rupalibank", official: &["rupalibank.com.bd"], distinctive: true },
    Brand { token: "primebank", official: &["primebank.com.bd"], distinctive: true },
    Brand { token: "trustbank", official: &["trustbank.com.bd"], distinctive: true },
    Brand { token: "bankasia", official: &["bankasia-bd.com"], distinctive: true },
    Brand { token: "facebook", official: &["facebook.com", "fb.com", "messenger.com"], distinctive: true },
    Brand { token: "whatsapp", official: &["whatsapp.com", "wa.me"], distinctive: true },
    Brand { token: "daraz", official: &["daraz.com.bd"], distinctive: true },
    Brand { token: "bikroy", official: &["bikroy.com"], distinctive: true },
    Brand { token: "pathao", official: &["pathao.com"], distinctive: true },
    Brand { token: "chaldal", official: &["chaldal.com"], distinctive: true },
    Brand { token: "foodpanda", official: &["foodpanda.com.bd"], distinctive: true },
    Brand { token: "google", official: &["google.com", "google.com.bd", "gmail.com", "youtube.com"], distinctive: true },
    Brand { token: "telegram", official: &["telegram.org", "t.me"], distinctive: true },
    Brand { token: "imo", official: &["imo.im"], distinctive: false },
];

pub fn is_allowlisted(registrable: &str) -> bool {
    if registrable == "gov.bd" || registrable == "bangladesh.gov.bd" {
        return true;
    }
    BRANDS.iter().any(|b| b.official.contains(&registrable))
}

pub const BLOCKLIST: &[&str] = &["phishing.example", "scam.example", "malware.example"];

pub const DANGEROUS_SCHEMES: &[&str] = &[
    "javascript", "data", "file", "vbscript", "intent", "content", "blob",
    "about", "view-source",
];

pub const SHORTENERS: &[&str] = &[
    "bit.ly", "tinyurl.com", "cutt.ly", "t.co", "is.gd", "v.gd", "rb.gy",
    "s.id", "rebrand.ly", "bl.ink", "shorturl.at", "tiny.cc", "ow.ly",
    "buff.ly", "goo.gl", "qr.ae", "cutt.us", "x.co", "dub.sh", "short.io",
    "trib.al", "lnkd.in", "fb.watch", "youtu.be",
];

pub const RISKY_TLDS: &[&str] = &[
    "xyz", "top", "click", "live", "site", "online", "vip", "buzz", "icu",
    "work", "fun", "rest", "cam", "monster", "quest", "best", "loan", "men",
    "review", "trade", "party", "science", "stream", "download", "win",
    "bid", "date", "faith", "accountant", "cricket", "space", "website",
    "host", "press", "pw", "tk", "ml", "ga", "cf", "gq", "info", "shop",
    "club", "link", "today", "world", "life", "pro", "uno", "sbs", "cfd",
];

pub const TWO_LEVEL_SUFFIXES: &[&str] = &[
    "com.bd", "org.bd", "net.bd", "gov.bd", "ac.bd", "edu.bd", "mil.bd",
    "co.uk", "org.uk", "com.au", "co.in", "com.pk", "com.np",
];

/// TLDs recognised when extracting a bare domain (no scheme, no www.)
/// from free text.
pub const BARE_DOMAIN_TLDS: &[&str] = &[
    "com", "net", "org", "xyz", "top", "info", "click", "live", "bd", "ly",
    "me", "site", "online", "shop", "vip", "buzz", "icu", "work", "app",
    "io", "co", "gov", "edu", "pro", "club", "link", "today", "world",
    "life", "fun", "rest", "best", "win", "pw", "tk", "ml", "ga", "cf",
    "gq", "sbs", "cfd",
];

pub struct KeywordRule {
    pub code: &'static str,
    pub points: i32,
    pub detected: bool,
    pub words: &'static [&'static str],
}

/// Keyword rules. Keywords alone can never produce a "confirmed"
/// classification; see risk_scoring::classify.
pub const KEYWORD_RULES: &[KeywordRule] = &[
    KeywordRule {
        code: "keyword_secret",
        points: 20,
        detected: true,
        words: &["otp", "pin", "password", "cvv", "ওটিপি", "পিন", "পাসওয়ার্ড", "গোপন কোড"],
    },
    KeywordRule {
        code: "keyword_prize",
        points: 20,
        detected: false,
        words: &["lottery", "winner", "prize", "jackpot", "লটারি", "পুরস্কার", "জিতেছেন", "উপহার পেয়েছেন"],
    },
    KeywordRule {
        code: "keyword_urgent",
        points: 10,
        detected: false,
        words: &["urgent", "blocked", "suspended", "verify now", "account locked", "জরুরি", "বন্ধ হয়ে", "এখনই", "অ্যাকাউন্ট বন্ধ"],
    },
    KeywordRule {
        code: "keyword_money",
        points: 15,
        detected: false,
        words: &["double money", "investment profit", "guaranteed income", "টাকা দ্বিগুণ", "লাভের গ্যারান্টি", "বিনিয়োগে লাভ"],
    },
    KeywordRule {
        code: "keyword_job",
        points: 10,
        detected: false,
        words: &["work from home", "part time job", "daily income", "ঘরে বসে আয়", "পার্ট টাইম কাজ"],
    },
];

/// True if `word` occurs in `lower_text` (already lowercased). ASCII words
/// must sit on non-letter boundaries so e.g. "pin" does not fire inside
/// "shipping"; non-ASCII or multi-word phrases match as substrings.
pub fn keyword_present(lower_text: &str, word: &str) -> bool {
    let needs_boundary = word.is_ascii() && !word.contains(' ');
    if !needs_boundary {
        return lower_text.contains(word);
    }
    let bytes = lower_text.as_bytes();
    let w = word.as_bytes();
    if w.is_empty() || w.len() > bytes.len() {
        return false;
    }
    let mut start = 0usize;
    while start + w.len() <= bytes.len() {
        match find_subslice(&bytes[start..], w) {
            Some(pos) => {
                let i = start + pos;
                let before_ok = i == 0 || !bytes[i - 1].is_ascii_lowercase();
                let after = i + w.len();
                let after_ok = after >= bytes.len() || !bytes[after].is_ascii_lowercase();
                if before_ok && after_ok {
                    return true;
                }
                start = i + 1;
            }
            None => return false,
        }
    }
    false
}

pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}
