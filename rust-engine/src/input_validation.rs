/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! Input validation and evidence redaction (Phase 09).
//!
//! Every platform adapter (JNI, WASM) funnels untrusted input through
//! here before analysis, and every evidence string that leaves the
//! engine passes through `redact_evidence`, so a pasted password or
//! token can never be echoed back into a report.

use crate::error::{EngineError, EngineResult, MAX_INPUT_BYTES};

/// Largest single chunk a streaming hasher accepts from a platform
/// adapter (Android sends 256 KiB pieces; this leaves headroom while
/// keeping one allocation bounded).
pub const MAX_CHUNK_BYTES: usize = 1024 * 1024;

/// Reject analysed text above the hard cap before any work is done.
pub fn validate_text(text: &str) -> EngineResult<()> {
    if text.len() > MAX_INPUT_BYTES {
        return Err(EngineError::InputTooLarge(text.len()));
    }
    Ok(())
}

/// Reject a streaming chunk above the cap.
pub fn validate_chunk(len: usize) -> EngineResult<()> {
    if len > MAX_CHUNK_BYTES {
        return Err(EngineError::InputTooLarge(len));
    }
    Ok(())
}

const MAX_EVIDENCE_CHARS: usize = 512;

/// Redact an evidence string for reports: mask `key=value` secrets,
/// bearer tokens and long token-like runs, strip control characters,
/// and cap the length. Deliberately conservative — hiding a harmless
/// word is fine, leaking a secret is not.
pub fn redact_evidence(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(MAX_EVIDENCE_CHARS));
    let lower = input.to_ascii_lowercase();
    let secret_keys = [
        "password", "passwd", "pwd", "token", "secret", "api_key",
        "apikey", "otp", "pin=", "authorization", "bearer",
    ];
    let mut chars: Vec<char> = input.chars().collect();
    // Mask the value after a secret-looking key up to whitespace/&/;/quote.
    for key in secret_keys {
        let mut search_from = 0usize;
        while let Some(pos) = lower[search_from..].find(key) {
            let key_start = search_from + pos;
            let mut i = key_start + key.len();
            // Skip separators between key and value.
            let bytes = input.as_bytes();
            while i < bytes.len() && matches!(bytes[i], b'=' | b':' | b' ' | b'"' | b'\'') {
                i += 1;
            }
            let value_start = i;
            while i < bytes.len()
                && !matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r' | b'&' | b';' | b'"' | b'\'')
            {
                i += 1;
            }
            if i > value_start {
                let char_start = input[..value_start].chars().count();
                let char_end = input[..i].chars().count();
                for slot in chars.iter_mut().take(char_end).skip(char_start) {
                    *slot = '*';
                }
            }
            search_from = key_start + key.len();
            if search_from >= lower.len() {
                break;
            }
        }
    }
    // Mask long unbroken token-like runs (keys, JWT fragments).
    let mut run_start: Option<usize> = None;
    for idx in 0..=chars.len() {
        let token_char = idx < chars.len()
            && (chars[idx].is_ascii_alphanumeric()
                || matches!(chars[idx], '-' | '_' | '.' | '+' | '/' | '='));
        if token_char && run_start.is_none() {
            run_start = Some(idx);
        }
        if !token_char {
            if let Some(start) = run_start.take() {
                if idx - start >= 32 {
                    for slot in chars.iter_mut().take(idx).skip(start + 4) {
                        *slot = '*';
                    }
                }
            }
        }
    }
    for ch in chars {
        if out.chars().count() >= MAX_EVIDENCE_CHARS {
            out.push('…');
            break;
        }
        if ch.is_control() && ch != '\t' {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}
