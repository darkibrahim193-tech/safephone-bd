/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

//! File-integrity module (Phase 4): streaming SHA-256, metadata shape
//! and expected-hash comparison.
//!
//! The hasher is fed chunk by chunk (from Kotlin, through JNI, in
//! 64 KiB pieces read from the Android file picker stream), so a file
//! of any size is hashed in constant memory. An unknown hash is never
//! treated as malware: only an exact match against a local list, or a
//! mismatch against a hash the user supplied, produces a finding.

use crate::hashing::{hex_of, Sha256};
use std::io::Read;

/// Result of hashing one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHashResult {
    pub sha256_hex: String,
    pub bytes_hashed: u64,
}

/// Hash everything readable from `reader` in fixed-size chunks.
/// Returns the digest and the number of bytes actually read, so the
/// caller can detect a file that changed size while being read.
/// Read errors are returned, never swallowed into a fake digest.
pub fn hash_reader<R: Read>(reader: &mut R) -> std::io::Result<FileHashResult> {
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total += read as u64;
    }
    Ok(FileHashResult {
        sha256_hex: hex_of(&hasher.finalize()),
        bytes_hashed: total,
    })
}

/// Outcome of comparing a computed hash with the expected one the user
/// pasted. Comparison is case-insensitive and ignores surrounding
/// whitespace; a malformed expected value is reported as such instead
/// of a misleading "mismatch".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashComparison {
    Match,
    Mismatch,
    ExpectedMalformed,
    NoExpected,
}

pub fn compare_expected(computed_hex: &str, expected: Option<&str>) -> HashComparison {
    let Some(expected) = expected.map(str::trim).filter(|s| !s.is_empty()) else {
        return HashComparison::NoExpected;
    };
    if !crate::threat_intel::is_sha256_hex(expected) {
        return HashComparison::ExpectedMalformed;
    }
    if computed_hex.eq_ignore_ascii_case(expected) {
        HashComparison::Match
    } else {
        HashComparison::Mismatch
    }
}

/// Minimal file metadata the UI displays. Values come from the Android
/// document picker (name, size, MIME type, last-modified when the
/// provider exposes it); unknown values stay unknown, never guessed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileMetadata {
    pub display_name: String,
    pub size_bytes: Option<u64>,
    pub mime_type: Option<String>,
    pub last_modified_millis: Option<i64>,
}

impl FileMetadata {
    /// True when the bytes actually hashed disagree with the size the
    /// provider reported (file changed while reading, or a provider
    /// that reports a wrong size). Surfaced as an INFO finding.
    pub fn size_disagrees(&self, bytes_hashed: u64) -> bool {
        matches!(self.size_bytes, Some(size) if size != bytes_hashed)
    }
}

// ---------------------------------------------------------------------------
// Phase 09: shared file-signature recognition + dual streaming hash.
//
// This is deliberately only the *shared* signature check so Android and
// Web report the same basic file identity. The detailed ELF/PE/ZIP
// structure analysis stays in the C++ engine (no duplication). A
// matching hash proves the file is the one the hash was taken from —
// it never proves a file is malware-free, and no finding here claims
// otherwise.
// ---------------------------------------------------------------------------

use crate::hashing::Sha512;

/// Basic file identity from magic bytes (first bytes of the file).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileSignature {
    Elf,
    PeExecutable,
    ZipArchive,
    Pdf,
    Png,
    Jpeg,
    Gif,
    Mp4,
    Dex,
    Script,
    Text,
    Unknown,
}

impl FileSignature {
    pub fn as_str(self) -> &'static str {
        match self {
            FileSignature::Elf => "ELF",
            FileSignature::PeExecutable => "PE",
            FileSignature::ZipArchive => "ZIP",
            FileSignature::Pdf => "PDF",
            FileSignature::Png => "PNG",
            FileSignature::Jpeg => "JPEG",
            FileSignature::Gif => "GIF",
            FileSignature::Mp4 => "MP4",
            FileSignature::Dex => "DEX",
            FileSignature::Script => "SCRIPT",
            FileSignature::Text => "TEXT",
            FileSignature::Unknown => "UNKNOWN",
        }
    }
    /// Executable-like signatures: a mismatch with a harmless-looking
    /// extension is worth a finding on every platform.
    pub fn is_executable_like(self) -> bool {
        matches!(
            self,
            FileSignature::Elf | FileSignature::PeExecutable | FileSignature::Dex
        )
    }
}

/// Recognise a file from its first bytes. `head` may be shorter than a
/// signature (truncated file) — that yields Unknown/Text, never a panic.
pub fn detect_signature(head: &[u8]) -> FileSignature {
    let starts = |magic: &[u8]| head.len() >= magic.len() && &head[..magic.len()] == magic;
    if starts(b"\x7fELF") {
        return FileSignature::Elf;
    }
    if starts(b"MZ") {
        return FileSignature::PeExecutable;
    }
    if starts(b"PK\x03\x04") || starts(b"PK\x05\x06") || starts(b"PK\x07\x08") {
        return FileSignature::ZipArchive;
    }
    if starts(b"%PDF-") {
        return FileSignature::Pdf;
    }
    if starts(b"\x89PNG\r\n\x1a\n") {
        return FileSignature::Png;
    }
    if starts(b"\xff\xd8\xff") {
        return FileSignature::Jpeg;
    }
    if starts(b"GIF87a") || starts(b"GIF89a") {
        return FileSignature::Gif;
    }
    if head.len() >= 8 && &head[4..8] == b"ftyp" {
        return FileSignature::Mp4;
    }
    if starts(b"dex\n") {
        return FileSignature::Dex;
    }
    if starts(b"#!") {
        return FileSignature::Script;
    }
    if !head.is_empty()
        && head.iter().all(|b| *b == b'\n' || *b == b'\r' || *b == b'\t' || (0x20..0x7f).contains(b))
    {
        return FileSignature::Text;
    }
    FileSignature::Unknown
}

/// SHA-256 + SHA-512 + signature + size from one streaming pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DualHashResult {
    pub sha256_hex: String,
    pub sha512_hex: String,
    pub bytes_hashed: u64,
    pub signature: FileSignature,
}

pub fn hash_reader_dual<R: Read>(reader: &mut R) -> std::io::Result<DualHashResult> {
    let mut h256 = Sha256::new();
    let mut h512 = Sha512::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut total: u64 = 0;
    let mut head = [0u8; 16];
    let mut head_len = 0usize;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        if head_len < head.len() {
            let take = (head.len() - head_len).min(read);
            head[head_len..head_len + take].copy_from_slice(&buffer[..take]);
            head_len += take;
        }
        h256.update(&buffer[..read]);
        h512.update(&buffer[..read]);
        total += read as u64;
    }
    Ok(DualHashResult {
        sha256_hex: hex_of(&h256.finalize()),
        sha512_hex: h512.finalize_hex(),
        bytes_hashed: total,
        signature: detect_signature(&head[..head_len]),
    })
}
