/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// SafePhone BD — C++ binary inspection engine (Phase 05.5).
//
// Specialized binary parsing only: file-signature identification, ELF
// metadata, PE/DEX headers and bounded ZIP end-of-directory reading.
// URL analysis, risk scoring, detection rules and hashing stay in the
// Rust engine; Android APIs and UI stay in Kotlin. No LLM/AI anywhere.
//
// Input is bounded by design: the caller passes at most a head window
// (256 KiB) and a tail window (64 KiB) plus the true file size, so a
// large file is never loaded into RAM. All offsets and sizes from the
// (untrusted) file are validated with overflow-safe arithmetic before
// use; malformed input yields findings, never a crash.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace safephone::binary {

inline constexpr int kEngineVersion = 1;
inline constexpr std::size_t kMaxHeadBytes = 256 * 1024;
inline constexpr std::size_t kMaxTailBytes = 64 * 1024;

struct Finding {
    std::string code;      // stable machine code, e.g. "type_mismatch_executable"
    std::string severity;  // INFO / LOW / MEDIUM / HIGH / CRITICAL
    std::string evidence;  // short, sanitised, ASCII
    int confidence = 0;    // 0..100
    int points = 0;
};

struct ElfInfo {
    bool present = false;
    int bits = 0;                 // 32 or 64
    bool littleEndian = true;
    int osAbi = 0;
    int type = 0;                 // e_type
    int machine = 0;              // e_machine
    std::uint64_t entryPoint = 0;
    std::uint64_t programHeaderOffset = 0;
    std::uint64_t sectionHeaderOffset = 0;
    int programHeaderCount = 0;
    int sectionHeaderCount = 0;
    bool stripped = false;        // no section headers
    std::string interpreter;      // PT_INTERP, bounded + sanitised, may be empty
};

struct ZipInfo {
    bool present = false;
    bool eocdFound = false;
    std::uint32_t entryCount = 0;
    std::uint32_t commentLength = 0;
    bool looksLikeApk = false;    // AndroidManifest.xml seen in head window
    bool looksLikeJar = false;    // META-INF/MANIFEST.MF seen in head window
};

struct PeInfo {
    bool present = false;
    bool peSignatureFound = false;
    int machine = 0;
    int sectionCount = 0;
    bool isDll = false;
};

struct Result {
    std::string detectedType = "unknown";  // elf/pe/zip/apk/dex/pdf/png/...
    std::string signatureHex;              // first up to 16 bytes, hex
    int confidence = 0;                    // confidence in detectedType
    ElfInfo elf;
    ZipInfo zip;
    PeInfo pe;
    std::vector<Finding> findings;
};

// Inspect bounded windows of one file. `extension` is the lowercase file
// extension without the dot (may be empty); it is only used for the
// type-mismatch check and is treated as untrusted text.
Result inspect(const std::uint8_t* head, std::size_t headLen,
               const std::uint8_t* tail, std::size_t tailLen,
               std::uint64_t fileSize, std::string_view extension);

// Serialise a result as compact ASCII JSON (stable schema, versioned).
std::string toJson(const Result& result);

}  // namespace safephone::binary
