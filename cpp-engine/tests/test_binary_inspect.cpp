/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Host unit tests + benchmark for the C++ binary inspection engine.
// No test framework dependency: a tiny CHECK harness, exit code = failures.
// Run with --bench for the benchmark numbers used in the phase report.
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <random>
#include <thread>
#include <string>
#include <vector>

#if defined(__unix__) || defined(__APPLE__)
#include <sys/resource.h>
#endif

#include "binary_inspect.h"

using namespace safephone::binary;

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond)                                                     \
    do {                                                                \
        ++g_checks;                                                     \
        if (!(cond)) {                                                  \
            ++g_failures;                                               \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        }                                                               \
    } while (0)

static bool hasCode(const Result& r, const char* code) {
    for (const auto& f : r.findings) {
        if (f.code == code) return true;
    }
    return false;
}

template <std::size_t N>
static std::vector<std::uint8_t> bytes(const char (&s)[N]) {
    return {s, s + N - 1};  // keep embedded NUL bytes
}

static void put16(std::vector<std::uint8_t>& v, std::size_t off,
                  std::uint16_t x, bool le = true) {
    if (le) {
        v[off] = x & 0xff;
        v[off + 1] = (x >> 8) & 0xff;
    } else {
        v[off] = (x >> 8) & 0xff;
        v[off + 1] = x & 0xff;
    }
}
static void put32(std::vector<std::uint8_t>& v, std::size_t off,
                  std::uint32_t x, bool le = true) {
    for (int i = 0; i < 4; ++i) {
        v[off + (le ? i : 3 - i)] = (x >> (8 * i)) & 0xff;
    }
}
static void put64(std::vector<std::uint8_t>& v, std::size_t off,
                  std::uint64_t x, bool le = true) {
    for (int i = 0; i < 8; ++i) {
        v[off + (le ? i : 7 - i)] = (x >> (8 * i)) & 0xff;
    }
}

// Minimal valid ELF64 LE shared object with one PT_INTERP header.
static std::vector<std::uint8_t> makeElf64() {
    std::vector<std::uint8_t> v(512, 0);
    std::memcpy(v.data(), "\x7f" "ELF", 4);
    v[4] = 2;  // 64-bit
    v[5] = 1;  // little endian
    v[6] = 1;  // version
    put16(v, 16, 3);        // ET_DYN
    put16(v, 18, 183);      // AArch64
    put64(v, 24, 0x1000);   // entry
    put64(v, 32, 64);       // phdr offset
    put64(v, 40, 256);      // shdr offset
    put16(v, 54, 56);       // phdr entry size
    put16(v, 56, 1);        // phdr count
    put16(v, 58, 64);       // shdr entry size
    put16(v, 60, 2);        // shdr count
    // Program header at 64: PT_INTERP pointing at offset 200.
    put32(v, 64, 3);
    put64(v, 64 + 8, 200);
    put64(v, 64 + 32, 21);
    std::memcpy(v.data() + 200, "/system/bin/linker64", 21);
    return v;
}

static std::vector<std::uint8_t> makeElf32BE() {
    std::vector<std::uint8_t> v(256, 0);
    std::memcpy(v.data(), "\x7f" "ELF", 4);
    v[4] = 1;  // 32-bit
    v[5] = 2;  // big endian
    put16(v, 16, 2, false);    // ET_EXEC
    put16(v, 18, 20, false);   // PowerPC
    put32(v, 24, 0x10000000, false);
    put32(v, 28, 52, false);   // phdr offset
    put32(v, 32, 0, false);    // no sections
    put16(v, 42, 32, false);
    put16(v, 44, 1, false);
    put16(v, 46, 40, false);
    put16(v, 48, 0, false);
    return v;
}

static std::vector<std::uint8_t> makePe() {
    std::vector<std::uint8_t> v(512, 0);
    v[0] = 'M';
    v[1] = 'Z';
    put32(v, 0x3c, 128);
    std::memcpy(v.data() + 128, "PE\0\0", 4);
    put16(v, 128 + 4, 0x8664);  // x86-64
    put16(v, 128 + 6, 5);       // sections
    put16(v, 128 + 22, 0x2022); // executable + DLL bit clear-ish
    return v;
}

static std::vector<std::uint8_t> makeZip(bool apk) {
    std::vector<std::uint8_t> v;
    auto append = [&](std::string_view s) {
        v.insert(v.end(), s.begin(), s.end());
    };
    append("PK\x03\x04");
    v.resize(30, 0);
    append(apk ? "AndroidManifest.xml" : "hello.txt");
    append("PK\x01\x02");
    v.resize(v.size() + 46, 0);
    const std::uint32_t cdOffset = 30 + (apk ? 19 : 9);
    const std::uint32_t cdSize = 50;
    append("PK\x05\x06");
    const std::size_t eocd = v.size() - 4;
    v.resize(eocd + 22, 0);
    put16(v, eocd + 8, 1);
    put16(v, eocd + 10, 1);
    put32(v, eocd + 12, cdSize);
    put32(v, eocd + 16, cdOffset);
    return v;
}

static Result run(const std::vector<std::uint8_t>& head,
                  const std::string& ext = "",
                  const std::vector<std::uint8_t>& tail = {},
                  std::uint64_t fileSize = UINT64_MAX) {
    return inspect(head.data(), head.size(), tail.data(), tail.size(),
                   fileSize == UINT64_MAX ? head.size() : fileSize, ext);
}

static void testSignatures() {
    CHECK(run(bytes("\x89PNG\r\n\x1a\n...."), "png").detectedType == "png");
    CHECK(run(bytes("\xff\xd8\xff\xe0...."), "jpg").detectedType == "jpeg");
    CHECK(run(bytes("%PDF-1.7\n"), "pdf").detectedType == "pdf");
    CHECK(run(bytes("GIF89a...."), "gif").detectedType == "gif");
    CHECK(run(bytes("\x00\x00\x00\x18" "ftypmp42"), "mp4").detectedType == "mp4");
    CHECK(run(bytes("ID3\x03\x00"), "mp3").detectedType == "mp3");
    CHECK(run(bytes("RIFF\x24\x00\x00\x00" "WAVEfmt "), "wav").detectedType == "wav");
    CHECK(run(bytes("RIFF\x24\x00\x00\x00" "WEBPVP8 "), "webp").detectedType == "webp");
    CHECK(run(bytes("OggS\x00"), "ogg").detectedType == "ogg");
    CHECK(run(bytes("\x1f\x8b\x08"), "gz").detectedType == "gzip");
    CHECK(run(bytes("#!/bin/sh\necho hi\n"), "sh").detectedType == "script");
    CHECK(run(bytes("hello plain text\n"), "txt").detectedType == "text");
    CHECK(run(bytes("\x01\x02\x03\x04\x05")).detectedType == "unknown");
    CHECK(run({}).detectedType == "empty");
    CHECK(hasCode(run({}), "empty_file"));
    CHECK(run(bytes("dex\n035\x00"), "dex").detectedType == "dex");
    CHECK(run(bytes("\x00" "asm\x01\x00\x00\x00"), "wasm").detectedType == "wasm");
    CHECK(run(bytes("SQLite format 3\x00"), "db").detectedType == "sqlite");
}

static void testMismatch() {
    const auto elf = makeElf64();
    const auto r = run(elf, "jpg");
    CHECK(hasCode(r, "type_mismatch_executable"));
    for (const auto& f : r.findings) {
        if (f.code == "type_mismatch_executable") CHECK(f.severity == "HIGH");
    }
    CHECK(!hasCode(run(elf, "so"), "type_mismatch_executable"));
    CHECK(hasCode(run(bytes("\x89PNG\r\n\x1a\n...."), "jpg"), "type_mismatch"));
    CHECK(hasCode(run(bytes("%PDF-1.7"), "png"), "type_mismatch"));
    // Unknown signature never produces a mismatch claim.
    CHECK(!hasCode(run(bytes("\x01\x02\x03"), "jpg"), "type_mismatch"));
}

static void testElf() {
    const auto elf = makeElf64();
    const auto r = run(elf, "so");
    CHECK(r.detectedType == "elf");
    CHECK(r.elf.bits == 64);
    CHECK(r.elf.littleEndian);
    CHECK(r.elf.machine == 183);
    CHECK(r.elf.type == 3);
    CHECK(r.elf.programHeaderCount == 1);
    CHECK(r.elf.sectionHeaderCount == 2);
    CHECK(!r.elf.stripped);
    CHECK(r.elf.interpreter == "/system/bin/linker64");
    CHECK(hasCode(r, "elf_executable"));

    const auto be = run(makeElf32BE(), "");
    CHECK(be.elf.bits == 32);
    CHECK(!be.elf.littleEndian);
    CHECK(be.elf.machine == 20);
    CHECK(be.elf.stripped);
    CHECK(hasCode(be, "elf_no_section_headers"));

    // Truncated ELF.
    CHECK(hasCode(run(bytes("\x7f" "ELF\x02\x01"), ""), "elf_truncated"));
    // Bad class / endianness.
    auto bad = makeElf64();
    bad[4] = 9;
    CHECK(hasCode(run(bad), "elf_bad_class"));
    bad = makeElf64();
    bad[5] = 9;
    CHECK(hasCode(run(bad), "elf_bad_endianness"));
    // Overflow offsets: phdr table near 2^64 must not wrap into range.
    bad = makeElf64();
    put64(bad, 32, UINT64_MAX - 10);
    put16(bad, 56, 4);
    CHECK(hasCode(run(bad), "elf_bad_offsets"));
    // Section table beyond file.
    bad = makeElf64();
    put64(bad, 40, 100000);
    CHECK(hasCode(run(bad), "elf_bad_offsets"));
}

static void testPe() {
    const auto r = run(makePe(), "exe");
    CHECK(r.detectedType == "pe");
    CHECK(r.pe.peSignatureFound);
    CHECK(r.pe.machine == 0x8664);
    CHECK(r.pe.sectionCount == 5);
    CHECK(hasCode(r, "pe_executable"));
    CHECK(hasCode(run(makePe(), "jpg"), "type_mismatch_executable"));
    auto bad = makePe();
    put32(bad, 0x3c, 0xfffffff0u);
    CHECK(hasCode(run(bad), "pe_bad_offset"));
    auto noSig = makePe();
    noSig[128] = 'X';
    CHECK(hasCode(run(noSig), "pe_signature_missing"));
}

static void testZip() {
    const auto zip = makeZip(false);
    const auto r = run(zip, "zip");
    CHECK(r.detectedType == "zip");
    CHECK(r.zip.eocdFound);
    CHECK(r.zip.entryCount == 1);

    const auto apk = makeZip(true);
    const auto ra = run(apk, "apk");
    CHECK(ra.detectedType == "apk");
    CHECK(ra.zip.looksLikeApk);
    CHECK(!hasCode(ra, "type_mismatch"));

    // EOCD only in the tail window of a large file.
    std::vector<std::uint8_t> head(zip.begin(), zip.begin() + 40);
    std::vector<std::uint8_t> tail(zip.end() - 22, zip.end());
    const auto big = inspect(head.data(), head.size(), tail.data(),
                             tail.size(), 50'000'000, "zip");
    CHECK(big.zip.eocdFound);

    // Missing EOCD.
    std::vector<std::uint8_t> broken(zip.begin(), zip.begin() + 40);
    CHECK(hasCode(run(broken, "zip"), "zip_eocd_missing"));
    // Central directory outside file bounds.
    auto badCd = makeZip(false);
    put32(badCd, badCd.size() - 22 + 16, 0xffff0000u);
    CHECK(hasCode(run(badCd, "zip"), "zip_bad_central_directory"));
}

static void testJson() {
    const auto r = run(makeElf64(), "jpg");
    const std::string json = toJson(r);
    CHECK(json.find("\"engine\":\"cpp\"") != std::string::npos);
    CHECK(json.find("\"detectedType\":\"elf\"") != std::string::npos);
    CHECK(json.find("type_mismatch_executable") != std::string::npos);
    CHECK(json.find("/system/bin/linker64") != std::string::npos);
    // ASCII only, so NewStringUTF is always safe.
    for (unsigned char c : json) CHECK(c < 0x80);
}

static void testMalformedFuzz() {
    std::mt19937 rng(12345);
    int crashes = 0;  // reaching the end at all is the assertion
    for (int i = 0; i < 20000; ++i) {
        const std::size_t len = rng() % 600;
        std::vector<std::uint8_t> v(len);
        for (auto& b : v) b = static_cast<std::uint8_t>(rng());
        // Bias half the cases toward structured headers.
        if (i % 2 == 0 && len >= 4) std::memcpy(v.data(), "\x7f" "ELF", 4);
        if (i % 3 == 0 && len >= 2) { v[0] = 'M'; v[1] = 'Z'; }
        if (i % 5 == 0 && len >= 4) std::memcpy(v.data(), "PK\x03\x04", 4);
        const auto r = inspect(v.data(), v.size(), v.data(),
                               std::min<std::size_t>(v.size(), 100),
                               rng() % 1000000, "apk");
        const std::string json = toJson(r);
        if (json.empty()) ++crashes;
    }
    CHECK(crashes == 0);
    // Null / oversized windows are clamped, never read out of bounds.
    const auto r = inspect(nullptr, 999999, nullptr, 999999, 10, "bin");
    CHECK(r.detectedType == "empty");
}


// Phase 6: concurrent inspection from several threads must produce the
// same results as single-threaded calls (the engine keeps no globals).
static void testConcurrent() {
    const auto elf = makeElf64();
    const auto zip = makeZip(true);
    const auto expectedElf = inspect(elf.data(), elf.size(), nullptr, 0,
                                     elf.size(), "jpg");
    const auto expectedZip = inspect(zip.data(), zip.size(), zip.data(),
                                     zip.size(), zip.size(), "apk");
    std::vector<std::thread> threads;
    std::vector<int> failures(8, 0);
    for (int i = 0; i < 8; ++i) {
        threads.emplace_back([&, i] {
            for (int n = 0; n < 200; ++n) {
                const auto r1 = inspect(elf.data(), elf.size(), nullptr, 0,
                                        elf.size(), "jpg");
                const auto r2 = inspect(zip.data(), zip.size(), zip.data(),
                                        zip.size(), zip.size(), "apk");
                if (r1.detectedType != expectedElf.detectedType ||
                    r1.findings.size() != expectedElf.findings.size() ||
                    r2.detectedType != expectedZip.detectedType ||
                    r2.findings.size() != expectedZip.findings.size()) {
                    failures[i]++;
                }
            }
        });
    }
    for (auto& th : threads) th.join();
    int total = 0;
    for (int f : failures) total += f;
    CHECK(total == 0);
}

static long peakRssKb() {
#if defined(__unix__) || defined(__APPLE__)
    struct rusage usage {};
    if (getrusage(RUSAGE_SELF, &usage) == 0) {
        return static_cast<long>(usage.ru_maxrss);
    }
#endif
    return -1;
}

static int bench() {
    using Clock = std::chrono::steady_clock;
    const auto elf = makeElf64();
    const auto zip = makeZip(true);
    std::vector<std::uint8_t> bigHead(kMaxHeadBytes, 0);
    std::memcpy(bigHead.data(), elf.data(), elf.size());
    std::vector<std::uint8_t> tail(kMaxTailBytes, 0);

    auto timeIt = [&](const char* name, int iterations, auto&& fn) {
        fn();  // warm-up
        const auto start = Clock::now();
        std::size_t sink = 0;
        for (int i = 0; i < iterations; ++i) sink += fn();
        const auto end = Clock::now();
        const double totalUs =
            std::chrono::duration<double, std::micro>(end - start).count();
        std::printf("%-38s %8d iters  %9.2f us/op  (sink=%zu)\n", name,
                    iterations, totalUs / iterations, sink);
    };

    timeIt("inspect ELF64 head=512B", 20000, [&] {
        return inspect(elf.data(), elf.size(), nullptr, 0, elf.size(), "so")
            .findings.size();
    });
    timeIt("inspect APK head+tail small", 20000, [&] {
        return inspect(zip.data(), zip.size(), zip.data(), zip.size(),
                       zip.size(), "apk")
            .findings.size();
    });
    timeIt("inspect ELF head=256KiB tail=64KiB", 5000, [&] {
        return inspect(bigHead.data(), bigHead.size(), tail.data(),
                       tail.size(), 100'000'000, "so")
            .findings.size();
    });
    timeIt("inspect + JSON ELF64", 20000, [&] {
        return toJson(inspect(elf.data(), elf.size(), nullptr, 0,
                              elf.size(), "jpg"))
            .size();
    });
    // Reference overlap: a plain signature-prefix scan (the part a
    // Kotlin implementation would also do) on the same 256 KiB window,
    // to show inspection cost is dominated by fixed parsing, not size.
    timeIt("reference prefix scan 256KiB", 5000, [&] {
        std::size_t hits = 0;
        for (std::size_t i = 0; i + 4 <= bigHead.size(); ++i) {
            if (bigHead[i] == 0x7f && bigHead[i + 1] == 'E') ++hits;
        }
        return hits;
    });
    std::printf("peak RSS: %ld KB\n", peakRssKb());
    return 0;
}

int main(int argc, char** argv) {
    if (argc > 1 && std::strcmp(argv[1], "--bench") == 0) return bench();
    testSignatures();
    testMismatch();
    testElf();
    testPe();
    testZip();
    testJson();
    testMalformedFuzz();
    testConcurrent();
    std::printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
