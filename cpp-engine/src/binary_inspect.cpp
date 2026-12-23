/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Binary signature / ELF / PE / DEX / ZIP inspection. See header for
// the contract. Everything here treats the input as hostile: bounded
// reads only, overflow-checked offset arithmetic, no unbounded
// allocation, no exceptions escaping (the JNI layer also guards).
#include "binary_inspect.h"

#include <algorithm>
#include <array>
#include <cstring>

namespace safephone::binary {
namespace {

using namespace std::literals::string_view_literals;

// ---- bounded byte reader -------------------------------------------------
struct Reader {
    const std::uint8_t* data = nullptr;
    std::size_t size = 0;

    bool has(std::size_t offset, std::size_t count) const {
        return offset <= size && count <= size - offset;
    }
    std::uint8_t u8(std::size_t offset) const {
        return offset < size ? data[offset] : 0;
    }
    std::uint16_t u16(std::size_t offset, bool littleEndian) const {
        if (!has(offset, 2)) return 0;
        if (littleEndian) {
            return static_cast<std::uint16_t>(data[offset] |
                                              (data[offset + 1] << 8));
        }
        return static_cast<std::uint16_t>((data[offset] << 8) |
                                          data[offset + 1]);
    }
    std::uint32_t u32(std::size_t offset, bool littleEndian) const {
        if (!has(offset, 4)) return 0;
        std::uint32_t v = 0;
        if (littleEndian) {
            for (int i = 3; i >= 0; --i) v = (v << 8) | data[offset + i];
        } else {
            for (int i = 0; i < 4; ++i) v = (v << 8) | data[offset + i];
        }
        return v;
    }
    std::uint64_t u64(std::size_t offset, bool littleEndian) const {
        if (!has(offset, 8)) return 0;
        std::uint64_t v = 0;
        if (littleEndian) {
            for (int i = 7; i >= 0; --i) v = (v << 8) | data[offset + i];
        } else {
            for (int i = 0; i < 8; ++i) v = (v << 8) | data[offset + i];
        }
        return v;
    }
    bool startsWith(std::size_t offset, std::string_view text) const {
        if (!has(offset, text.size())) return false;
        return std::memcmp(data + offset, text.data(), text.size()) == 0;
    }
    bool contains(std::string_view needle) const {
        if (needle.empty() || needle.size() > size) return false;
        const auto* end = data + (size - needle.size());
        for (const auto* p = data; p <= end; ++p) {
            if (std::memcmp(p, needle.data(), needle.size()) == 0) return true;
        }
        return false;
    }
};

// Overflow-safe: returns true when [offset, offset+count) fits in total.
bool rangeFits(std::uint64_t offset, std::uint64_t count, std::uint64_t total) {
    return offset <= total && count <= total - offset;
}
// Overflow-safe table extent: offset + count*entrySize fits in total.
bool tableFits(std::uint64_t offset, std::uint64_t count,
               std::uint64_t entrySize, std::uint64_t total) {
    if (entrySize != 0 && count > (UINT64_MAX - offset) / entrySize) return false;
    return rangeFits(offset, count * entrySize, total);
}

std::string sanitise(std::string_view text, std::size_t maxLen) {
    std::string out;
    out.reserve(std::min(text.size(), maxLen));
    for (char c : text) {
        if (out.size() >= maxLen) break;
        const auto u = static_cast<unsigned char>(c);
        out.push_back(u >= 0x20 && u < 0x7f ? c : '?');
    }
    return out;
}

std::string hexBytes(const std::uint8_t* data, std::size_t count) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(count * 2);
    for (std::size_t i = 0; i < count; ++i) {
        out.push_back(kHex[data[i] >> 4]);
        out.push_back(kHex[data[i] & 0x0f]);
    }
    return out;
}

void addFinding(Result& r, const char* code, const char* severity,
                std::string evidence, int confidence, int points) {
    r.findings.push_back(Finding{code, severity, sanitise(evidence, 160),
                                 confidence, points});
}

// ---- signature table -----------------------------------------------------
struct Signature {
    std::string_view magic;
    std::size_t offset;
    const char* type;
    int confidence;
};

constexpr std::array<Signature, 24> kSignatures = {{
    {"\x7f" "ELF"sv, 0, "elf", 99},
    {"MZ"sv, 0, "pe", 70},  // confirmed later via PE signature
    {"PK\x03\x04"sv, 0, "zip", 95},
    {"PK\x05\x06"sv, 0, "zip", 90},  // empty zip
    {"PK\x07\x08"sv, 0, "zip", 85},  // spanned zip
    {"dex\n"sv, 0, "dex", 97},
    {"%PDF-"sv, 0, "pdf", 97},
    {"\x89PNG\r\n\x1a\n"sv, 0, "png", 99},
    {"\xff\xd8\xff"sv, 0, "jpeg", 95},
    {"GIF87a"sv, 0, "gif", 97},
    {"GIF89a"sv, 0, "gif", 97},
    {"ftyp"sv, 4, "mp4", 90},
    {"ID3"sv, 0, "mp3", 85},
    {"RIFF"sv, 0, "riff", 80},  // wav/webp/avi refined below
    {"OggS"sv, 0, "ogg", 95},
    {"\x1f\x8b"sv, 0, "gzip", 95},
    {"\xfd" "7zXZ\x00"sv, 0, "xz", 97},
    {"7z\xbc\xaf\x27\x1c"sv, 0, "7z", 97},
    {"Rar!\x1a\x07"sv, 0, "rar", 97},
    {"#!"sv, 0, "script", 80},
    {"\xca\xfe\xba\xbe"sv, 0, "java_class", 95},
    {"\x00\x61\x73\x6d"sv, 0, "wasm", 97},
    {"SQLite format 3\x00"sv, 0, "sqlite", 97},
    {"BM"sv, 0, "bmp", 60},
}};

bool isExecutableType(std::string_view type) {
    return type == "elf" || type == "pe" || type == "dex" ||
           type == "script" || type == "wasm" || type == "java_class";
}
bool isArchiveType(std::string_view type) {
    return type == "zip" || type == "apk" || type == "jar" ||
           type == "gzip" || type == "xz" || type == "7z" || type == "rar";
}
bool isImageType(std::string_view type) {
    return type == "png" || type == "jpeg" || type == "gif" ||
           type == "bmp" || type == "webp";
}

// Expected detected type for a file extension, "" when unknown/any.
std::string_view expectedTypeForExtension(std::string_view ext) {
    struct Entry { std::string_view ext; std::string_view type; };
    static constexpr std::array<Entry, 40> kMap = {{
        {"apk", "apk"}, {"jar", "jar"}, {"zip", "zip"}, {"dex", "dex"},
        {"pdf", "pdf"}, {"png", "png"}, {"jpg", "jpeg"}, {"jpeg", "jpeg"},
        {"gif", "gif"}, {"bmp", "bmp"}, {"webp", "webp"}, {"mp4", "mp4"},
        {"m4v", "mp4"}, {"mov", "mp4"}, {"mp3", "mp3"}, {"wav", "wav"},
        {"ogg", "ogg"}, {"gz", "gzip"}, {"tgz", "gzip"}, {"xz", "xz"},
        {"7z", "7z"}, {"rar", "rar"}, {"exe", "pe"}, {"dll", "pe"},
        {"sys", "pe"}, {"so", "elf"}, {"elf", "elf"}, {"bin", "elf"},
        {"sh", "script"}, {"bash", "script"}, {"py", "script"},
        {"class", "java_class"}, {"wasm", "wasm"}, {"db", "sqlite"},
        {"sqlite", "sqlite"}, {"txt", "text"}, {"md", "text"},
        {"json", "text"}, {"xml", "text"}, {"csv", "text"},
    }};
    for (const auto& e : kMap) {
        if (e.ext == ext) return e.type;
    }
    return "";
}

bool looksLikeText(const Reader& head) {
    const std::size_t n = std::min<std::size_t>(head.size, 4096);
    if (n == 0) return false;
    std::size_t printable = 0;
    for (std::size_t i = 0; i < n; ++i) {
        const std::uint8_t c = head.data[i];
        if (c == 0) return false;
        if ((c >= 0x20 && c < 0x7f) || c == '\n' || c == '\r' || c == '\t' ||
            c >= 0x80) {
            ++printable;
        }
    }
    return printable * 100 >= n * 95;
}

// ---- ELF -----------------------------------------------------------------
void parseElf(const Reader& head, std::uint64_t fileSize, Result& r) {
    ElfInfo& elf = r.elf;
    elf.present = true;
    if (head.size < 16) {
        addFinding(r, "elf_truncated", "MEDIUM",
                   "ELF magic but header shorter than 16 bytes", 95, 10);
        return;
    }
    const int eiClass = head.u8(4);
    const int eiData = head.u8(5);
    elf.osAbi = head.u8(7);
    if (eiClass != 1 && eiClass != 2) {
        addFinding(r, "elf_bad_class", "MEDIUM",
                   "EI_CLASS=" + std::to_string(eiClass), 95, 10);
        return;
    }
    if (eiData != 1 && eiData != 2) {
        addFinding(r, "elf_bad_endianness", "MEDIUM",
                   "EI_DATA=" + std::to_string(eiData), 95, 10);
        return;
    }
    elf.bits = eiClass == 2 ? 64 : 32;
    elf.littleEndian = eiData == 1;
    const bool le = elf.littleEndian;
    const std::size_t ehdrSize = elf.bits == 64 ? 64 : 52;
    if (fileSize < ehdrSize || head.size < ehdrSize) {
        addFinding(r, "elf_truncated", "MEDIUM",
                   "file smaller than ELF header", 95, 10);
        return;
    }
    elf.type = head.u16(16, le);
    elf.machine = head.u16(18, le);
    if (elf.bits == 64) {
        elf.entryPoint = head.u64(24, le);
        elf.programHeaderOffset = head.u64(32, le);
        elf.sectionHeaderOffset = head.u64(40, le);
        const int phEntSize = head.u16(54, le);
        elf.programHeaderCount = head.u16(56, le);
        const int shEntSize = head.u16(58, le);
        elf.sectionHeaderCount = head.u16(60, le);
        if (elf.programHeaderCount > 0 &&
            !tableFits(elf.programHeaderOffset, elf.programHeaderCount,
                       phEntSize == 0 ? 56 : phEntSize, fileSize)) {
            addFinding(r, "elf_bad_offsets", "HIGH",
                       "program header table outside file", 90, 20);
        }
        if (elf.sectionHeaderCount > 0 &&
            !tableFits(elf.sectionHeaderOffset, elf.sectionHeaderCount,
                       shEntSize == 0 ? 64 : shEntSize, fileSize)) {
            addFinding(r, "elf_bad_offsets", "HIGH",
                       "section header table outside file", 90, 20);
        }
        // PT_INTERP scan, bounded to the head window.
        const std::uint64_t phSize = phEntSize == 0 ? 56 : phEntSize;
        for (int i = 0; i < elf.programHeaderCount && i < 128; ++i) {
            const std::uint64_t off =
                elf.programHeaderOffset + static_cast<std::uint64_t>(i) * phSize;
            if (off > head.size || phSize > head.size - off) break;
            const auto o = static_cast<std::size_t>(off);
            if (head.u32(o, le) != 3) continue;  // PT_INTERP
            const std::uint64_t pOffset = head.u64(o + 8, le);
            const std::uint64_t pFilesz = head.u64(o + 32, le);
            if (rangeFits(pOffset, pFilesz, fileSize) &&
                pOffset < head.size) {
                const std::size_t avail = static_cast<std::size_t>(
                    std::min<std::uint64_t>(pFilesz, head.size - pOffset));
                const std::size_t len = std::min<std::size_t>(avail, 128);
                std::size_t end = 0;
                while (end < len && head.data[pOffset + end] != 0) ++end;
                elf.interpreter = sanitise(
                    std::string_view(
                        reinterpret_cast<const char*>(head.data + pOffset),
                        end),
                    128);
            }
            break;
        }
    } else {
        elf.entryPoint = head.u32(24, le);
        elf.programHeaderOffset = head.u32(28, le);
        elf.sectionHeaderOffset = head.u32(32, le);
        const int phEntSize = head.u16(42, le);
        elf.programHeaderCount = head.u16(44, le);
        const int shEntSize = head.u16(46, le);
        elf.sectionHeaderCount = head.u16(48, le);
        if (elf.programHeaderCount > 0 &&
            !tableFits(elf.programHeaderOffset, elf.programHeaderCount,
                       phEntSize == 0 ? 32 : phEntSize, fileSize)) {
            addFinding(r, "elf_bad_offsets", "HIGH",
                       "program header table outside file", 90, 20);
        }
        if (elf.sectionHeaderCount > 0 &&
            !tableFits(elf.sectionHeaderOffset, elf.sectionHeaderCount,
                       shEntSize == 0 ? 40 : shEntSize, fileSize)) {
            addFinding(r, "elf_bad_offsets", "HIGH",
                       "section header table outside file", 90, 20);
        }
        const std::uint64_t phSize = phEntSize == 0 ? 32 : phEntSize;
        for (int i = 0; i < elf.programHeaderCount && i < 128; ++i) {
            const std::uint64_t off =
                elf.programHeaderOffset + static_cast<std::uint64_t>(i) * phSize;
            if (off > head.size || phSize > head.size - off) break;
            const auto o = static_cast<std::size_t>(off);
            if (head.u32(o, le) != 3) continue;  // PT_INTERP
            const std::uint64_t pOffset = head.u32(o + 4, le);
            const std::uint64_t pFilesz = head.u32(o + 16, le);
            if (rangeFits(pOffset, pFilesz, fileSize) &&
                pOffset < head.size) {
                const std::size_t avail = static_cast<std::size_t>(
                    std::min<std::uint64_t>(pFilesz, head.size - pOffset));
                const std::size_t len = std::min<std::size_t>(avail, 128);
                std::size_t end = 0;
                while (end < len && head.data[pOffset + end] != 0) ++end;
                elf.interpreter = sanitise(
                    std::string_view(
                        reinterpret_cast<const char*>(head.data + pOffset),
                        end),
                    128);
            }
            break;
        }
    }
    elf.stripped = elf.sectionHeaderCount == 0;
    if (elf.stripped && elf.type != 1) {  // not relocatable
        addFinding(r, "elf_no_section_headers", "INFO",
                   "no section headers (stripped or packed)", 80, 0);
    }
    if (elf.type == 2 || elf.type == 3) {
        addFinding(r, "elf_executable", "INFO",
                   elf.type == 2 ? "ELF executable" : "ELF shared object/executable",
                   95, 0);
    }
}

// ---- PE ------------------------------------------------------------------
void parsePe(const Reader& head, std::uint64_t fileSize, Result& r) {
    PeInfo& pe = r.pe;
    pe.present = true;
    if (head.size < 0x40) {
        addFinding(r, "pe_truncated", "MEDIUM", "MZ header truncated", 90, 10);
        return;
    }
    const std::uint32_t peOffset = head.u32(0x3c, true);
    if (!rangeFits(peOffset, 24, fileSize)) {
        addFinding(r, "pe_bad_offset", "MEDIUM",
                   "PE header offset outside file", 90, 10);
        return;
    }
    if (peOffset + 24 > head.size) {
        addFinding(r, "pe_header_beyond_window", "INFO",
                   "PE header beyond inspected window", 70, 0);
        return;
    }
    const auto o = static_cast<std::size_t>(peOffset);
    if (!head.startsWith(o, "PE\0\0"sv)) {
        addFinding(r, "pe_signature_missing", "MEDIUM",
                   "MZ file without PE signature", 90, 10);
        return;
    }
    pe.peSignatureFound = true;
    r.confidence = 98;
    pe.machine = head.u16(o + 4, true);
    pe.sectionCount = head.u16(o + 6, true);
    const int characteristics = head.u16(o + 22, true);
    pe.isDll = (characteristics & 0x2000) != 0;
    if (pe.sectionCount == 0 || pe.sectionCount > 96) {
        addFinding(r, "pe_unusual_sections", "LOW",
                   "section count " + std::to_string(pe.sectionCount), 85, 5);
    }
    addFinding(r, "pe_executable", "INFO",
               pe.isDll ? "Windows DLL" : "Windows executable", 95, 0);
}

// ---- ZIP -----------------------------------------------------------------
void parseZip(const Reader& head, const Reader& tail,
              std::uint64_t fileSize, Result& r) {
    ZipInfo& zip = r.zip;
    zip.present = true;
    zip.looksLikeApk = head.contains("AndroidManifest.xml");
    zip.looksLikeJar = head.contains("META-INF/MANIFEST.MF");
    if (zip.looksLikeApk) {
        r.detectedType = "apk";
        r.confidence = 90;
    } else if (zip.looksLikeJar) {
        r.detectedType = "jar";
        r.confidence = 85;
    }
    // End of central directory: search the tail window, else the head
    // window (small file fully inside head). Bounded scan, no unzip.
    const Reader& window = tail.size > 0 ? tail : head;
    if (window.size < 22) {
        addFinding(r, "zip_eocd_missing", "MEDIUM",
                   "ZIP too small for end-of-directory record", 90, 10);
        return;
    }
    std::size_t found = SIZE_MAX;
    for (std::size_t i = window.size - 22 + 1; i-- > 0;) {
        if (window.u32(i, true) == 0x06054b50u) {  // PK\x05\x06
            const std::uint16_t comment = window.u16(i + 20, true);
            if (i + 22 + comment == window.size ||
                (tail.size == 0 && i + 22 + comment <= window.size)) {
                found = i;
                break;
            }
        }
    }
    if (found == SIZE_MAX) {
        addFinding(r, "zip_eocd_missing", "MEDIUM",
                   "ZIP end-of-directory record not found in tail", 85, 10);
        return;
    }
    zip.eocdFound = true;
    zip.entryCount = window.u16(found + 10, true);
    const std::uint32_t cdSize = window.u32(found + 12, true);
    const std::uint32_t cdOffset = window.u32(found + 16, true);
    zip.commentLength = window.u16(found + 20, true);
    if (zip.entryCount == 0xffff || cdSize == 0xffffffffu ||
        cdOffset == 0xffffffffu) {
        addFinding(r, "zip64", "INFO", "ZIP64 archive", 90, 0);
    } else if (!rangeFits(cdOffset, cdSize, fileSize)) {
        addFinding(r, "zip_bad_central_directory", "HIGH",
                   "central directory outside file bounds", 90, 20);
    }
    if (zip.entryCount > 100000) {
        addFinding(r, "zip_many_entries", "LOW",
                   std::to_string(zip.entryCount) + " entries", 90, 5);
    }
}

std::string jsonEscape(std::string_view text) {
    std::string out;
    out.reserve(text.size() + 8);
    for (char c : text) {
        const auto u = static_cast<unsigned char>(c);
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (u < 0x20 || u >= 0x7f) {
                    static constexpr char kHex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(kHex[u >> 4]);
                    out.push_back(kHex[u & 0x0f]);
                } else {
                    out.push_back(c);
                }
        }
    }
    return out;
}

}  // namespace

Result inspect(const std::uint8_t* headData, std::size_t headLen,
               const std::uint8_t* tailData, std::size_t tailLen,
               std::uint64_t fileSize, std::string_view extension) {
    Result r;
    // Defensive clamps: callers promise bounded windows, enforce anyway.
    headLen = std::min(headLen, kMaxHeadBytes);
    tailLen = std::min(tailLen, kMaxTailBytes);
    if (headData == nullptr) headLen = 0;
    if (tailData == nullptr) tailLen = 0;
    const Reader head{headData, headLen};
    const Reader tail{tailData, tailLen};

    r.signatureHex = hexBytes(headData, std::min<std::size_t>(headLen, 16));

    if (fileSize == 0 || headLen == 0) {
        r.detectedType = "empty";
        r.confidence = 100;
        addFinding(r, "empty_file", "LOW", "0 bytes", 100, 5);
        return r;
    }

    for (const auto& sig : kSignatures) {
        if (head.startsWith(sig.offset, sig.magic)) {
            r.detectedType = sig.type;
            r.confidence = sig.confidence;
            break;
        }
    }
    // RIFF refinement: bytes 8..12 name the form.
    if (r.detectedType == "riff" && head.size >= 12) {
        if (head.startsWith(8, "WAVE")) r.detectedType = "wav";
        else if (head.startsWith(8, "WEBP")) r.detectedType = "webp";
        else if (head.startsWith(8, "AVI ")) r.detectedType = "avi";
        r.confidence = 95;
    }
    // MP3 frame sync without ID3.
    if (r.detectedType == "unknown" && head.size >= 2 &&
        head.u8(0) == 0xff && (head.u8(1) & 0xe0) == 0xe0 &&
        (head.u8(1) & 0x06) != 0) {
        r.detectedType = "mp3";
        r.confidence = 70;
    }
    if (r.detectedType == "unknown" && looksLikeText(head)) {
        r.detectedType = "text";
        r.confidence = 80;
    }

    if (r.detectedType == "elf") parseElf(head, fileSize, r);
    if (r.detectedType == "pe") parsePe(head, fileSize, r);
    if (r.detectedType == "zip") parseZip(head, tail, fileSize, r);
    if (r.detectedType == "dex" && head.size >= 36) {
        const std::uint32_t declared = head.u32(32, true);
        if (declared != 0 && declared != fileSize) {
            addFinding(r, "dex_size_mismatch", "MEDIUM",
                       "DEX header size " + std::to_string(declared) +
                           " != file size " + std::to_string(fileSize),
                       90, 10);
        }
        addFinding(r, "dex_executable", "INFO", "Android DEX bytecode", 95, 0);
    }
    if (r.detectedType == "script") {
        std::size_t end = 0;
        while (end < head.size && end < 128 && head.data[end] != '\n') ++end;
        addFinding(r, "script_shebang", "INFO",
                   sanitise(std::string_view(
                                reinterpret_cast<const char*>(head.data), end),
                            128),
                   90, 0);
    }

    // Extension mismatch. A mismatch alone never proves malware; it is
    // a reason to ask where the file came from before opening it.
    std::string ext;
    for (char c : extension) {
        if (ext.size() >= 16) break;
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) ext.push_back(c);
    }
    const std::string_view expected = expectedTypeForExtension(ext);
    if (!expected.empty() && r.detectedType != "unknown" &&
        expected != r.detectedType) {
        const bool apkZip = (expected == "apk" || expected == "jar") &&
                            r.detectedType == "zip";
        const bool zipFamily = isArchiveType(expected) &&
                               isArchiveType(r.detectedType);
        if (!apkZip && !zipFamily) {
            const std::string evidence =
                "extension ." + ext + " but signature is " + r.detectedType;
            if (isExecutableType(r.detectedType)) {
                addFinding(r, "type_mismatch_executable", "HIGH", evidence,
                           95, 30);
            } else if (isImageType(expected) && isImageType(r.detectedType)) {
                addFinding(r, "type_mismatch", "LOW", evidence, 90, 5);
            } else {
                addFinding(r, "type_mismatch", "MEDIUM", evidence, 90, 15);
            }
        }
    }
    if (r.detectedType == "unknown") {
        addFinding(r, "unknown_signature", "INFO",
                   "no known file signature in header", 70, 0);
    }
    return r;
}

std::string toJson(const Result& r) {
    std::string out = "{\"engine\":\"cpp\",\"engineVersion\":";
    out += std::to_string(kEngineVersion);
    out += ",\"detectedType\":\"" + jsonEscape(r.detectedType) + "\"";
    out += ",\"signatureHex\":\"" + r.signatureHex + "\"";
    out += ",\"confidence\":" + std::to_string(r.confidence);
    out += ",\"elf\":";
    if (!r.elf.present) {
        out += "null";
    } else {
        out += "{\"bits\":" + std::to_string(r.elf.bits);
        out += ",\"littleEndian\":";
        out += r.elf.littleEndian ? "true" : "false";
        out += ",\"osAbi\":" + std::to_string(r.elf.osAbi);
        out += ",\"type\":" + std::to_string(r.elf.type);
        out += ",\"machine\":" + std::to_string(r.elf.machine);
        out += ",\"entryPoint\":" + std::to_string(r.elf.entryPoint);
        out += ",\"programHeaders\":" +
               std::to_string(r.elf.programHeaderCount);
        out += ",\"sectionHeaders\":" +
               std::to_string(r.elf.sectionHeaderCount);
        out += ",\"stripped\":";
        out += r.elf.stripped ? "true" : "false";
        out += ",\"interpreter\":\"" + jsonEscape(r.elf.interpreter) + "\"}";
    }
    out += ",\"zip\":";
    if (!r.zip.present) {
        out += "null";
    } else {
        out += "{\"eocdFound\":";
        out += r.zip.eocdFound ? "true" : "false";
        out += ",\"entryCount\":" + std::to_string(r.zip.entryCount);
        out += ",\"commentLength\":" + std::to_string(r.zip.commentLength);
        out += ",\"looksLikeApk\":";
        out += r.zip.looksLikeApk ? "true" : "false";
        out += ",\"looksLikeJar\":";
        out += r.zip.looksLikeJar ? "true" : "false";
        out += "}";
    }
    out += ",\"pe\":";
    if (!r.pe.present) {
        out += "null";
    } else {
        out += "{\"peSignatureFound\":";
        out += r.pe.peSignatureFound ? "true" : "false";
        out += ",\"machine\":" + std::to_string(r.pe.machine);
        out += ",\"sectionCount\":" + std::to_string(r.pe.sectionCount);
        out += ",\"isDll\":";
        out += r.pe.isDll ? "true" : "false";
        out += "}";
    }
    out += ",\"findings\":[";
    bool first = true;
    for (const auto& f : r.findings) {
        if (!first) out += ",";
        first = false;
        out += "{\"code\":\"" + jsonEscape(f.code) + "\"";
        out += ",\"severity\":\"" + jsonEscape(f.severity) + "\"";
        out += ",\"evidence\":\"" + jsonEscape(f.evidence) + "\"";
        out += ",\"confidence\":" + std::to_string(f.confidence);
        out += ",\"points\":" + std::to_string(f.points) + "}";
    }
    out += "]}";
    return out;
}

}  // namespace safephone::binary
