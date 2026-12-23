/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

import java.io.InputStream

/**
 * Bridge to the C++ binary inspection engine (cpp-engine/, C++17,
 * CMake/NDK, hand-written JNI). Division of work (Phase 05.5):
 * Rust = URL threat analysis, risk scoring, detection rules, hashing;
 * C++ = specialised binary parsing (file signatures, ELF/PE/DEX/ZIP
 * structure); Kotlin = Android APIs, UI, permissions, lifecycle.
 *
 * Input is bounded: at most a 256 KiB head window and a 64 KiB tail
 * window cross JNI, never the whole file. If the library cannot load
 * or its JSON cannot be parsed, binary inspection is reported as
 * unavailable and the rest of the file check (hashing) still runs;
 * there is deliberately no duplicate Kotlin parser.
 *
 * No LLM, model, API key or network access anywhere in this app.
 */
object BinaryEngine {

    const val EXPECTED_VERSION = 1
    const val MAX_HEAD_BYTES = 256 * 1024
    const val MAX_TAIL_BYTES = 64 * 1024

    @Volatile
    private var loadAttempted = false

    @Volatile
    var available: Boolean = false
        private set

    @Volatile
    var nativeVersion: Int = -1
        private set

    @Volatile
    var initMillis: Long = -1
        private set

    @Volatile
    var lastInspectMillis: Double = -1.0
        private set

    private external fun nativeVersion(): Int
    private external fun nativeInspect(
        head: ByteArray, tail: ByteArray, fileSize: Long, extension: String
    ): String?

    @Synchronized
    fun ensureLoaded(): Boolean {
        if (loadAttempted) return available
        loadAttempted = true
        val started = System.nanoTime()
        available = try {
            System.loadLibrary("safephone_binary")
            nativeVersion = nativeVersion()
            nativeVersion == EXPECTED_VERSION
        } catch (t: Throwable) {
            nativeVersion = -1
            false
        }
        initMillis = (System.nanoTime() - started) / 1_000_000
        return available
    }

    /**
     * Inspect bounded windows of a picked file. Returns null when the
     * C++ engine is unavailable or its result cannot be parsed; the
     * caller shows that honestly instead of inventing a result.
     * Call from a background dispatcher.
     */
    fun inspect(
        head: ByteArray, tail: ByteArray, fileSize: Long, extension: String
    ): BinaryInspection? {
        if (!ensureLoaded()) return null
        if (head.size > MAX_HEAD_BYTES || tail.size > MAX_TAIL_BYTES) return null
        val started = System.nanoTime()
        val json = try {
            nativeInspect(head, tail, fileSize, extension)
        } catch (t: Throwable) {
            null
        }
        lastInspectMillis = (System.nanoTime() - started) / 1_000_000.0
        return json?.let { BinaryInspectionParser.parse(it) }
    }
}

data class ElfMetadata(
    val bits: Int, val littleEndian: Boolean, val osAbi: Int,
    val type: Int, val machine: Int, val entryPoint: Long,
    val programHeaders: Int, val sectionHeaders: Int,
    val stripped: Boolean, val interpreter: String
)

data class ZipMetadata(
    val eocdFound: Boolean, val entryCount: Int, val commentLength: Int,
    val looksLikeApk: Boolean, val looksLikeJar: Boolean
)

data class PeMetadata(
    val peSignatureFound: Boolean, val machine: Int,
    val sectionCount: Int, val isDll: Boolean
)

data class BinaryFinding(
    val code: String, val severity: Severity, val evidence: String,
    val confidence: Int, val points: Int
)

data class BinaryInspection(
    val detectedType: String,
    val signatureHex: String,
    val confidence: Int,
    val elf: ElfMetadata?,
    val zip: ZipMetadata?,
    val pe: PeMetadata?,
    val findings: List<BinaryFinding>
)

/** Parser for the C++ engine's JSON; null on any malformed input. */
object BinaryInspectionParser {

    fun parse(json: String): BinaryInspection? {
        return try {
            val root = MiniJson(json).readValue() as? Map<*, *> ?: return null
            if (root["engine"] != "cpp") return null
            if ((root["engineVersion"] as? Number)?.toInt() !=
                BinaryEngine.EXPECTED_VERSION
            ) return null
            val detectedType = root["detectedType"] as? String ?: return null
            val signatureHex = root["signatureHex"] as? String ?: return null
            val confidence = (root["confidence"] as? Number)?.toInt()
                ?: return null
            val elf = (root["elf"] as? Map<*, *>)?.let { e ->
                ElfMetadata(
                    bits = (e["bits"] as? Number)?.toInt() ?: return null,
                    littleEndian = e["littleEndian"] as? Boolean ?: return null,
                    osAbi = (e["osAbi"] as? Number)?.toInt() ?: return null,
                    type = (e["type"] as? Number)?.toInt() ?: return null,
                    machine = (e["machine"] as? Number)?.toInt() ?: return null,
                    entryPoint = (e["entryPoint"] as? Number)?.toLong()
                        ?: return null,
                    programHeaders = (e["programHeaders"] as? Number)?.toInt()
                        ?: return null,
                    sectionHeaders = (e["sectionHeaders"] as? Number)?.toInt()
                        ?: return null,
                    stripped = e["stripped"] as? Boolean ?: return null,
                    interpreter = e["interpreter"] as? String ?: ""
                )
            }
            val zip = (root["zip"] as? Map<*, *>)?.let { z ->
                ZipMetadata(
                    eocdFound = z["eocdFound"] as? Boolean ?: return null,
                    entryCount = (z["entryCount"] as? Number)?.toInt()
                        ?: return null,
                    commentLength = (z["commentLength"] as? Number)?.toInt()
                        ?: return null,
                    looksLikeApk = z["looksLikeApk"] as? Boolean ?: return null,
                    looksLikeJar = z["looksLikeJar"] as? Boolean ?: return null
                )
            }
            val pe = (root["pe"] as? Map<*, *>)?.let { p ->
                PeMetadata(
                    peSignatureFound = p["peSignatureFound"] as? Boolean
                        ?: return null,
                    machine = (p["machine"] as? Number)?.toInt() ?: return null,
                    sectionCount = (p["sectionCount"] as? Number)?.toInt()
                        ?: return null,
                    isDll = p["isDll"] as? Boolean ?: return null
                )
            }
            val findings = (root["findings"] as? List<*>)?.map { item ->
                val obj = item as? Map<*, *> ?: return null
                BinaryFinding(
                    code = obj["code"] as? String ?: return null,
                    severity = when (obj["severity"] as? String) {
                        "INFO" -> Severity.INFO
                        "LOW" -> Severity.LOW
                        "MEDIUM" -> Severity.MEDIUM
                        "HIGH" -> Severity.HIGH
                        "CRITICAL" -> Severity.CRITICAL
                        else -> return null
                    },
                    evidence = obj["evidence"] as? String ?: "",
                    confidence = (obj["confidence"] as? Number)?.toInt()
                        ?: return null,
                    points = (obj["points"] as? Number)?.toInt() ?: return null
                )
            } ?: return null
            BinaryInspection(
                detectedType, signatureHex, confidence, elf, zip, pe, findings
            )
        } catch (e: Exception) {
            null
        }
    }
}

/** Bounded head/tail reading + name analysis (pure, unit-tested). */
object BinaryWindows {

    /** Read at most [BinaryEngine.MAX_HEAD_BYTES] from [input]. */
    fun readHead(input: InputStream): ByteArray =
        readBounded(input, BinaryEngine.MAX_HEAD_BYTES)

    /** Read at most [BinaryEngine.MAX_TAIL_BYTES] from [input], which the
     *  caller has already positioned near the end of the file. */
    fun readTail(input: InputStream): ByteArray =
        readBounded(input, BinaryEngine.MAX_TAIL_BYTES)

    private fun readBounded(input: InputStream, cap: Int): ByteArray {
        val buffer = ByteArray(cap)
        var total = 0
        while (total < cap) {
            val read = input.read(buffer, total, cap - total)
            if (read <= 0) break
            total += read
        }
        return buffer.copyOf(total)
    }

    /** Lowercase extension without the dot, "" when there is none. */
    fun extensionOf(displayName: String): String {
        val name = displayName.substringAfterLast('/').substringAfterLast('\\')
        val dot = name.lastIndexOf('.')
        if (dot <= 0 || dot == name.length - 1) return ""
        return name.substring(dot + 1).lowercase()
            .filter { it.isLetterOrDigit() }
            .take(16)
    }

    private val deceptiveInnerExtensions = setOf(
        "jpg", "jpeg", "png", "gif", "pdf", "doc", "docx", "mp3", "mp4",
        "txt", "zip"
    )
    private val executableExtensions = setOf(
        "apk", "exe", "dll", "dex", "sh", "so", "bin", "bat", "cmd",
        "scr", "msi", "jar"
    )

    /**
     * "photo.jpg.apk" style double extension: a harmless-looking inner
     * extension hiding an executable outer one. Returns the inner
     * extension when deceptive, else null.
     */
    fun deceptiveDoubleExtension(displayName: String): String? {
        val name = displayName.substringAfterLast('/').substringAfterLast('\\')
            .lowercase()
        val parts = name.split('.')
        if (parts.size < 3) return null
        val inner = parts[parts.size - 2]
        val outer = parts.last()
        return if (inner in deceptiveInnerExtensions &&
            outer in executableExtensions
        ) inner else null
    }
}

/** Convert C++ binary findings to the unified finding shape, BN/EN. */
object BinaryFindings {

    fun toSecurityFindings(
        inspection: BinaryInspection, displayName: String, bengali: Boolean
    ): List<SecurityFinding> {
        val findings = inspection.findings.map { f ->
            val (id, explanation, action) = describe(f.code, bengali)
            SecurityFinding(
                id = id, category = "binary_structure",
                severity = f.severity, evidence = f.evidence,
                confidence = f.confidence, explanation = explanation,
                recommendedAction = action,
                source = FindingSource.HEURISTIC, points = f.points
            )
        }.toMutableList()
        BinaryWindows.deceptiveDoubleExtension(displayName)?.let { inner ->
            findings += SecurityFinding(
                id = "BIN-010", category = "binary_structure",
                severity = Severity.HIGH,
                evidence = displayName.take(120),
                confidence = 90,
                explanation = if (bengali) {
                    "ফাইলের নামে দুটি extension আছে — ভিতরে .$inner দেখালেও আসল extension চালানো যায় এমন ধরনের। এমন নাম দিয়ে আসল ধরন লুকানো হয়।"
                } else {
                    "The file name has two extensions — it looks like .$inner but the real extension is an executable type. Names like this hide the true type."
                },
                recommendedAction = if (bengali) {
                    "উৎস নিশ্চিত না হলে ফাইলটি খুলবেন/ইনস্টল করবেন না।"
                } else {
                    "Do not open or install it unless the source is certain."
                },
                source = FindingSource.HEURISTIC, points = 25
            )
        }
        return findings
    }

    private fun describe(
        code: String, bengali: Boolean
    ): Triple<String, String, String> {
        fun t(bn: String, en: String) = if (bengali) bn else en
        val doNotOpen = t(
            "উৎস নিশ্চিত না হলে ফাইলটি খুলবেন/চালাবেন না।",
            "Do not open or run it unless the source is certain."
        )
        return when (code) {
            "type_mismatch_executable" -> Triple(
                "BIN-001",
                t("ফাইলের নাম/extension এক ধরনের, কিন্তু ভিতরের signature চালানো যায় এমন ফাইলের (ELF/PE/DEX/script)। শুধু এটাই malware প্রমাণ করে না, তবে নাম দিয়ে ধরন লুকানো হয়েছে।",
                  "The name/extension says one type, but the signature inside is an executable (ELF/PE/DEX/script). That alone does not prove malware, but the true type is hidden by the name."),
                doNotOpen
            )
            "type_mismatch" -> Triple(
                "BIN-002",
                t("ফাইলের extension আর ভিতরের signature মিলছে না।",
                  "The file extension and the signature inside do not match."),
                t("কে পাঠিয়েছে যাচাই করে তারপর খুলুন।",
                  "Verify who sent it before opening.")
            )
            "elf_truncated", "elf_bad_class", "elf_bad_endianness",
            "pe_truncated", "pe_bad_offset", "pe_signature_missing" -> Triple(
                "BIN-003",
                t("Executable ফাইলের header অসম্পূর্ণ বা অস্বাভাবিক — ফাইলটি ভাঙা বা বদলানো হতে পারে।",
                  "The executable header is incomplete or unusual — the file may be broken or altered."),
                doNotOpen
            )
            "elf_bad_offsets", "zip_bad_central_directory" -> Triple(
                "BIN-004",
                t("ফাইলের ভিতরের offset/size হিসাব ফাইলের আকারের বাইরে যাচ্ছে — গঠনটি অস্বাভাবিক।",
                  "Internal offsets/sizes point outside the file — the structure is abnormal."),
                doNotOpen
            )
            "zip_eocd_missing" -> Triple(
                "BIN-005",
                t("ZIP/APK ফাইলের শেষের directory record পাওয়া যায়নি — ফাইলটি অসম্পূর্ণ বা বদলানো হতে পারে।",
                  "The ZIP/APK end-of-directory record was not found — the file may be incomplete or altered."),
                t("বিশ্বস্ত উৎস থেকে আবার নামান।",
                  "Download it again from a trusted source.")
            )
            "dex_size_mismatch" -> Triple(
                "BIN-006",
                t("DEX header-এ লেখা আকার আসল ফাইলের আকারের সাথে মিলছে না।",
                  "The size written in the DEX header does not match the actual file size."),
                doNotOpen
            )
            "elf_no_section_headers" -> Triple(
                "BIN-007",
                t("ELF ফাইলে section header নেই (stripped/packed হতে পারে)। অনেক বৈধ ফাইলেও এমন থাকে।",
                  "The ELF file has no section headers (stripped or packed). Many legitimate files look like this too."),
                t("শুধু এ কারণে ভয় পাওয়ার দরকার নেই; উৎস যাচাই করুন।",
                  "No need to worry for this alone; verify the source.")
            )
            "elf_executable", "pe_executable", "dex_executable",
            "script_shebang" -> Triple(
                "BIN-008",
                t("এটি চালানো যায় এমন ধরনের ফাইল।",
                  "This is an executable type of file."),
                t("শুধু বিশ্বস্ত উৎসের ফাইলই চালান/ইনস্টল করুন।",
                  "Only run or install files from trusted sources.")
            )
            "zip_many_entries", "pe_unusual_sections", "zip64",
            "pe_header_beyond_window" -> Triple(
                "BIN-009",
                t("ফাইলের গঠনে অস্বাভাবিক কিছু আছে, বিস্তারিত প্রমাণে দেখুন।",
                  "Something unusual in the file structure; see the evidence."),
                t("উৎস যাচাই করুন।", "Verify the source.")
            )
            "empty_file" -> Triple(
                "BIN-011",
                t("ফাইলটি খালি।", "The file is empty."),
                t("সঠিক ফাইল বেছে নিয়েছেন কিনা দেখুন।",
                  "Check that you picked the right file.")
            )
            else -> Triple(
                "BIN-000",
                t("ফাইলের গঠন সম্পর্কে তথ্য।",
                  "Information about the file structure."),
                t("উৎস যাচাই করুন।", "Verify the source.")
            )
        }
    }
}
