/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

import java.io.InputStream
import java.security.MessageDigest

/**
 * File-integrity checking (Phase 4). The user picks a file with the
 * Android document picker (SAF), so no storage permission is needed.
 * The file is streamed in 256 KiB chunks through the Rust hasher (or
 * the Kotlin MessageDigest fallback) and never loaded whole into RAM.
 *
 * An unknown hash is never treated as malware. Findings are produced
 * only for: mismatch/match against a hash the user supplied, an exact
 * match in the local threat hash list, an empty file, or a size that
 * disagrees with what the picker reported.
 */

data class PickedFileMeta(
    val displayName: String,
    val sizeBytes: Long?,
    val mimeType: String?,
    val lastModifiedMillis: Long?
)

data class FileHashOutcome(
    val sha256Hex: String,
    val bytesHashed: Long,
    val usedNativeEngine: Boolean,
    val findings: List<SecurityFinding>
)

enum class HashComparison { MATCH, MISMATCH, EXPECTED_MALFORMED, NO_EXPECTED }

object FileIntegrity {

    const val CHUNK_BYTES = 256 * 1024

    fun compareExpected(computedHex: String, expected: String?): HashComparison {
        val trimmed = expected?.trim().orEmpty()
        if (trimmed.isEmpty()) return HashComparison.NO_EXPECTED
        if (!ThreatIntel.isSha256Hex(trimmed)) return HashComparison.EXPECTED_MALFORMED
        return if (computedHex.equals(trimmed, ignoreCase = true)) {
            HashComparison.MATCH
        } else {
            HashComparison.MISMATCH
        }
    }

    /** Kotlin streaming fallback hasher (constant memory). */
    fun hashStreamKotlin(
        input: InputStream,
        isCancelled: () -> Boolean,
        onProgress: (Long) -> Unit
    ): Pair<String, Long>? {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(CHUNK_BYTES)
        var total = 0L
        while (true) {
            if (isCancelled()) return null
            val read = input.read(buffer)
            if (read <= 0) break
            digest.update(buffer, 0, read)
            total += read
            onProgress(total)
        }
        val hex = digest.digest().joinToString("") { "%02x".format(it) }
        return hex to total
    }

    /**
     * Hash [input] preferring the Rust streaming hasher. The stream is
     * consumed exactly once; when the native path is unavailable the
     * Kotlin path reads the same stream, so callers must pass a fresh
     * stream and accept either engine. Read errors propagate to the
     * caller, which reports them honestly instead of inventing a hash.
     */
    fun hashStream(
        input: InputStream,
        isCancelled: () -> Boolean,
        onProgress: (Long) -> Unit
    ): Pair<String, Long>? {
        var nativeTotal = 0L
        val nativeHex = NativeEngine.hashStream(
            readChunk = { buffer -> input.read(buffer) },
            isCancelled = isCancelled,
            onProgress = { total ->
                nativeTotal = total
                onProgress(total)
            }
        )
        if (nativeHex != null) return nativeHex to nativeTotal
        if (isCancelled()) return null
        if (nativeTotal > 0) {
            // Native engine failed mid-stream; the stream is partly
            // consumed, so a Kotlin re-read would hash the wrong bytes.
            // Report failure instead of a wrong digest.
            throw IllegalStateException("native_hash_failed_mid_stream")
        }
        return hashStreamKotlin(input, isCancelled, onProgress)
    }

    /** Build the structured findings for one hashed file. */
    fun findingsFor(
        meta: PickedFileMeta,
        sha256Hex: String,
        bytesHashed: Long,
        expectedHash: String?,
        threatHashes: Set<String>,
        bengali: Boolean
    ): List<SecurityFinding> {
        fun t(bn: String, en: String) = if (bengali) bn else en
        val findings = mutableListOf<SecurityFinding>()

        if (bytesHashed == 0L) {
            findings += SecurityFinding(
                id = "FILE-001", category = "file_integrity",
                severity = Severity.LOW, evidence = meta.displayName,
                confidence = 100,
                explanation = t("ফাইলটি খালি (0 byte)।", "The file is empty (0 bytes)."),
                recommendedAction = t(
                    "সঠিক ফাইল বেছে নিয়েছেন কিনা যাচাই করুন।",
                    "Check that you picked the right file."
                ),
                source = FindingSource.DEVICE, points = 5
            )
        }
        if (meta.sizeBytes != null && meta.sizeBytes != bytesHashed) {
            findings += SecurityFinding(
                id = "FILE-002", category = "file_integrity",
                severity = Severity.INFO,
                evidence = "${meta.sizeBytes} != $bytesHashed",
                confidence = 90,
                explanation = t(
                    "ফাইলের ঘোষিত আকার আর পড়া আকার মিলছে না; পড়ার সময় ফাইল বদলে থাকতে পারে।",
                    "Reported size and bytes read disagree; the file may have changed while reading."
                ),
                recommendedAction = t(
                    "আবার পরীক্ষা করুন।", "Run the check again."
                ),
                source = FindingSource.DEVICE, points = 0
            )
        }
        when (compareExpected(sha256Hex, expectedHash)) {
            HashComparison.MATCH -> findings += SecurityFinding(
                id = "FILE-003", category = "file_integrity",
                severity = Severity.INFO, evidence = sha256Hex,
                confidence = 100,
                explanation = t(
                    "SHA-256 প্রত্যাশিত হ্যাশের সাথে হুবহু মিলেছে।",
                    "SHA-256 exactly matches the expected hash."
                ),
                recommendedAction = t(
                    "ফাইলটি প্রত্যাশিত সংস্করণের সাথে মিলে গেছে।",
                    "The file matches the expected version."
                ),
                source = FindingSource.DEVICE, points = 0
            )
            HashComparison.MISMATCH -> findings += SecurityFinding(
                id = "FILE-004", category = "file_integrity",
                severity = Severity.HIGH, evidence = sha256Hex,
                confidence = 100,
                explanation = t(
                    "SHA-256 প্রত্যাশিত হ্যাশের সাথে মিলছে না; ফাইলটি বদলানো বা অন্য সংস্করণ হতে পারে।",
                    "SHA-256 does not match the expected hash; the file may be altered or a different version."
                ),
                recommendedAction = t(
                    "বিশ্বস্ত উৎস থেকে আবার নামান, এটি চালাবেন না।",
                    "Download it again from a trusted source; do not run this copy."
                ),
                source = FindingSource.DEVICE, points = 30
            )
            HashComparison.EXPECTED_MALFORMED -> findings += SecurityFinding(
                id = "FILE-005", category = "file_integrity",
                severity = Severity.LOW, evidence = expectedHash.orEmpty().take(80),
                confidence = 100,
                explanation = t(
                    "প্রত্যাশিত হ্যাশটি সঠিক SHA-256 আকারে নেই (64টি hex অক্ষর লাগবে)।",
                    "The expected hash is not a valid SHA-256 value (64 hex characters needed)."
                ),
                recommendedAction = t(
                    "হ্যাশটি ঠিকমতো কপি করে আবার বসান।",
                    "Copy the hash again and paste it carefully."
                ),
                source = FindingSource.DEVICE, points = 5
            )
            HashComparison.NO_EXPECTED -> Unit
        }
        if (sha256Hex.lowercase() in threatHashes) {
            findings += SecurityFinding(
                id = "FILE-006", category = "threat_intel",
                severity = Severity.CRITICAL, evidence = sha256Hex,
                confidence = 95,
                explanation = t(
                    "এই ফাইলের হ্যাশ আপনার আমদানি করা স্থানীয় threat তালিকায় আছে।",
                    "This file's hash is in your imported local threat list."
                ),
                recommendedAction = t(
                    "ফাইলটি খুলবেন/চালাবেন না, মুছে ফেলুন।",
                    "Do not open or run this file; delete it."
                ),
                source = FindingSource.THREAT_INTEL, points = 60
            )
        }
        return findings
    }
}
