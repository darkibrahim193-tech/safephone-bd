/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

/**
 * Bridge to the Rust native security engine (rust-engine/, std-only,
 * hand-written JNI). Kotlin keeps lifecycle, installed-app metadata,
 * permission inspection, UI and system-configuration checks; Rust does
 * the computational URL/domain analysis and returns structured JSON.
 *
 * Failure policy: if the library cannot load, the version handshake does
 * not match, the native call returns null, or its JSON cannot be parsed,
 * analysis transparently falls back to the Kotlin [ScamChecker]. The UI
 * always shows which engine produced a verdict.
 *
 * There is no LLM, model, API key or network access anywhere in this app.
 */
object NativeEngine {

    /** ABI version this Kotlin build expects from the Rust engine. */
    const val EXPECTED_VERSION = 2

    @Volatile
    private var loadAttempted = false

    @Volatile
    var available: Boolean = false
        private set

    @Volatile
    var nativeVersion: Int = -1
        private set

    /** Wall-clock time of the first load + handshake, for the About screen. */
    @Volatile
    var initMillis: Long = -1
        private set

    /** Duration of the most recent native analysis, milliseconds. */
    @Volatile
    var lastAnalysisMillis: Double = -1.0
        private set

    /** True when the most recent verdict came from Rust, false on fallback. */
    @Volatile
    var lastUsedNative: Boolean? = null
        private set

    // JNI exports implemented in rust-engine/src/lib.rs.
    private external fun nativeVersion(): Int
    private external fun nativeAnalyze(input: String): String?
    private external fun nativeAnalyzeWithLists(
        input: String, userAllow: String, userBlock: String, threatBlock: String
    ): String?
    private external fun nativeSha256(input: String): String?
    private external fun nativeAnalyzeSchema(input: String): String?
    private external fun nativeSha512(input: String): String?
    private external fun nativeHashInit(): Long
    private external fun nativeHashUpdate(handle: Long, chunk: ByteArray, length: Int): Boolean
    private external fun nativeHashFinal(handle: Long): String?
    private external fun nativeHashFree(handle: Long)

    /** Load the library once and run the version handshake. */
    @Synchronized
    fun ensureLoaded(): Boolean {
        if (loadAttempted) return available
        loadAttempted = true
        val started = System.nanoTime()
        available = try {
            System.loadLibrary("safephone_engine")
            nativeVersion = nativeVersion()
            nativeVersion == EXPECTED_VERSION
        } catch (t: Throwable) {
            // UnsatisfiedLinkError on an unsupported ABI, SecurityException,
            // or a handshake mismatch: all mean "use the Kotlin engine".
            nativeVersion = -1
            false
        }
        initMillis = (System.nanoTime() - started) / 1_000_000
        return available
    }

    private fun nativeJsonOrNull(text: String, lists: DomainLists): String? {
        if (!ensureLoaded()) return null
        val started = System.nanoTime()
        val json = try {
            if (lists.isEmpty()) nativeAnalyze(text)
            else {
                // Phase 6: an imported threat list can hold 50,000
                // domains; joining it into a ~1 MB string on every
                // link check is wasted work. Cache the joined form,
                // keyed by set identity (the ViewModel reuses the same
                // set instances until the user changes a list).
                val joined = ListJoinCache.joined(lists)
                nativeAnalyzeWithLists(text, joined.first, joined.second, joined.third)
            }
        } catch (t: Throwable) {
            null
        }
        lastAnalysisMillis = (System.nanoTime() - started) / 1_000_000.0
        return json
    }

    /**
     * Analyse [text], preferring the Rust engine and falling back to the
     * Kotlin engine on any native failure. Call from a background
     * dispatcher; never blocks the main thread in UI code.
     */
    fun analyze(text: String, lists: DomainLists = DomainLists()): Verdict {
        val (verdict, usedNative) = resolveVerdict(nativeJsonOrNull(text, lists), text, lists)
        lastUsedNative = usedNative
        return verdict
    }

    /**
     * Streaming SHA-256 through the Rust engine. Returns null when the
     * native engine is unavailable or fails, so the caller can use the
     * Kotlin MessageDigest fallback. [readChunk] fills the supplied
     * buffer and returns bytes read (0/-1 at end); [onProgress] receives
     * total bytes hashed so far. Cancellation is the caller's job: stop
     * feeding chunks and the handle is freed here.
     */
    fun hashStream(
        readChunk: (ByteArray) -> Int,
        isCancelled: () -> Boolean,
        onProgress: (Long) -> Unit
    ): String? {
        if (!ensureLoaded()) return null
        val handle = try { nativeHashInit() } catch (t: Throwable) { -1L }
        if (handle < 0) return null
        val buffer = ByteArray(256 * 1024)
        var total = 0L
        try {
            while (true) {
                if (isCancelled()) {
                    runCatching { nativeHashFree(handle) }
                    return null
                }
                val read = readChunk(buffer)
                if (read <= 0) break
                val ok = try {
                    nativeHashUpdate(handle, buffer, read)
                } catch (t: Throwable) {
                    false
                }
                if (!ok) {
                    runCatching { nativeHashFree(handle) }
                    return null
                }
                total += read
                onProgress(total)
            }
            return try { nativeHashFinal(handle) } catch (t: Throwable) { null }
        } catch (t: Throwable) {
            runCatching { nativeHashFree(handle) }
            throw t
        }
    }

    /** SHA-256 hex via the native engine, or null when unavailable. */
    fun sha256(text: String): String? {
        if (!ensureLoaded()) return null
        return try {
            nativeSha256(text)
        } catch (t: Throwable) {
            null
        }
    }

    /** SHA-512 hex via the native engine (Phase 09), or null. */
    fun sha512(text: String): String? {
        if (!ensureLoaded()) return null
        return try {
            nativeSha512(text)
        } catch (t: Throwable) {
            null
        }
    }

    /**
     * Shared-schema JSON verdict (schema/result.schema.json v1.0.0,
     * Phase 09) — the same format the web app consumes — or null when
     * the native engine is unavailable.
     */
    fun analyzeSchemaJson(text: String): String? {
        if (!ensureLoaded()) return null
        return try {
            nativeAnalyzeSchema(text)
        } catch (t: Throwable) {
            null
        }
    }

    /**
     * Pure fallback decision, unit-tested without a device: a native JSON
     * verdict is used only when it parses cleanly and carries the expected
     * engine version; anything else falls back to [ScamChecker].
     */
    internal fun resolveVerdict(
        nativeJson: String?,
        text: String,
        lists: DomainLists = DomainLists()
    ): Pair<Verdict, Boolean> {
        val parsed = nativeJson?.let { NativeVerdictParser.parse(it) }
        return if (parsed != null) {
            parsed to true
        } else {
            ScamChecker.check(text, lists) to false
        }
    }
}

/**
 * Minimal JSON parser for the native engine's verdict format. Written
 * in-tree (instead of org.json) so the exact parsing path is unit-testable
 * on the JVM. Returns null on any malformed input; never throws.
 */
object NativeVerdictParser {

    fun parse(json: String): Verdict? {
        return try {
            val root = MiniJson(json).readValue() as? Map<*, *> ?: return null
            if (root["engine"] != "rust") return null
            if ((root["engineVersion"] as? Number)?.toInt() != NativeEngine.EXPECTED_VERSION) {
                return null
            }
            val score = (root["score"] as? Number)?.toInt() ?: return null
            val levelCode = when (root["levelCode"] as? String) {
                "HIGH" -> RiskLevel.HIGH
                "MEDIUM" -> RiskLevel.MEDIUM
                "LOW" -> RiskLevel.LOW
                else -> return null
            }
            val classification = when (root["classification"] as? String) {
                "CONFIRMED_RISK_SIGNS" -> Classification.CONFIRMED_RISK_SIGNS
                "PROBABLY_DANGEROUS" -> Classification.PROBABLY_DANGEROUS
                "SUSPICIOUS" -> Classification.SUSPICIOUS
                "FEW_SIGNS" -> Classification.FEW_SIGNS
                else -> return null
            }
            val hosts = (root["hosts"] as? List<*>)?.map { it as? String ?: return null }
                ?: return null
            val canonicalUrls = (root["canonicalUrls"] as? List<*>)
                ?.map { it as? String ?: return null } ?: emptyList()
            val findings = (root["findings"] as? List<*>)?.map { item ->
                val obj = item as? Map<*, *> ?: return null
                val code = obj["code"] as? String ?: return null
                val points = (obj["points"] as? Number)?.toInt() ?: return null
                val certainty = when (obj["certainty"] as? String) {
                    "DETECTED" -> Certainty.DETECTED
                    "SUSPECTED" -> Certainty.SUSPECTED
                    else -> return null
                }
                val detail = obj["detail"] as? String ?: ""
                Finding(code, points, certainty, detail)
            } ?: return null

            // Bengali level/reasons kept for API compatibility with v1.0.0.
            val levelBn = when (levelCode) {
                RiskLevel.HIGH -> "বেশি ঝুঁকি"
                RiskLevel.MEDIUM -> "সতর্ক থাকুন"
                RiskLevel.LOW -> if (score == 0) "পরিচিত ঝুঁকির লক্ষণ কম" else "কিছু সতর্ক লক্ষণ আছে"
            }
            Verdict(
                level = levelBn,
                reasons = findings.map { ScamChecker.message(it, bengali = true) },
                score = score,
                levelCode = levelCode,
                findings = findings,
                hosts = hosts,
                canonicalUrls = canonicalUrls,
                classification = classification
            )
        } catch (e: Exception) {
            null
        }
    }

}

/** Tiny recursive-descent JSON reader (objects, arrays, strings with
 *  escapes incl. \uXXXX surrogate pairs, numbers, true/false/null).
 *  Shared by the native-verdict parser and the threat-data importer so
 *  both paths are unit-testable on the JVM. Throws on malformed input;
 *  callers catch and treat it as invalid data. */
internal class MiniJson(private val text: String) {
        private var pos = 0

        fun readValue(): Any? {
            val value = value()
            skipWs()
            if (pos != text.length) throw IllegalArgumentException("trailing data")
            return value
        }

        private fun skipWs() {
            while (pos < text.length && text[pos].isWhitespace()) pos++
        }

        private fun peek(): Char {
            skipWs()
            if (pos >= text.length) throw IllegalArgumentException("unexpected end")
            return text[pos]
        }

        private fun value(): Any? = when (peek()) {
            '{' -> obj()
            '[' -> arr()
            '"' -> string()
            't' -> literal("true", true)
            'f' -> literal("false", false)
            'n' -> literal("null", null)
            else -> number()
        }

        private fun literal(word: String, result: Any?): Any? {
            if (!text.startsWith(word, pos)) throw IllegalArgumentException("bad literal")
            pos += word.length
            return result
        }

        private fun obj(): Map<String, Any?> {
            pos++ // {
            val map = LinkedHashMap<String, Any?>()
            if (peek() == '}') {
                pos++
                return map
            }
            while (true) {
                val key = string()
                if (peek() != ':') throw IllegalArgumentException("expected :")
                pos++
                map[key] = value()
                when (peek()) {
                    ',' -> pos++
                    '}' -> {
                        pos++
                        return map
                    }
                    else -> throw IllegalArgumentException("expected , or }")
                }
            }
        }

        private fun arr(): List<Any?> {
            pos++ // [
            val list = mutableListOf<Any?>()
            if (peek() == ']') {
                pos++
                return list
            }
            while (true) {
                list += value()
                when (peek()) {
                    ',' -> pos++
                    ']' -> {
                        pos++
                        return list
                    }
                    else -> throw IllegalArgumentException("expected , or ]")
                }
            }
        }

        private fun string(): String {
            if (peek() != '"') throw IllegalArgumentException("expected string")
            pos++
            val sb = StringBuilder()
            while (pos < text.length) {
                val c = text[pos++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (pos >= text.length) throw IllegalArgumentException("bad escape")
                        when (val e = text[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                val unit = hex4()
                                if (unit in 0xD800..0xDBFF &&
                                    pos + 1 < text.length &&
                                    text[pos] == '\\' && text[pos + 1] == 'u'
                                ) {
                                    pos += 2
                                    val low = hex4()
                                    sb.append(unit.toChar()).append(low.toChar())
                                } else {
                                    sb.append(unit.toChar())
                                }
                            }
                            else -> throw IllegalArgumentException("bad escape $e")
                        }
                    }
                    else -> sb.append(c)
                }
            }
            throw IllegalArgumentException("unterminated string")
        }

        private fun hex4(): Int {
            if (pos + 4 > text.length) throw IllegalArgumentException("bad \\u escape")
            val value = text.substring(pos, pos + 4).toIntOrNull(16)
                ?: throw IllegalArgumentException("bad \\u escape")
            pos += 4
            return value
        }

        private fun number(): Number {
            val start = pos
            if (pos < text.length && text[pos] == '-') pos++
            while (pos < text.length && text[pos].isDigit()) pos++
            var isDouble = false
            if (pos < text.length && text[pos] == '.') {
                isDouble = true
                pos++
                while (pos < text.length && text[pos].isDigit()) pos++
            }
            if (pos < text.length && (text[pos] == 'e' || text[pos] == 'E')) {
                isDouble = true
                pos++
                if (pos < text.length && (text[pos] == '+' || text[pos] == '-')) pos++
                while (pos < text.length && text[pos].isDigit()) pos++
            }
            val raw = text.substring(start, pos)
            if (raw.isEmpty() || raw == "-") throw IllegalArgumentException("bad number")
            return if (isDouble) raw.toDouble() else raw.toLong()
        }
    }

/**
 * Cache of newline-joined domain lists for the Rust JNI call, keyed by
 * set identity. Pure and unit-tested; thread-safe.
 */
object ListJoinCache {
    private var allowRef: Set<String>? = null
    private var blockRef: Set<String>? = null
    private var threatRef: Set<String>? = null
    private var cached: Triple<String, String, String> = Triple("", "", "")

    @Synchronized
    fun joined(lists: DomainLists): Triple<String, String, String> {
        if (lists.userAllow === allowRef &&
            lists.userBlock === blockRef &&
            lists.threatBlock === threatRef
        ) {
            return cached
        }
        cached = Triple(
            lists.userAllow.joinToString("\n"),
            lists.userBlock.joinToString("\n"),
            lists.threatBlock.joinToString("\n")
        )
        allowRef = lists.userAllow
        blockRef = lists.userBlock
        threatRef = lists.threatBlock
        return cached
    }
}
