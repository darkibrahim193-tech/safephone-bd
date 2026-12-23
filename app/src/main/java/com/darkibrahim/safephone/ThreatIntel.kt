/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

import android.content.Context
import java.io.File
import java.io.InputStream

/**
 * Local threat intelligence (Phase 4). Everything is on-device:
 * the built-in seed in [ScamChecker], domains the user typed in, and a
 * versioned threat-data file the user imports themselves through the
 * Android file picker. No network source, no paid API, no automatic
 * download of unverified databases.
 *
 * List policy (shown in the UI and docs), highest first:
 *   1. user blocklist   -> blocked, even if also user-allowlisted
 *   2. user allowlist   -> list matches suppressed (keyword and
 *                          brand-impersonation findings still apply)
 *   3. imported threat list / built-in blocklist seed -> blocked
 *   4. built-in allowlist -> weak domain-shape warnings suppressed
 */

/** Domain lists handed to one analysis run (registrable domains). */
data class DomainLists(
    val userAllow: Set<String> = emptySet(),
    val userBlock: Set<String> = emptySet(),
    val threatBlock: Set<String> = emptySet()
) {
    fun isEmpty(): Boolean =
        userAllow.isEmpty() && userBlock.isEmpty() && threatBlock.isEmpty()
}

/** Versioned threat data imported by the user. */
data class ThreatData(
    val schemaVersion: Int,
    val dataVersion: Long,
    val source: String,
    val updatedAt: String,
    val blockedDomains: Set<String>,
    val blockedHashes: Set<String>,
    val allowedDomains: Set<String> = emptySet()
) {
    companion object {
        /** Built-in seed state, reported honestly in the UI. */
        val BUILT_IN = ThreatData(
            schemaVersion = 1,
            dataVersion = 0,
            source = "built-in seed (example domains only)",
            updatedAt = "",
            blockedDomains = ScamChecker.blocklist,
            blockedHashes = emptySet()
        )
    }
}

sealed class ThreatImportResult {
    data class Ok(val data: ThreatData, val summary: String) : ThreatImportResult()
    data class Rejected(val reason: String) : ThreatImportResult()
}

object ThreatIntel {

    /**
     * Read at most [cap] bytes from [input] (Phase 6). Used before the
     * threat-import size check so a huge picked file is never loaded
     * whole into memory.
     */
    fun readBounded(input: InputStream, cap: Int): ByteArray {
        require(cap >= 0) { "cap must not be negative" }
        val buffer = ByteArray(cap)
        var total = 0
        while (total < cap) {
            val read = input.read(buffer, total, cap - total)
            if (read <= 0) break
            total += read
        }
        return buffer.copyOf(total)
    }

    const val SUPPORTED_SCHEMA = 1
    const val MAX_FILE_BYTES = 2 * 1024 * 1024
    const val MAX_ENTRIES = 50_000

    /** Normalise one user-typed/imported domain entry, or null. */
    fun normalizeDomain(raw: String): String? {
        var s = raw.trim().lowercase()
        if ("://" in s) s = s.substringAfter("://")
        if ('@' in s) s = s.substringAfterLast('@')
        s = s.substringBefore('/').substringBefore('?').substringBefore('#')
            .substringBefore(':').trim().removeSuffix(".")
        s = s.removePrefix("www.")
        if (s.isEmpty() || s.length > 253 || '.' !in s) return null
        val labels = s.split('.')
        if (labels.size < 2) return null
        if (labels.any { label ->
                label.isEmpty() || label.length > 63 ||
                    label.startsWith("-") || label.endsWith("-") ||
                    !label.all { it.isLetterOrDigit() && it.code < 128 || it == '-' }
            }
        ) return null
        if (labels.last().none { it.isLetter() }) return null
        return s
    }

    fun isSha256Hex(value: String): Boolean =
        value.length == 64 && value.all {
            it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F'
        }

    /**
     * Parse and validate a threat-data JSON document. Pure and
     * unit-tested: schema version, size/entry caps, every entry's
     * format and duplicates are checked; anything invalid rejects the
     * whole file so a bad import can never half-apply.
     *
     * Format (schema 1):
     * {
     *   "schemaVersion": 1,
     *   "dataVersion": 2026122201,
     *   "source": "who produced this list",
     *   "updatedAt": "2026-12-22",
     *   "blockedDomains": ["evil.example"],
     *   "blockedHashes": ["<64 hex chars>"],
     *   "allowedDomains": []
     * }
     */
    fun parseThreatData(json: String, current: ThreatData): ThreatImportResult {
        if (json.toByteArray(Charsets.UTF_8).size > MAX_FILE_BYTES) {
            return ThreatImportResult.Rejected("file_too_large")
        }
        val root = try {
            MiniJson(json).readValue() as? Map<*, *>
                ?: return ThreatImportResult.Rejected("not_an_object")
        } catch (e: Exception) {
            return ThreatImportResult.Rejected("invalid_json")
        }
        val schema = (root["schemaVersion"] as? Number)?.toInt()
            ?: return ThreatImportResult.Rejected("missing_schema_version")
        if (schema != SUPPORTED_SCHEMA) {
            return ThreatImportResult.Rejected("unsupported_schema_$schema")
        }
        val dataVersion = (root["dataVersion"] as? Number)?.toLong()
            ?: return ThreatImportResult.Rejected("missing_data_version")
        if (dataVersion <= current.dataVersion) {
            return ThreatImportResult.Rejected("not_newer_than_current")
        }
        val source = (root["source"] as? String)?.trim().orEmpty()
        if (source.isEmpty() || source.length > 120) {
            return ThreatImportResult.Rejected("missing_source")
        }
        val updatedAt = (root["updatedAt"] as? String)?.trim().orEmpty()
        if (updatedAt.length > 40) {
            return ThreatImportResult.Rejected("bad_updated_at")
        }

        fun domainList(key: String): Set<String>? {
            val raw = root[key] ?: return emptySet()
            val list = raw as? List<*> ?: return null
            if (list.size > MAX_ENTRIES) return null
            val out = LinkedHashSet<String>()
            for (item in list) {
                val text = item as? String ?: return null
                val domain = normalizeDomain(text) ?: return null
                out += domain
            }
            return out
        }

        fun hashList(key: String): Set<String>? {
            val raw = root[key] ?: return emptySet()
            val list = raw as? List<*> ?: return null
            if (list.size > MAX_ENTRIES) return null
            val out = LinkedHashSet<String>()
            for (item in list) {
                val text = (item as? String)?.trim()?.lowercase() ?: return null
                if (!isSha256Hex(text)) return null
                out += text
            }
            return out
        }

        val blockedDomains = domainList("blockedDomains")
            ?: return ThreatImportResult.Rejected("bad_blocked_domains")
        val allowedDomains = domainList("allowedDomains")
            ?: return ThreatImportResult.Rejected("bad_allowed_domains")
        val blockedHashes = hashList("blockedHashes")
            ?: return ThreatImportResult.Rejected("bad_blocked_hashes")
        if (blockedDomains.isEmpty() && blockedHashes.isEmpty()) {
            return ThreatImportResult.Rejected("empty_threat_data")
        }
        val overlap = blockedDomains.intersect(allowedDomains)
        if (overlap.isNotEmpty()) {
            return ThreatImportResult.Rejected("domain_in_both_lists")
        }
        val data = ThreatData(
            schemaVersion = schema,
            dataVersion = dataVersion,
            source = source,
            updatedAt = updatedAt,
            blockedDomains = blockedDomains,
            blockedHashes = blockedHashes,
            allowedDomains = allowedDomains
        )
        return ThreatImportResult.Ok(
            data,
            "v$dataVersion · $source · ${blockedDomains.size} domains · " +
                "${blockedHashes.size} hashes"
        )
    }

    /** Serialise threat data back to the schema-1 JSON format. */
    fun toJson(data: ThreatData): String {
        fun arr(values: Collection<String>): String =
            values.sorted().joinToString(",") { "\"$it\"" }
        fun esc(value: String): String = value
            .replace("\\", "\\\\").replace("\"", "\\\"")
            .replace("\n", " ").replace("\r", " ")
        return "{" +
            "\"schemaVersion\":${data.schemaVersion}," +
            "\"dataVersion\":${data.dataVersion}," +
            "\"source\":\"${esc(data.source)}\"," +
            "\"updatedAt\":\"${esc(data.updatedAt)}\"," +
            "\"blockedDomains\":[${arr(data.blockedDomains)}]," +
            "\"blockedHashes\":[${arr(data.blockedHashes)}]," +
            "\"allowedDomains\":[${arr(data.allowedDomains)}]" +
            "}"
    }

    /**
     * Domain reputation lookup interface. The only implementation is
     * local; a remote source would be optional and off by default. The
     * app's INTERNET permission is reserved for the user-triggered live
     * network check, so reputation lookup stays local.
     */
    interface ReputationLookup {
        fun lookup(registrableDomain: String): String
    }

    class LocalReputationLookup(
        private val lists: DomainLists,
        private val threat: ThreatData
    ) : ReputationLookup {
        override fun lookup(registrableDomain: String): String = when {
            registrableDomain in lists.userBlock -> "user_blocked"
            registrableDomain in lists.userAllow -> "user_allowed"
            registrableDomain in threat.blockedDomains -> "threat_blocked"
            registrableDomain in ScamChecker.blocklist -> "seed_blocked"
            registrableDomain in ScamChecker.allowlist -> "official_allowlisted"
            else -> "unknown"
        }
    }
}

/**
 * Persists user lists and imported threat data on the device.
 * Phase 6: user lists and imported threat data are encrypted with an
 * Android Keystore AES-GCM key (see SecureStorage.kt); plaintext data
 * from older versions migrates on first load and is then removed.
 * Threat-data replacement stays atomic: the new encrypted file is
 * written to a temporary name, the old one kept as backup, then renamed
 * over; any failure leaves the previous data in place (rollback). If
 * encrypted data can no longer be decrypted, it is discarded, a notice
 * flag is set for the UI, and the built-in seed is used.
 */
class ThreatStore(context: Context) {
    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences("safephone_threat", Context.MODE_PRIVATE)
    private val secure = SecureValueStore(appContext, "safephone_threat")
    private val dir: File = appContext.filesDir
    private val threatFile = File(dir, "threat-data.enc")
    private val backupFile = File(dir, "threat-data.backup.enc")
    private val legacyFile = File(dir, "threat-data.json")
    private val legacyBackupFile = File(dir, "threat-data.backup.json")

    fun loadUserAllow(): Set<String> = loadSet("user_allow_enc", "user_allow")
    fun loadUserBlock(): Set<String> = loadSet("user_block_enc", "user_block")

    fun saveUserAllow(values: Set<String>) = saveSet("user_allow_enc", values)
    fun saveUserBlock(values: Set<String>) = saveSet("user_block_enc", values)

    private fun loadSet(key: String, legacyKey: String): Set<String> {
        val legacy = prefs.getStringSet(legacyKey, null)?.toSet()
        val raw = secure.load(
            key,
            legacyValue = legacy?.sorted()?.joinToString("\n"),
            clearLegacy = { prefs.edit().remove(legacyKey).apply() }
        ) ?: return emptySet()
        return raw.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toSet()
    }

    private fun saveSet(key: String, values: Set<String>) {
        secure.save(key, values.sorted().joinToString("\n"))
    }

    /** Remove both user lists (encrypted and any legacy plaintext). */
    fun clearUserLists() {
        secure.remove("user_allow_enc")
        secure.remove("user_block_enc")
        prefs.edit().remove("user_allow").remove("user_block").apply()
    }

    fun loadThreatData(): ThreatData {
        readEncrypted(threatFile)?.let { return it }
        readEncrypted(backupFile)?.let { return it }
        // Legacy plaintext file from before Phase 6: validate, migrate
        // to encrypted storage, then remove the plaintext copies.
        val legacyText = runCatching {
            if (legacyFile.exists() && legacyFile.length() <= MAX_LEGACY_BYTES) {
                legacyFile.readText()
            } else null
        }.getOrNull()
        if (legacyText != null) {
            val parsed = parseStored(legacyText)
            if (parsed != null) {
                if (saveThreatData(parsed)) {
                    runCatching { legacyFile.delete() }
                    runCatching { legacyBackupFile.delete() }
                }
                return parsed
            }
        }
        return ThreatData.BUILT_IN
    }

    private fun parseStored(text: String): ThreatData? {
        // Stored data was validated at import; re-validate against a
        // version-0 baseline so a corrupted file falls back to seed.
        val baseline = ThreatData.BUILT_IN.copy(dataVersion = -1)
        return when (val result = ThreatIntel.parseThreatData(text, baseline)) {
            is ThreatImportResult.Ok -> result.data
            is ThreatImportResult.Rejected -> null
        }
    }

    private fun readEncrypted(file: File): ThreatData? {
        val encoded = runCatching {
            if (file.exists() && file.length() <= MAX_ENCRYPTED_BYTES) {
                file.readText().trim()
            } else null
        }.getOrNull() ?: return null
        val secret = DataKey.getOrCreate() ?: return null
        val plain = AesGcmCodec.decrypt(secret, encoded, THREAT_AAD)
        if (plain == null) {
            // Unreadable (key lost or tampered): discard and notify.
            runCatching { file.delete() }
            DataResetNotice.mark(appContext)
            return null
        }
        return parseStored(plain)
    }

    /** Atomically replace threat data; false leaves the old data live. */
    fun saveThreatData(data: ThreatData): Boolean {
        val secret = DataKey.getOrCreate() ?: return false
        val encoded = runCatching {
            AesGcmCodec.encrypt(secret, ThreatIntel.toJson(data), THREAT_AAD)
        }.getOrNull() ?: return false
        val tmp = File(dir, "threat-data.tmp.enc")
        return try {
            tmp.writeText(encoded)
            if (threatFile.exists()) {
                threatFile.copyTo(backupFile, overwrite = true)
            }
            if (!tmp.renameTo(threatFile)) {
                tmp.copyTo(threatFile, overwrite = true)
                tmp.delete()
            }
            // A successful save supersedes any legacy plaintext copies.
            runCatching { legacyFile.delete() }
            runCatching { legacyBackupFile.delete() }
            true
        } catch (e: Exception) {
            runCatching { tmp.delete() }
            // Roll back from backup if the main file was damaged.
            runCatching {
                if (backupFile.exists()) backupFile.copyTo(threatFile, overwrite = true)
            }
            false
        }
    }

    /** Remove imported threat data in every stored form. */
    fun clearThreatData() {
        listOf(
            threatFile, backupFile, legacyFile, legacyBackupFile,
            File(dir, "threat-data.tmp.enc"), File(dir, "threat-data.tmp.json")
        ).forEach { runCatching { it.delete() } }
    }

    fun domainLists(): DomainLists {
        val threat = loadThreatData()
        return DomainLists(
            userAllow = loadUserAllow() + threat.allowedDomains,
            userBlock = loadUserBlock(),
            threatBlock = if (threat.dataVersion > 0) threat.blockedDomains else emptySet()
        )
    }

    private companion object {
        const val THREAT_AAD = "threat_data"
        const val MAX_LEGACY_BYTES = 4L * 1024 * 1024
        const val MAX_ENCRYPTED_BYTES = 8L * 1024 * 1024
    }
}
