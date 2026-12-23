/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

import android.content.Context

/**
 * Local scan history. Only non-sensitive numbers are stored: time, score and
 * counts. No app names, no package names, no pasted text. Since Phase 6 the
 * encoded value is additionally encrypted with an Android Keystore
 * AES-GCM key (see SecureStorage.kt); older plaintext values migrate on
 * first load and the plaintext copy is removed.
 */

data class HistoryEntry(
    val timeMillis: Long,
    val score: Int,
    val appCount: Int,
    val highCount: Int,
    val issueCount: Int
)

object HistoryCodec {
    const val MAX_ENTRIES = 20

    fun encode(entries: List<HistoryEntry>): String =
        entries.take(MAX_ENTRIES).joinToString("\n") {
            "${it.timeMillis}|${it.score}|${it.appCount}|${it.highCount}|${it.issueCount}"
        }

    fun decode(raw: String?): List<HistoryEntry> {
        if (raw.isNullOrBlank()) return emptyList()
        return raw.lineSequence().mapNotNull { line ->
            val parts = line.split('|')
            if (parts.size != 5) return@mapNotNull null
            val time = parts[0].toLongOrNull() ?: return@mapNotNull null
            val score = parts[1].toIntOrNull() ?: return@mapNotNull null
            val apps = parts[2].toIntOrNull() ?: return@mapNotNull null
            val high = parts[3].toIntOrNull() ?: return@mapNotNull null
            val issues = parts[4].toIntOrNull() ?: return@mapNotNull null
            HistoryEntry(time, score.coerceIn(0, 100), apps, high, issues)
        }.take(MAX_ENTRIES).toList()
    }

    fun prepend(existing: List<HistoryEntry>, entry: HistoryEntry): List<HistoryEntry> =
        (listOf(entry) + existing).take(MAX_ENTRIES)
}

class HistoryStore(context: Context) {
    private val appContext = context.applicationContext
    private val prefs = appContext
        .getSharedPreferences("safephone_history", Context.MODE_PRIVATE)
    private val secure = SecureValueStore(appContext, "safephone_history")

    fun load(): List<HistoryEntry> = HistoryCodec.decode(
        secure.load(
            KEY,
            legacyValue = prefs.getString(LEGACY_KEY, null),
            clearLegacy = { prefs.edit().remove(LEGACY_KEY).apply() }
        )
    )

    fun add(entry: HistoryEntry): List<HistoryEntry> {
        val updated = HistoryCodec.prepend(load(), entry)
        secure.save(KEY, HistoryCodec.encode(updated))
        return updated
    }

    fun clear() {
        secure.remove(KEY)
        prefs.edit().remove(LEGACY_KEY).apply()
    }

    private companion object {
        const val KEY = "entries_enc"
        const val LEGACY_KEY = "entries"
    }
}
