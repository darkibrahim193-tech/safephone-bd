/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * Phase 6: privacy, encrypted storage logic, permission audit,
 * bounded reads and performance-related pure logic.
 *
 * The Android Keystore provider cannot run on the host JVM; the cipher
 * logic it feeds (AesGcmCodec) is tested here with a software key, and
 * the Keystore path itself is compile-checked + phone-tested.
 */
class Phase6Test {

    private fun softwareKey(): SecretKey =
        KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    // --- Encrypted storage logic --------------------------------------
    @Test fun aesGcmRoundTrip() {
        val key = softwareKey()
        val encoded = AesGcmCodec.encrypt(key, "1700000000000|82|40|2|1", "entries_enc")
        assertTrue(AesGcmCodec.isEncrypted(encoded))
        assertFalse(encoded.contains("1700000000000"))
        assertEquals(
            "1700000000000|82|40|2|1",
            AesGcmCodec.decrypt(key, encoded, "entries_enc")
        )
    }

    @Test fun aesGcmUsesFreshIvEachTime() {
        val key = softwareKey()
        val a = AesGcmCodec.encrypt(key, "same", "k")
        val b = AesGcmCodec.encrypt(key, "same", "k")
        assertNotEquals(a, b)
        assertEquals("same", AesGcmCodec.decrypt(key, a, "k"))
        assertEquals("same", AesGcmCodec.decrypt(key, b, "k"))
    }

    @Test fun aesGcmRejectsTamperingWrongKeyAndWrongAad() {
        val key = softwareKey()
        val encoded = AesGcmCodec.encrypt(key, "secret-list", "user_block_enc")
        val tampered = encoded.dropLast(4) +
            if (encoded.endsWith("AAAA")) "BBBB" else "AAAA"
        assertNull(AesGcmCodec.decrypt(key, tampered, "user_block_enc"))
        assertNull(AesGcmCodec.decrypt(softwareKey(), encoded, "user_block_enc"))
        assertNull(AesGcmCodec.decrypt(key, encoded, "user_allow_enc"))
        assertNull(AesGcmCodec.decrypt(key, "not-encrypted", "user_block_enc"))
        assertNull(AesGcmCodec.decrypt(key, "v1:!!!", "user_block_enc"))
        assertNull(AesGcmCodec.decrypt(key, "v1:", "user_block_enc"))
    }

    // --- Privacy: what history and exports contain ---------------------
    @Test fun historyEncodingContainsOnlyNumbers() {
        val encoded = HistoryCodec.encode(
            listOf(HistoryEntry(1700000000000, 82, 40, 2, 1))
        )
        assertTrue(encoded.matches(Regex("[0-9|\\n]+")))
    }

    @Test fun reportExportHasNoPastedInputHashOrHistory() {
        val report = Report(
            apps = emptyList(),
            issues = listOf(Issue("dev_options", 5, Certainty.DETECTED, "settings")),
            breakdown = ScoreBreakdown(95, 5, 0, 0, 0, 0),
            scannedCount = 40,
            systemExcludedCount = 100,
            scannedAtMillis = 1700000000000
        )
        val lines = reportLines(
            report, allFindings(report, Strings(Lang.EN)),
            Strings(Lang.EN), 1700000000000
        ).joinToString("\n")
        assertTrue(lines.contains("95/100"))
        // Nothing the user pasted or hashed can appear: the export is
        // built only from the scan report model.
        assertFalse(lines.contains("bkash-offer"))
        assertFalse(lines.contains("SHA-256"))
    }

    // --- Permission audit ----------------------------------------------
    @Test fun manifestDeclaresOnlyApprovedPermissions() {
        val candidates = listOf(
            File("src/main/AndroidManifest.xml"),
            File("app/src/main/AndroidManifest.xml")
        )
        val manifest = candidates.firstOrNull { it.exists() }
            ?: error("AndroidManifest.xml not found from ${File(".").absolutePath}")
        val text = manifest.readText()
        val permissions = Regex("""android:name="(android\.permission\.[A-Z_]+)"""")
            .findAll(text).map { it.groupValues[1] }.toList()
        // Phase 06.5 (developer decision 2026-12-22): INTERNET added
        // solely for the user-triggered live network check. No other
        // permission may appear without a new decision.
        assertEquals(
            listOf(
                "android.permission.QUERY_ALL_PACKAGES",
                "android.permission.INTERNET"
            ),
            permissions
        )
        assertTrue(text.contains("android:allowBackup=\"false\""))
        assertTrue(text.contains("android:dataExtractionRules"))
        assertTrue(text.contains("android:usesCleartextTraffic=\"false\""))
    }

    // --- Bounded memory --------------------------------------------------
    @Test fun boundedReadNeverExceedsCap() {
        val endless = object : InputStream() {
            override fun read(): Int = 65
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                b.fill(65, off, off + len)
                return len
            }
        }
        assertEquals(1024, ThreatIntel.readBounded(endless, 1024).size)
        assertEquals(0, ThreatIntel.readBounded(endless, 0).size)
        assertEquals(
            3,
            ThreatIntel.readBounded(ByteArrayInputStream(byteArrayOf(1, 2, 3)), 10).size
        )
    }

    @Test fun hashChunkIsBoundedStreaming() {
        assertEquals(256 * 1024, FileIntegrity.CHUNK_BYTES)
        assertEquals(256 * 1024, BinaryEngine.MAX_HEAD_BYTES)
        assertEquals(64 * 1024, BinaryEngine.MAX_TAIL_BYTES)
    }

    // --- Performance logic -----------------------------------------------
    private fun app(name: String, pkg: String, score: Int, sideloaded: Boolean = false) =
        AppRisk(
            name = name, pkg = pkg, score = score,
            level = when {
                score >= 50 -> RiskLevel.HIGH
                score >= 25 -> RiskLevel.MEDIUM
                else -> RiskLevel.LOW
            },
            reasons = emptyList(), permissionKeys = emptyList(),
            specialAccessKeys = if (sideloaded) listOf("overlay") else emptyList(),
            installer = null, sideloaded = sideloaded, knownApp = false,
            debuggable = false, targetSdk = 34, isUpdatedSystemApp = false,
            contribution = 1, signing = SigningInfo(), versionName = "1",
            firstInstallMillis = 0, lastUpdateMillis = 0
        )

    @Test fun filterAppsSearchFilterSort() {
        val apps = listOf(
            app("Zebra", "com.z", 10),
            app("alpha", "com.a", 80, sideloaded = true),
            app("Beta", "com.b", 40)
        )
        assertEquals(
            listOf("alpha", "Beta", "Zebra"),
            RiskEngine.filterApps(apps, "", null, false, false, false).map { it.name }
        )
        assertEquals(
            listOf("alpha", "Beta", "Zebra"),
            RiskEngine.filterApps(apps, "", null, false, false, true).map { it.name }
        )
        assertEquals(
            listOf("alpha"),
            RiskEngine.filterApps(apps, "ALP", null, false, false, false).map { it.name }
        )
        assertEquals(
            listOf("alpha"),
            RiskEngine.filterApps(apps, "", RiskLevel.HIGH, false, false, false)
                .map { it.name }
        )
        assertEquals(
            listOf("alpha"),
            RiskEngine.filterApps(apps, "", null, true, false, false).map { it.name }
        )
        assertEquals(
            listOf("alpha"),
            RiskEngine.filterApps(apps, "", null, false, true, false).map { it.name }
        )
        assertTrue(
            RiskEngine.filterApps(apps, "nope", null, false, false, false).isEmpty()
        )
    }

    @Test fun listJoinCacheReusesSameSetsAndRefreshesOnChange() {
        val allow = setOf("bkash.com")
        val block = setOf("evil.example")
        val threat = setOf("bad.example", "worse.example")
        val first = ListJoinCache.joined(DomainLists(allow, block, threat))
        val second = ListJoinCache.joined(DomainLists(allow, block, threat))
        assertTrue(first === second)
        assertEquals("bkash.com", first.first)
        val changed = ListJoinCache.joined(
            DomainLists(allow, setOf("other.example"), threat)
        )
        assertEquals("other.example", changed.second)
    }

    @Test fun deviceScoreCountsUnchanged() {
        val apps = listOf(
            app("a", "com.a", 80), app("b", "com.b", 40),
            app("c", "com.c", 10), app("d", "com.d", 0)
        )
        val score = RiskEngine.deviceScore(apps, listOf(5, 5))
        assertEquals(1, score.highRiskApps)
        assertEquals(1, score.mediumRiskApps)
        assertEquals(1, score.lowRiskApps)
        assertEquals(10, score.issueDeduction)
    }
}
