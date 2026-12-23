/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RiskEngineTest {

    private fun app(
        pkg: String = "com.example.unknown",
        perms: Set<String> = emptySet(),
        special: Set<String> = emptySet(),
        installer: String? = "com.android.vending",
        debuggable: Boolean = false,
        targetSdk: Int = 34
    ) = RiskEngine.analyzeApp(
        AppRiskInput(
            name = "Test", pkg = pkg, grantedPermissions = perms,
            specialAccess = special, installer = installer,
            debuggable = debuggable, targetSdk = targetSdk
        )
    )

    @Test fun smsPlusContactsIsHighRisk() {
        val risk = app(perms = setOf(
            "android.permission.READ_SMS", "android.permission.READ_CONTACTS"
        ))
        assertEquals(RiskLevel.HIGH, risk.level)
        assertTrue(risk.reasons.any { it.code == "combo_sms_contacts" })
    }

    @Test fun singleCameraPermissionIsLowRisk() {
        val risk = app(perms = setOf("android.permission.CAMERA"))
        assertEquals(RiskLevel.LOW, risk.level)
        assertEquals(15, risk.score)
    }

    @Test fun locationIsNotDoubleCounted() {
        val risk = app(perms = setOf(
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION"
        ))
        assertEquals(15, risk.score)
    }

    @Test fun storageIsNotDoubleCounted() {
        val risk = app(perms = setOf(
            "android.permission.READ_MEDIA_IMAGES",
            "android.permission.READ_MEDIA_VIDEO",
            "android.permission.READ_EXTERNAL_STORAGE"
        ))
        assertEquals(10, risk.score)
    }

    @Test fun accessibilityAloneIsHighRisk() {
        val risk = app(special = setOf("accessibility"))
        assertEquals(RiskLevel.HIGH, risk.level)
        assertTrue(risk.reasons.any { it.code == "special_accessibility" && it.certainty == Certainty.DETECTED })
    }

    @Test fun sideloadedAppGetsSuspectedReason() {
        val risk = app(installer = null)
        assertTrue(risk.sideloaded)
        val reason = risk.reasons.first { it.code == "sideloaded" }
        assertEquals(Certainty.SUSPECTED, reason.certainty)
    }

    @Test fun playStoreAppIsNotSideloaded() {
        assertFalse(app(installer = "com.android.vending").sideloaded)
    }

    @Test fun debuggableAndOldTargetAddPoints() {
        val risk = app(debuggable = true, targetSdk = 22)
        assertTrue(risk.reasons.any { it.code == "debuggable" })
        assertTrue(risk.reasons.any { it.code == "very_old_target" })
        assertEquals(30, risk.score)
    }

    @Test fun knownAppContributionIsReducedButNotZero() {
        val perms = setOf(
            "android.permission.CAMERA", "android.permission.RECORD_AUDIO",
            "android.permission.READ_CONTACTS", "android.permission.ACCESS_FINE_LOCATION"
        )
        val known = app(pkg = "com.whatsapp", perms = perms)
        val unknown = app(pkg = "com.example.unknown", perms = perms)
        assertTrue(known.knownApp)
        assertTrue(known.contribution < unknown.contribution)
        assertTrue(known.contribution > 0)
        assertEquals(known.score, unknown.score)
    }

    @Test fun everyPointIsExplained() {
        val risk = app(
            perms = setOf("android.permission.READ_SMS", "android.permission.CAMERA"),
            special = setOf("overlay"), installer = null, debuggable = true
        )
        assertEquals(risk.score, risk.reasons.sumOf { it.points }.coerceIn(0, 100))
    }

    @Test fun deviceScoreBreakdownIsTransparentAndCapped() {
        val apps = (1..20).map { app(pkg = "com.example.$it", special = setOf("accessibility")) }
        val breakdown = RiskEngine.deviceScore(apps, listOf(20, 15, 10, 10, 8, 8, 5))
        assertEquals(60, breakdown.issueDeduction)
        assertEquals(40, breakdown.appDeduction)
        assertEquals(0, breakdown.score)
        assertEquals(40, breakdown.configScore)
        assertEquals(60, breakdown.appRiskScore)
    }

    @Test fun cleanDeviceScores100() {
        val breakdown = RiskEngine.deviceScore(emptyList(), emptyList())
        assertEquals(100, breakdown.score)
        assertEquals(RiskLevel.LOW, breakdown.level)
    }

    @Test fun scoreNeverExceedsBounds() {
        val breakdown = RiskEngine.deviceScore(emptyList(), listOf(1000))
        assertTrue(breakdown.score in 0..100)
    }
}

class ApiCompatTest {
    @Test fun packageInfoFlagsGate() {
        assertFalse(ApiCompat.usePackageInfoFlags(32))
        assertTrue(ApiCompat.usePackageInfoFlags(33))
    }

    @Test fun installSourceGate() {
        assertFalse(ApiCompat.useInstallSourceInfo(29))
        assertTrue(ApiCompat.useInstallSourceInfo(30))
    }

    @Test fun unsafeCheckOpGate() {
        assertFalse(ApiCompat.useUnsafeCheckOp(28))
        assertTrue(ApiCompat.useUnsafeCheckOp(29))
    }

    @Test fun oldAndroidGate() {
        assertTrue(ApiCompat.isOldAndroid(26))
        assertFalse(ApiCompat.isOldAndroid(30))
        assertFalse(ApiCompat.isOldAndroid(36))
    }

    @Test fun patchAgeCategories() {
        assertEquals(-1, ApiCompat.patchAgeCategory(null))
        assertEquals(0, ApiCompat.patchAgeCategory(30))
        assertEquals(1, ApiCompat.patchAgeCategory(200))
        assertEquals(2, ApiCompat.patchAgeCategory(400))
    }

    @Test fun targetSdkCategories() {
        assertEquals(2, ApiCompat.targetSdkCategory(22))
        assertEquals(1, ApiCompat.targetSdkCategory(25))
        assertEquals(0, ApiCompat.targetSdkCategory(34))
        assertEquals(0, ApiCompat.targetSdkCategory(0))
    }
}

class HistoryCodecTest {
    @Test fun encodeDecodeRoundTrip() {
        val entries = listOf(
            HistoryEntry(1000L, 90, 3, 1, 2),
            HistoryEntry(2000L, 70, 5, 2, 4)
        )
        assertEquals(entries, HistoryCodec.decode(HistoryCodec.encode(entries)))
    }

    @Test fun decodeIgnoresGarbage() {
        assertTrue(HistoryCodec.decode(null).isEmpty())
        assertTrue(HistoryCodec.decode("").isEmpty())
        assertTrue(HistoryCodec.decode("not|valid").isEmpty())
        assertEquals(1, HistoryCodec.decode("garbage\n1000|90|3|1|2").size)
    }

    @Test fun historyIsCapped() {
        var entries = emptyList<HistoryEntry>()
        repeat(30) { entries = HistoryCodec.prepend(entries, HistoryEntry(it.toLong(), 50, 0, 0, 0)) }
        assertEquals(HistoryCodec.MAX_ENTRIES, entries.size)
        assertEquals(29L, entries.first().timeMillis)
    }

    @Test fun scoreIsClampedOnDecode() {
        assertEquals(100, HistoryCodec.decode("1000|500|0|0|0").first().score)
    }
}
