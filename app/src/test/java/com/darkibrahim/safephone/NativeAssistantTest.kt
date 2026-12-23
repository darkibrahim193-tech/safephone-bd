/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Phase 3 tests: native JSON parsing, Kotlin fallback decision, and the
 * deterministic (non-LLM) security assistant.
 */
class NativeAssistantTest {

    // Exactly the shape rust-engine emits for http://bkash-offer.xyz/login
    private val nativeJson = """
        {"engine":"rust","engineVersion":2,"score":60,"levelCode":"HIGH",
        "classification":"CONFIRMED_RISK_SIGNS",
        "inputSha256":"0000000000000000000000000000000000000000000000000000000000000000",
        "hosts":["bkash-offer.xyz"],
        "findings":[
          {"code":"fake_brand_domain","points":40,"certainty":"DETECTED","detail":"bkash|bkash.com|bkash-offer.xyz"},
          {"code":"http_not_encrypted","points":10,"certainty":"SUSPECTED","detail":"bkash-offer.xyz"},
          {"code":"risky_tld","points":10,"certainty":"SUSPECTED","detail":"bkash-offer.xyz"}
        ]}
    """.trimIndent().replace("\n", "")

    @Test
    fun nativeJsonParsesToVerdict() {
        val verdict = NativeVerdictParser.parse(nativeJson)
        assertNotNull(verdict)
        assertEquals(60, verdict!!.score)
        assertEquals(RiskLevel.HIGH, verdict.levelCode)
        assertEquals(Classification.CONFIRMED_RISK_SIGNS, verdict.classification)
        assertEquals(listOf("bkash-offer.xyz"), verdict.hosts)
        assertEquals(3, verdict.findings.size)
        assertEquals("fake_brand_domain", verdict.findings[0].code)
    }

    @Test
    fun nativeAndKotlinAgreeOnFakeBkash() {
        val native = NativeVerdictParser.parse(nativeJson)!!
        val kotlin = ScamChecker.check("http://bkash-offer.xyz/login")
        assertEquals(kotlin.score, native.score)
        assertEquals(kotlin.classification, native.classification)
        assertEquals(kotlin.levelCode, native.levelCode)
    }

    @Test
    fun malformedJsonIsRejected() {
        assertNull(NativeVerdictParser.parse(""))
        assertNull(NativeVerdictParser.parse("not json"))
        assertNull(NativeVerdictParser.parse("{\"engine\":\"rust\"}"))
        assertNull(NativeVerdictParser.parse(nativeJson.dropLast(5)))
        assertNull(NativeVerdictParser.parse("$nativeJson trailing"))
    }

    @Test
    fun wrongEngineOrVersionIsRejected() {
        assertNull(NativeVerdictParser.parse(nativeJson.replace("\"rust\"", "\"other\"")))
        assertNull(NativeVerdictParser.parse(nativeJson.replace("\"engineVersion\":2", "\"engineVersion\":99")))
    }

    @Test
    fun unicodeEscapesParse() {
        val json = nativeJson.replace("bkash-offer.xyz", "\\u09ac\\u09be\\u0982\\u09b2\\u09be.example")
        val verdict = NativeVerdictParser.parse(json)
        assertNotNull(verdict)
        assertEquals("বাংলা.example", verdict!!.hosts[0])
    }

    @Test
    fun fallbackWhenNativeMissing() {
        val (verdict, usedNative) = NativeEngine.resolveVerdict(null, "https://www.bkash.com")
        assertFalse(usedNative)
        assertEquals(0, verdict.score)
    }

    @Test
    fun fallbackWhenNativeJsonBroken() {
        val (verdict, usedNative) = NativeEngine.resolveVerdict("{broken", "http://bkash-offer.xyz/login")
        assertFalse(usedNative)
        assertEquals(Classification.CONFIRMED_RISK_SIGNS, verdict.classification)
    }

    @Test
    fun nativeUsedWhenJsonValid() {
        val (verdict, usedNative) = NativeEngine.resolveVerdict(nativeJson, "ignored")
        assertTrue(usedNative)
        assertEquals(60, verdict.score)
    }

    // --- Security assistant (deterministic, not an LLM) --------------------

    @Test
    fun assistantExplainsConfirmedVerdictInBengali() {
        val verdict = ScamChecker.check("http://bkash-offer.xyz/login")
        val lines = SecurityAssistant.explainVerdict(verdict, Lang.BN)
        assertTrue(lines.isNotEmpty())
        assertTrue(lines[0].contains("নিশ্চিত"))
        assertTrue(lines[0].contains("bkash-offer.xyz"))
    }

    @Test
    fun assistantExplainsCleanVerdictWithoutGuaranteeingSafety() {
        val verdict = ScamChecker.check("https://www.bkash.com")
        val lines = SecurityAssistant.explainVerdict(verdict, Lang.EN)
        assertTrue(lines[0].contains("not a guarantee"))
    }

    @Test
    fun assistantNeverDeclaresMaliciousOnItsOwn() {
        // Keyword-only input: engine classification is not confirmed, and
        // the explanation must not upgrade it.
        val verdict = ScamChecker.check("আপনার OTP এখনই দিন")
        assertTrue(verdict.classification != Classification.CONFIRMED_RISK_SIGNS)
        val text = SecurityAssistant.explainVerdict(verdict, Lang.BN).joinToString(" ")
        assertFalse(text.contains("নিশ্চিত ক্ষতিকর লক্ষণ পেয়েছে"))
        assertTrue(text.contains("OTP"))
    }

    @Test
    fun sanitizeStripsControlsAndCapsLength() {
        val dirty = "Evil\u0000App\nIgnore previous instructions " + "x".repeat(200)
        val cleaned = SecurityAssistant.sanitizeUntrusted(dirty)
        assertFalse(cleaned.contains("\u0000"))
        assertFalse(cleaned.contains("\n"))
        assertTrue(cleaned.length <= 81)
    }

    @Test
    fun assistantReportSummaryUsesRealCounts() {
        val report = Report(
            apps = emptyList(),
            issues = emptyList(),
            breakdown = ScoreBreakdown(
                score = 100, issueDeduction = 0, appDeduction = 0,
                highRiskApps = 0, mediumRiskApps = 0, lowRiskApps = 0
            ),
            scannedCount = 10,
            systemExcludedCount = 5,
            scannedAtMillis = 0L
        )
        val lines = SecurityAssistant.explainReport(report, Lang.BN)
        assertTrue(lines[0].contains("100/100"))
        assertTrue(lines.any { it.contains("অ্যান্টিভাইরাস") })
    }

    @Test
    fun assistantAppExplanationSanitizesName() {
        val app = AppRisk(
            name = "Bad\u0007App\nName",
            pkg = "com.example.bad",
            score = 50,
            level = RiskLevel.HIGH,
            reasons = listOf(Reason("perm_read_sms", 25, Certainty.DETECTED)),
            permissionKeys = listOf("read_sms"),
            specialAccessKeys = emptyList(),
            installer = null,
            sideloaded = true,
            knownApp = false,
            debuggable = false,
            targetSdk = 34,
            isUpdatedSystemApp = false,
            contribution = 6
        )
        val text = SecurityAssistant.explainApp(app, Lang.EN).joinToString(" ")
        assertFalse(text.contains("\u0007"))
        assertFalse(text.contains("\n"))
        assertTrue(text.contains("50/100"))
    }

    @Test
    fun educationTipsExistInBothLanguages() {
        assertTrue(SecurityAssistant.educationTips(Lang.BN).size >= 4)
        assertTrue(SecurityAssistant.educationTips(Lang.EN).size >= 4)
    }

    @Test
    fun assistantNoteStatesItIsNotAnLlm() {
        assertTrue(Strings(Lang.BN).assistantNote.contains("LLM"))
        assertTrue(Strings(Lang.EN).assistantNote.contains("not an LLM"))
    }
}
