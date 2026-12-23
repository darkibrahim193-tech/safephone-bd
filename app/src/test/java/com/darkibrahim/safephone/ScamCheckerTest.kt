/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ScamCheckerTest {

    private fun codes(text: String) = ScamChecker.check(text).findings.map { it.code }

    // --- Original v1.0.0 behaviour, preserved ---
    @Test fun fakeBrandIsHighRisk() =
        assertEquals("বেশি ঝুঁকি", ScamChecker.check("http://bkash-offer.xyz/login").level)

    @Test fun realBrandHasNoRiskPoints() {
        val verdict = ScamChecker.check("https://www.bkash.com")
        assertEquals(0, verdict.score)
        assertTrue(verdict.findings.none { it.points > 0 })
    }

    // --- Brand impersonation ---
    @Test fun fakeNagadDomainIsConfirmedSign() {
        val verdict = ScamChecker.check("https://nagad-offer.com/login")
        assertTrue("fake_brand_domain" in codes("https://nagad-offer.com/login"))
        assertEquals(Classification.CONFIRMED_RISK_SIGNS, verdict.classification)
    }

    @Test fun brandInSubdomainIsConfirmedSign() {
        val verdict = ScamChecker.check("https://bkash.secure-login.example.com/")
        assertTrue(verdict.findings.any { it.code == "brand_in_subdomain" })
        assertEquals(Classification.CONFIRMED_RISK_SIGNS, verdict.classification)
    }

    @Test fun officialSubdomainIsNotFakeBrand() {
        val verdict = ScamChecker.check("https://app.bkash.com/home")
        assertTrue(verdict.findings.none { it.code == "fake_brand_domain" })
        assertEquals(0, verdict.score)
    }

    @Test fun leetspeakBrandIsDetected() {
        assertTrue("fake_brand_domain" in codes("https://bk4sh-offer.xyz/"))
    }

    @Test fun typosquatIsSuspectedNotConfirmed() {
        val verdict = ScamChecker.check("https://bkahs.com/login")
        assertTrue(verdict.findings.any { it.code == "typosquat" })
        assertEquals(Classification.SUSPICIOUS, verdict.classification)
    }

    @Test fun genericWordDomainIsNotFalsePositive() {
        // "rocket" is a generic word; rocketleague.com must not be flagged as DBBL Rocket.
        val verdict = ScamChecker.check("https://www.rocketleague.com/")
        assertTrue(verdict.findings.none { it.code == "fake_brand_domain" })
    }

    @Test fun officialNagadAndGovBdAreAllowlisted() {
        assertEquals(0, ScamChecker.check("https://www.nagad.com.bd/").score)
        assertEquals(0, ScamChecker.check("https://www.bangladesh.gov.bd/").score)
    }

    // --- URL structure ---
    @Test fun credentialsInUrlDetected() {
        assertTrue("credentials_in_url" in codes("https://bkash.com@evil.example.net/login"))
    }

    @Test fun ipHostDetected() {
        assertTrue("ip_host" in codes("http://103.45.67.89/login"))
    }

    @Test fun punycodeInAnyLabelDetected() {
        assertTrue("punycode_host" in codes("https://xn--bkash-9we.example.com/"))
        assertTrue("punycode_host" in codes("https://secure.xn--80ak6aa92e.com/"))
    }

    @Test fun unicodeDomainFlagged() {
        val verdict = ScamChecker.check("https://বিকাশ.example.com/")
        assertTrue(verdict.findings.any { it.code == "non_ascii_host" || it.code == "punycode_host" })
    }

    @Test fun shortenerIsUnverifiedSuspicion() {
        val verdict = ScamChecker.check("https://bit.ly/3abcXYZ")
        val finding = verdict.findings.first { it.code == "shortener" }
        assertEquals(Certainty.SUSPECTED, finding.certainty)
        assertEquals(Classification.SUSPICIOUS, verdict.classification)
    }

    @Test fun unusualPortDetected() {
        assertTrue("unusual_port" in codes("https://example.com:8443/login"))
    }

    @Test fun standardPortIsFine() {
        assertTrue("unusual_port" !in codes("https://example.com:443/login"))
    }

    @Test fun manySubdomainsDetected() {
        assertTrue("many_subdomains" in codes("https://a.b.c.d.example.com/"))
    }

    @Test fun apkDownloadDetected() {
        assertTrue("executable_download" in codes("https://example.com/update.apk"))
    }

    @Test fun riskyTldDetected() {
        assertTrue("risky_tld" in codes("https://free-offer.site/"))
    }

    @Test fun httpIsSuspected() {
        assertTrue("http_not_encrypted" in codes("http://example.com/"))
    }

    // --- Dangerous schemes ---
    @Test fun javascriptSchemeRejected() {
        val verdict = ScamChecker.check("javascript:alert(document.cookie)")
        assertTrue(verdict.findings.any { it.code == "dangerous_scheme" })
        assertEquals(Classification.CONFIRMED_RISK_SIGNS, verdict.classification)
    }

    @Test fun dataAndFileSchemesRejected() {
        assertTrue("dangerous_scheme" in codes("data:text/html;base64,PHNjcmlwdD4="))
        assertTrue("dangerous_scheme" in codes("file:///sdcard/secret.txt"))
    }

    // --- Blocklist architecture ---
    @Test fun blocklistExactMatchIsConfirmed() {
        val verdict = ScamChecker.check("https://login.phishing.example/verify")
        assertTrue(verdict.findings.any { it.code == "blocklist_match" })
        assertEquals(Classification.CONFIRMED_RISK_SIGNS, verdict.classification)
    }

    // --- Keywords: never "malicious" on keywords alone ---
    @Test fun otpKeywordAloneIsNotConfirmed() {
        val verdict = ScamChecker.check("Your OTP is 123456. Never share it.")
        assertTrue(verdict.findings.any { it.code == "keyword_secret" })
        assertTrue(verdict.classification != Classification.CONFIRMED_RISK_SIGNS)
    }

    @Test fun lotteryPlusUrgentIsSuspicious() {
        val verdict = ScamChecker.check("Urgent! You are a lottery winner, claim your prize now")
        assertEquals(Classification.SUSPICIOUS, verdict.classification)
    }

    @Test fun bengaliScamMessageDetected() {
        val verdict = ScamChecker.check("জরুরি! আপনার অ্যাকাউন্ট বন্ধ হয়ে যাবে, এখনই ওটিপি দিন")
        assertTrue(verdict.score >= 20)
    }

    // --- Empty / invalid input ---
    @Test fun emptyInputHasNoFindings() {
        val verdict = ScamChecker.check("")
        assertEquals(0, verdict.score)
        assertTrue(verdict.findings.isEmpty())
        assertEquals(Classification.FEW_SIGNS, verdict.classification)
    }

    @Test fun plainTextWithoutLinkOrKeywordsIsClean() {
        assertEquals(0, ScamChecker.check("আগামীকাল সকালে দেখা হবে").score)
    }

    @Test fun trailingPunctuationIsTrimmed() {
        val verdict = ScamChecker.check("দেখুন https://www.bkash.com।")
        assertEquals(listOf("bkash.com"), verdict.hosts)
    }

    // --- Parsing helpers ---
    @Test fun registrableDomainHandlesBdSuffix() {
        assertEquals(
            "nagad.com.bd",
            ScamChecker.registrableDomain(listOf("app", "nagad", "com", "bd"))
        )
        assertEquals(
            "example.com",
            ScamChecker.registrableDomain(listOf("a", "b", "example", "com"))
        )
    }

    @Test fun editDistanceBasics() {
        assertEquals(0, ScamChecker.editDistance("bkash", "bkash"))
        assertEquals(1, ScamChecker.editDistance("bkahs", "bkash"))
        assertTrue(ScamChecker.editDistance("google", "bkash") > 1)
    }

    @Test fun duplicateFindingsAreNotDoubleCounted() {
        val verdict = ScamChecker.check("https://bit.ly/a https://bit.ly/b")
        assertEquals(1, verdict.findings.count { it.code == "shortener" })
    }
}
