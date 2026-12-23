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
import java.io.ByteArrayInputStream
import java.io.IOException
import java.io.InputStream

/** Phase 4: URL canonicalization/lists, threat import, file hashing,
 *  structured findings and signing-aware app analysis. */
class Phase4Test {

    // --- URL canonicalization & new detections (Kotlin fallback parity) ---

    @Test
    fun canonicalizationMatchesRust() {
        assertEquals(
            "https://example.com/a/c/d?x=~user#frag",
            ScamChecker.canonicalize("HTTPS://WWW.Example.COM.:443/a/b/../c/./d?x=%7euser#frag")
        )
        assertEquals(
            "https://example.com:8443/login",
            ScamChecker.canonicalize("https://user:pass@example.com:8443/login")
        )
        assertEquals("/etc/passwd", ScamChecker.resolveDotSegments("/../../etc/passwd"))
    }

    @Test
    fun encodedIpFormsDetected() {
        assertEquals("127.0.0.1", ScamChecker.decodeNumericIp("2130706433"))
        assertEquals("127.0.0.1", ScamChecker.decodeNumericIp("0x7f000001"))
        assertEquals("127.0.0.1", ScamChecker.decodeNumericIp("0177.0.0.1"))
        assertNull(ScamChecker.decodeNumericIp("127.0.0.1"))
        assertNull(ScamChecker.decodeNumericIp("example.com"))
        val verdict = ScamChecker.check("login http://2130706433/admin")
        assertTrue(verdict.findings.any { it.code == "encoded_ip_host" })
    }

    @Test
    fun redirectAndDoubleEncodingDetected() {
        val redirect = ScamChecker.check(
            "https://example.com/go?next=https%3A%2F%2Fevil.example%2Flogin"
        )
        assertTrue(redirect.findings.any { it.code == "redirect_param" })
        val sameHost = ScamChecker.check(
            "https://example.com/go?next=https%3A%2F%2Fexample.com%2Fhome"
        )
        assertFalse(sameHost.findings.any { it.code == "redirect_param" })
        val dbl = ScamChecker.check("https://example.com/%252f..%252fadmin")
        assertTrue(dbl.findings.any { it.code == "double_encoding" })
        assertFalse(ScamChecker.check("https://example.com/a%2Fb")
            .findings.any { it.code == "double_encoding" })
    }

    @Test
    fun userListsFollowPolicy() {
        val allowScam = DomainLists(userAllow = setOf("scam.example"))
        val verdict = ScamChecker.check("go https://scam.example/login", allowScam)
        assertTrue(verdict.findings.any { it.code == "user_allowlisted" })
        assertFalse(verdict.findings.any { it.code == "blocklist_match" })
        // Keyword warnings still apply on allowlisted domains.
        val withKeyword = ScamChecker.check("send otp https://scam.example/login", allowScam)
        assertTrue(withKeyword.findings.any { it.code == "keyword_secret" })
        // User block beats user allow.
        val both = DomainLists(
            userAllow = setOf("scam.example"), userBlock = setOf("scam.example")
        )
        assertTrue(ScamChecker.check("https://scam.example/x", both)
            .findings.any { it.code == "user_blocklist_match" })
        // Imported threat list.
        val threat = DomainLists(threatBlock = setOf("evil.example"))
        val threatVerdict = ScamChecker.check("https://evil.example/x", threat)
        assertTrue(threatVerdict.findings.any { it.code == "threat_blocklist_match" })
        assertEquals(Classification.CONFIRMED_RISK_SIGNS, threatVerdict.classification)
    }

    @Test
    fun heuristicAloneNeverConfirmed() {
        val verdict = ScamChecker.check(
            "https://example.xyz/go?next=https%3A%2F%2Fother.example%2F%252f"
        )
        assertFalse(verdict.classification == Classification.CONFIRMED_RISK_SIGNS)
    }

    @Test
    fun structuredFindingShape() {
        val finding = Finding("blocklist_match", 60, Certainty.DETECTED, "scam.example")
        val structured = FindingMeta.fromUrlFinding(finding, bengali = false)
        assertEquals("TI-001", structured.id)
        assertEquals(Severity.CRITICAL, structured.severity)
        assertEquals(FindingSource.THREAT_INTEL, structured.source)
        assertTrue(structured.confidence >= 90)
        assertTrue(structured.recommendedAction.isNotBlank())
        val heuristic = FindingMeta.fromUrlFinding(
            Finding("typosquat", 35, Certainty.SUSPECTED, "bkash|bikash.example"), false
        )
        assertEquals(FindingSource.HEURISTIC, heuristic.source)
        assertTrue(heuristic.confidence < structured.confidence)
    }

    // --- Threat data import validation ---

    private fun threatJson(
        version: Long = 2026122201,
        schema: Int = 1,
        domains: String = "\"evil.example\"",
        hashes: String = "\"${"a".repeat(64)}\""
    ): String =
        """{"schemaVersion":$schema,"dataVersion":$version,"source":"test","updatedAt":"2026-12-22","blockedDomains":[$domains],"blockedHashes":[$hashes],"allowedDomains":[]}"""

    @Test
    fun threatImportAcceptsValidFile() {
        val result = ThreatIntel.parseThreatData(threatJson(), ThreatData.BUILT_IN)
        assertTrue(result is ThreatImportResult.Ok)
        val data = (result as ThreatImportResult.Ok).data
        assertEquals(setOf("evil.example"), data.blockedDomains)
        assertEquals(1, data.blockedHashes.size)
        // Round-trip through the stored format.
        val again = ThreatIntel.parseThreatData(
            ThreatIntel.toJson(data), ThreatData.BUILT_IN
        )
        assertTrue(again is ThreatImportResult.Ok)
    }

    @Test
    fun threatImportRejectsBadFiles() {
        val current = ThreatData.BUILT_IN
        fun rejected(json: String): Boolean =
            ThreatIntel.parseThreatData(json, current) is ThreatImportResult.Rejected
        assertTrue(rejected("not json"))
        assertTrue(rejected(threatJson(schema = 99)))
        assertTrue(rejected(threatJson(version = 0))) // not newer
        assertTrue(rejected(threatJson(domains = "\"not a domain\"")))
        assertTrue(rejected(threatJson(hashes = "\"xyz\"")))
        assertTrue(rejected(threatJson(domains = "", hashes = ""))) // empty
        assertTrue(rejected("""{"schemaVersion":1}""")) // missing fields
        val overlap = """{"schemaVersion":1,"dataVersion":5,"source":"t","updatedAt":"",
            "blockedDomains":["evil.example"],"blockedHashes":[],
            "allowedDomains":["evil.example"]}"""
        assertTrue(rejected(overlap))
    }

    @Test
    fun threatImportRejectsOversizedFile() {
        val big = " ".repeat(ThreatIntel.MAX_FILE_BYTES + 1)
        val result = ThreatIntel.parseThreatData(big, ThreatData.BUILT_IN)
        assertTrue(result is ThreatImportResult.Rejected)
        assertEquals(
            "file_too_large", (result as ThreatImportResult.Rejected).reason
        )
    }

    @Test
    fun domainNormalization() {
        assertEquals("example.com", ThreatIntel.normalizeDomain("HTTPS://WWW.Example.COM/x"))
        assertEquals("example.com", ThreatIntel.normalizeDomain("user@example.com:8443"))
        assertNull(ThreatIntel.normalizeDomain("127.0.0.1"))
        assertNull(ThreatIntel.normalizeDomain("hello"))
        assertNull(ThreatIntel.normalizeDomain(""))
    }

    // --- File integrity ---

    @Test
    fun kotlinStreamingHashKnownVectors() {
        val empty = FileIntegrity.hashStreamKotlin(
            ByteArrayInputStream(ByteArray(0)), { false }, {}
        )
        assertEquals(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            empty!!.first
        )
        assertEquals(0L, empty.second)
        val abc = FileIntegrity.hashStreamKotlin(
            ByteArrayInputStream("abc".toByteArray()), { false }, {}
        )
        assertEquals(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            abc!!.first
        )
    }

    @Test
    fun kotlinStreamingHashLargeInputAndCancel() {
        val data = ByteArray(4 * 1024 * 1024) { (it % 251).toByte() }
        var progress = 0L
        val result = FileIntegrity.hashStreamKotlin(
            ByteArrayInputStream(data), { false }, { progress = it }
        )
        assertNotNull(result)
        assertEquals(data.size.toLong(), result!!.second)
        assertEquals(data.size.toLong(), progress)
        // Cancellation returns null, never a partial digest.
        val cancelled = FileIntegrity.hashStreamKotlin(
            ByteArrayInputStream(data), { true }, {}
        )
        assertNull(cancelled)
    }

    @Test
    fun hashReadErrorPropagates() {
        val failing = object : InputStream() {
            override fun read(): Int = throw IOException("denied")
            override fun read(b: ByteArray): Int = throw IOException("denied")
        }
        var threw = false
        try {
            FileIntegrity.hashStreamKotlin(failing, { false }, {})
        } catch (e: IOException) {
            threw = true
        }
        assertTrue(threw)
    }

    @Test
    fun expectedHashComparisonAndFindings() {
        val digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        assertEquals(HashComparison.MATCH, FileIntegrity.compareExpected(digest, digest.uppercase()))
        assertEquals(HashComparison.MISMATCH, FileIntegrity.compareExpected(digest, "0".repeat(64)))
        assertEquals(HashComparison.EXPECTED_MALFORMED, FileIntegrity.compareExpected(digest, "nope"))
        assertEquals(HashComparison.NO_EXPECTED, FileIntegrity.compareExpected(digest, null))

        val meta = PickedFileMeta("test.apk", 3, "application/vnd.android.package-archive", null)
        val mismatch = FileIntegrity.findingsFor(
            meta, digest, 3, "0".repeat(64), emptySet(), bengali = false
        )
        assertTrue(mismatch.any { it.id == "FILE-004" && it.severity == Severity.HIGH })
        // Unknown hash alone produces no malware claim.
        val unknown = FileIntegrity.findingsFor(
            meta, digest, 3, null, emptySet(), bengali = false
        )
        assertTrue(unknown.isEmpty())
        // Exact local threat-list match is labelled threat intel.
        val listed = FileIntegrity.findingsFor(
            meta, digest, 3, null, setOf(digest), bengali = false
        )
        assertTrue(listed.any {
            it.id == "FILE-006" && it.source == FindingSource.THREAT_INTEL
        })
        // Empty file finding.
        val empty = FileIntegrity.findingsFor(
            meta.copy(sizeBytes = 0), digest, 0, null, emptySet(), bengali = false
        )
        assertTrue(empty.any { it.id == "FILE-001" })
    }

    // --- Signing-aware app analysis ---

    @Test
    fun debugSigningRaisesRisk() {
        val base = AppRiskInput(
            name = "Test", pkg = "com.example.test",
            grantedPermissions = emptySet(), installer = "com.android.vending"
        )
        val clean = RiskEngine.analyzeApp(base)
        val debug = RiskEngine.analyzeApp(
            base.copy(
                signing = SigningInfo(
                    signerCount = 1, debugCertificate = true, available = true
                )
            )
        )
        assertTrue(debug.score > clean.score)
        assertTrue(debug.reasons.any { it.code == "debug_signing" })
        // Multiple signers are information (0 points), not proof.
        val multi = RiskEngine.analyzeApp(
            base.copy(signing = SigningInfo(signerCount = 2, available = true))
        )
        val multiReason = multi.reasons.first { it.code == "multiple_signers" }
        assertEquals(0, multiReason.points)
    }

    @Test
    fun nativeParserAcceptsPhase4Json() {
        val json = """{"engine":"rust","engineVersion":2,"score":60,"levelCode":"HIGH","classification":"CONFIRMED_RISK_SIGNS","inputSha256":"abc","hosts":["scam.example"],"canonicalUrls":["https://scam.example/x"],"findings":[{"id":"TI-001","category":"threat_intel","severity":"CRITICAL","confidence":95,"source":"THREAT_INTEL","code":"blocklist_match","points":60,"certainty":"DETECTED","detail":"scam.example"}]}"""
        val verdict = NativeVerdictParser.parse(json)
        assertNotNull(verdict)
        assertEquals(listOf("https://scam.example/x"), verdict!!.canonicalUrls)
        // Old engine version JSON is rejected -> Kotlin fallback.
        assertNull(NativeVerdictParser.parse(json.replace("\"engineVersion\":2", "\"engineVersion\":1")))
    }
}
