/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Phase 06.5: Go engine bridge parsing and finding text coverage. */
class Phase65Test {

    @Test fun parsesLiveResult() {
        val json = """
            {"ok":true,"kind":"live","meta":{"host":"example.com",
            "tlsVersion":"TLS 1.3","httpStatus":"200"},
            "findings":[{"id":"HDR-001","code":"hsts_missing",
            "severity":"MEDIUM","evidence":"absent","confidence":95},
            {"id":"DNS-107","code":"spf_missing","severity":"MEDIUM",
            "evidence":"none","confidence":95}]}
        """.trimIndent()
        val result = GoResultParser.parse(json)
        assertNotNull(result)
        assertEquals("live", result!!.kind)
        assertEquals("example.com", result.meta["host"])
        assertEquals(2, result.findings.size)
        assertEquals(Severity.MEDIUM, result.findings[0].severity)
    }

    @Test fun parsesErrorResult() {
        val result = GoResultParser.parse(
            """{"ok":false,"kind":"live","error":"private_address_blocked","findings":[]}"""
        )
        assertNotNull(result)
        assertEquals(false, result!!.ok)
        assertEquals("private_address_blocked", result.error)
    }

    @Test fun rejectsMalformedJson() {
        assertNull(GoResultParser.parse("not json"))
        assertNull(GoResultParser.parse("""{"ok":true}"""))
        assertNull(
            GoResultParser.parse(
                """{"ok":true,"kind":"live","findings":[{"id":"X"}]}"""
            )
        )
    }

    @Test fun everyKnownCodeHasBnEnText() {
        val codes = listOf(
            "cert_expired", "cert_self_signed", "cert_weak_key",
            "hsts_missing", "csp_missing", "cookie_no_secure",
            "spf_plus_all", "dmarc_policy_none", "dkim_key_revoked",
            "spf_missing", "dmarc_missing", "tls_verify_failed",
            "private_address_blocked", "too_many_redirects",
            "http_plain_scheme", "dns_resolve_failed"
        )
        for (code in codes) {
            val f = GoFinding("NET-000", code, Severity.MEDIUM, "ev", 90)
            val bn = GoFindingText.toSecurityFinding(f, bengali = true)
            val en = GoFindingText.toSecurityFinding(f, bengali = false)
            assertTrue(bn.explanation.isNotBlank())
            assertTrue(en.explanation.isNotBlank())
            assertTrue(bn.explanation != en.explanation)
            assertTrue(bn.recommendedAction.isNotBlank())
        }
    }

    @Test fun engineConstantsBounded() {
        assertEquals(1, GoEngine.EXPECTED_VERSION)
        assertEquals(256 * 1024, GoEngine.MAX_INPUT_BYTES)
        assertEquals(5, GoEngine.KIND_LIVE)
    }
}
