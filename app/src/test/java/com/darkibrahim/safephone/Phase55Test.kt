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
import java.io.ByteArrayInputStream

/** Phase 05.5: C++ binary engine bridge, bounded windows, findings. */
class Phase55Test {

    private val elfJson = """
        {"engine":"cpp","engineVersion":1,"detectedType":"elf",
         "signatureHex":"7f454c4602010100","confidence":99,
         "elf":{"bits":64,"littleEndian":true,"osAbi":0,"type":3,
                "machine":183,"entryPoint":4096,"programHeaders":1,
                "sectionHeaders":2,"stripped":false,
                "interpreter":"/system/bin/linker64"},
         "zip":null,"pe":null,
         "findings":[{"code":"type_mismatch_executable","severity":"HIGH",
                      "evidence":"extension .jpg but signature is elf",
                      "confidence":95,"points":30}]}
    """.trimIndent()

    @Test
    fun parserAcceptsValidElfJson() {
        val parsed = BinaryInspectionParser.parse(elfJson)
        assertNotNull(parsed)
        assertEquals("elf", parsed!!.detectedType)
        assertEquals(64, parsed.elf!!.bits)
        assertEquals(183, parsed.elf!!.machine)
        assertEquals("/system/bin/linker64", parsed.elf!!.interpreter)
        assertEquals(1, parsed.findings.size)
        assertEquals(Severity.HIGH, parsed.findings[0].severity)
    }

    @Test
    fun parserRejectsMalformedAndWrongVersion() {
        assertNull(BinaryInspectionParser.parse("not json"))
        assertNull(BinaryInspectionParser.parse("{}"))
        assertNull(
            BinaryInspectionParser.parse(
                elfJson.replace("\"engineVersion\":1", "\"engineVersion\":99")
            )
        )
        assertNull(
            BinaryInspectionParser.parse(
                elfJson.replace("\"engine\":\"cpp\"", "\"engine\":\"rust\"")
            )
        )
        assertNull(
            BinaryInspectionParser.parse(
                elfJson.replace("\"severity\":\"HIGH\"", "\"severity\":\"HUGE\"")
            )
        )
    }

    @Test
    fun headWindowIsBoundedOnLargeStream() {
        val big = ByteArray(5 * 1024 * 1024) { 0x41 }
        val head = BinaryWindows.readHead(ByteArrayInputStream(big))
        assertEquals(BinaryEngine.MAX_HEAD_BYTES, head.size)
        val tail = BinaryWindows.readTail(ByteArrayInputStream(big))
        assertEquals(BinaryEngine.MAX_TAIL_BYTES, tail.size)
        val small = BinaryWindows.readHead(
            ByteArrayInputStream(byteArrayOf(1, 2, 3))
        )
        assertEquals(3, small.size)
    }

    @Test
    fun extensionParsing() {
        assertEquals("apk", BinaryWindows.extensionOf("SafePhone.APK"))
        assertEquals("jpg", BinaryWindows.extensionOf("photo.jpg"))
        assertEquals("", BinaryWindows.extensionOf("noextension"))
        assertEquals("", BinaryWindows.extensionOf(".hidden"))
        assertEquals("", BinaryWindows.extensionOf("trailing."))
        assertEquals("gz", BinaryWindows.extensionOf("archive.tar.gz"))
    }

    @Test
    fun deceptiveDoubleExtensionDetected() {
        assertEquals(
            "jpg", BinaryWindows.deceptiveDoubleExtension("photo.jpg.apk")
        )
        assertEquals(
            "pdf", BinaryWindows.deceptiveDoubleExtension("invoice.pdf.exe")
        )
        assertNull(BinaryWindows.deceptiveDoubleExtension("archive.tar.gz"))
        assertNull(BinaryWindows.deceptiveDoubleExtension("photo.jpg"))
        assertNull(BinaryWindows.deceptiveDoubleExtension("app.apk"))
    }

    @Test
    fun findingsMappingBengaliAndEnglish() {
        val inspection = BinaryInspectionParser.parse(elfJson)!!
        val bn = BinaryFindings.toSecurityFindings(inspection, "photo.jpg", true)
        assertEquals(1, bn.size)
        assertEquals("BIN-001", bn[0].id)
        assertEquals(Severity.HIGH, bn[0].severity)
        assertTrue(bn[0].explanation.contains("signature"))
        val en = BinaryFindings.toSecurityFindings(inspection, "photo.jpg", false)
        assertTrue(en[0].explanation.contains("executable"))
        assertTrue(en[0].recommendedAction.contains("Do not open"))
    }

    @Test
    fun doubleExtensionAddsFinding() {
        val inspection = BinaryInspectionParser.parse(elfJson)!!
        val findings = BinaryFindings.toSecurityFindings(
            inspection, "photo.jpg.apk", bengali = false
        )
        assertTrue(findings.any { it.id == "BIN-010" })
    }

    @Test
    fun unavailableNativeReturnsNullNotCrash() {
        // On the JVM test host there is no Android .so to load; inspect
        // must report unavailable (null) instead of throwing, and the
        // hash path remains usable on its own.
        val result = BinaryEngine.inspect(
            byteArrayOf(0x7f, 0x45, 0x4c, 0x46), ByteArray(0), 4, "so"
        )
        assertNull(result)
        assertTrue(!BinaryEngine.available)
    }

    @Test
    fun oversizedWindowsRejected() {
        val tooBig = ByteArray(BinaryEngine.MAX_HEAD_BYTES + 1)
        assertNull(
            BinaryEngine.inspect(tooBig, ByteArray(0), tooBig.size.toLong(), "bin")
        )
    }
}
