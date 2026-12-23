/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** Phase 5: navigation, theme, scan stages, report/PDF logic. */
class Phase5Test {

    // --- Navigation -----------------------------------------------------
    @Test fun bottomTabResetsToRoot() {
        val stack = listOf(Destination.HOME, Destination.URL, Destination.APPS)
        assertEquals(listOf(Destination.REPORTS),
            NavLogic.selectTab(stack, Destination.REPORTS))
    }

    @Test fun shortcutPushesAndBackReturns() {
        var stack = listOf(Destination.HOME)
        stack = NavLogic.push(stack, Destination.URL)
        assertEquals(Destination.URL, NavLogic.current(stack))
        stack = NavLogic.back(stack)!!
        assertEquals(Destination.HOME, NavLogic.current(stack))
    }

    @Test fun backAtRootIsNullSoSystemExits() {
        assertNull(NavLogic.back(listOf(Destination.HOME)))
        assertNull(NavLogic.back(emptyList()))
    }

    @Test fun pushingSameDestinationDoesNotDuplicate() {
        val stack = listOf(Destination.HOME, Destination.SCAN)
        assertEquals(stack, NavLogic.push(stack, Destination.SCAN))
    }

    @Test fun allSixDestinationsExist() {
        assertEquals(6, Destination.entries.size)
    }

    // --- Theme ----------------------------------------------------------
    @Test fun themeResolution() {
        assertTrue(resolveDark(ThemeMode.SYSTEM, systemDark = true))
        assertTrue(!resolveDark(ThemeMode.SYSTEM, systemDark = false))
        assertTrue(resolveDark(ThemeMode.DARK, systemDark = false))
        assertTrue(!resolveDark(ThemeMode.LIGHT, systemDark = true))
    }

    @Test fun themeMigrationKeepsOldChoice() {
        assertEquals(ThemeMode.DARK, migrateThemeMode(null, oldDark = true))
        assertEquals(ThemeMode.LIGHT, migrateThemeMode(null, oldDark = false))
        assertEquals(ThemeMode.SYSTEM, migrateThemeMode(null, oldDark = null))
        assertEquals(ThemeMode.SYSTEM, migrateThemeMode("system", oldDark = true))
        assertEquals(ThemeMode.DARK, migrateThemeMode("dark", oldDark = false))
    }

    // --- Scan stages ------------------------------------------------------
    @Test fun scanFractionIsRealRatio() {
        assertEquals(0.5f, ScanProgress(ScanCategory.APPS, 25, 50).fraction)
        assertEquals(0f, ScanProgress(ScanCategory.APPS, 0, 50).fraction)
        assertEquals(1f, ScanProgress(ScanCategory.APPS, 50, 50).fraction)
        assertNull(ScanProgress(ScanCategory.SETTINGS).fraction)
        assertNull(ScanProgress(ScanCategory.APPS, 0, 0).fraction)
    }

    @Test fun categoryStatusesFollowRealProgress() {
        val progress = ScanProgress(ScanCategory.APPS, 10, 40)
        assertEquals(CategoryStatus.DONE,
            categoryStatus(ScanCategory.PACKAGES, progress, true, false, false))
        assertEquals(CategoryStatus.RUNNING,
            categoryStatus(ScanCategory.APPS, progress, true, false, false))
        assertEquals(CategoryStatus.PENDING,
            categoryStatus(ScanCategory.SETTINGS, progress, true, false, false))
        assertEquals(CategoryStatus.DONE,
            categoryStatus(ScanCategory.SCORING, progress, false, true, false))
        assertEquals(CategoryStatus.ERROR,
            categoryStatus(ScanCategory.APPS, progress, false, false, true))
        assertEquals(CategoryStatus.PENDING,
            categoryStatus(ScanCategory.APPS, null, false, false, false))
    }

    // --- Report / PDF pure logic -----------------------------------------
    private fun sampleReport(): Report {
        val app = RiskEngine.analyzeApp(
            AppRiskInput(
                name = "Test App", pkg = "com.example.test",
                grantedPermissions = setOf("android.permission.READ_SMS"),
                specialAccess = setOf("accessibility"),
                installer = null, isUpdatedSystemApp = false,
                debuggable = true, targetSdk = 30
            )
        )
        val issues = listOf(
            Issue("no_screen_lock", 20, Certainty.DETECTED, "settings")
        )
        val apps = listOf(app)
        return Report(
            apps = apps, issues = issues,
            breakdown = RiskEngine.deviceScore(apps, issues.map { it.points }),
            scannedCount = 10, systemExcludedCount = 50,
            scannedAtMillis = 1_700_000_000_000
        )
    }

    @Test fun findingsCombineDeviceAndAppsSortedBySeverity() {
        val findings = allFindings(sampleReport(), Strings(Lang.EN))
        assertTrue(findings.isNotEmpty())
        assertTrue(findings.any { it.id.startsWith("DEV-") })
        assertTrue(findings.any { it.id.startsWith("APP-") })
        val severities = findings.map { it.severity.ordinal }
        assertEquals(severities.sortedDescending(), severities)
    }

    @Test fun findingFiltersWork() {
        val findings = allFindings(sampleReport(), Strings(Lang.EN))
        val deviceOnly = filterFindings(findings, null, "DEV-")
        assertTrue(deviceOnly.all { it.id.startsWith("DEV-") })
        val highOnly = filterFindings(findings, Severity.HIGH, null)
        assertTrue(highOnly.all { it.severity == Severity.HIGH })
        assertEquals(findings.size, filterFindings(findings, null, null).size)
    }

    @Test fun severityCountsAddUp() {
        val findings = allFindings(sampleReport(), Strings(Lang.BN))
        assertEquals(findings.size, severityCounts(findings).values.sum())
    }

    @Test fun reportLinesContainRealDataBothLanguages() {
        val report = sampleReport()
        for (lang in Lang.entries) {
            val s = Strings(lang)
            val lines = reportLines(report, allFindings(report, s), s, 1_700_000_000_000)
            assertTrue(lines.any { it.contains("${report.score}/100") })
            assertTrue(lines.any { it.contains("SafePhone BD") })
            assertTrue(lines.size > 10)
        }
    }

    @Test fun paginationSplitsLines() {
        val lines = (1..100).map { "line $it" }
        val pages = paginate(lines, 30)
        assertEquals(4, pages.size)
        assertEquals(100, pages.sumOf { it.size })
        assertEquals(1, paginate(emptyList(), 30).size)
    }
}
