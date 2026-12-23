/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

/**
 * Phase 5 navigation: six top-level destinations.
 *
 * Mapping of earlier features (nothing was removed):
 * - Home          dashboard, shortcuts, latest history
 * - Security Scan scan flow + device-settings solutions
 * - App Audit     installed-app audit
 * - URL Checker   link/message check
 * - Reports       scan history, detailed latest report, PDF export/share,
 *                 and File Integrity (file hash check lives here)
 * - Settings      language, theme, threat lists, solutions, about/privacy,
 *                 security education
 */
enum class Destination { HOME, SCAN, APPS, URL, REPORTS, SETTINGS }

object NavLogic {
    /** Bottom-bar tap: go to that destination as a fresh root. */
    fun selectTab(current: List<Destination>, dest: Destination): List<Destination> =
        listOf(dest)

    /** In-screen shortcut: push onto the stack so Back returns here. */
    fun push(current: List<Destination>, dest: Destination): List<Destination> =
        if (current.lastOrNull() == dest) current else current + dest

    /**
     * Back press. Returns the new stack, or null when already at a root
     * destination (the system then applies its normal behaviour: exit).
     */
    fun back(current: List<Destination>): List<Destination>? =
        if (current.size > 1) current.dropLast(1) else null

    fun current(stack: List<Destination>): Destination =
        stack.lastOrNull() ?: Destination.HOME
}

/** Real scan stages, reported by the scanner as work actually happens. */
enum class ScanCategory { PACKAGES, APPS, SETTINGS, SCORING }

enum class CategoryStatus { PENDING, RUNNING, DONE, ERROR }

data class ScanProgress(
    val category: ScanCategory = ScanCategory.PACKAGES,
    val done: Int = 0,
    val total: Int = 0
) {
    /** Real fraction for the app-audit stage; null when not countable. */
    val fraction: Float?
        get() = if (category == ScanCategory.APPS && total > 0) {
            (done.toFloat() / total.toFloat()).coerceIn(0f, 1f)
        } else null
}

fun categoryStatus(
    category: ScanCategory,
    progress: ScanProgress?,
    scanning: Boolean,
    finishedOk: Boolean,
    failed: Boolean
): CategoryStatus {
    if (failed && progress?.category == category) return CategoryStatus.ERROR
    if (finishedOk) return CategoryStatus.DONE
    if (!scanning || progress == null) return CategoryStatus.PENDING
    return when {
        category.ordinal < progress.category.ordinal -> CategoryStatus.DONE
        category == progress.category -> CategoryStatus.RUNNING
        else -> CategoryStatus.PENDING
    }
}
