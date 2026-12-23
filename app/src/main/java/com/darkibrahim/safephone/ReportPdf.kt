/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

import android.content.Context
import android.content.Intent
import android.graphics.Paint
import android.graphics.pdf.PdfDocument
import androidx.core.content.FileProvider
import java.io.File
import java.text.DateFormat
import java.util.Date

/**
 * Detailed scan report (Phase 5). The report is built only from the
 * latest in-memory scan plus saved history summaries — details of old
 * scans are never invented, because history stores only time/score/counts.
 */

fun allFindings(report: Report, s: Strings): List<SecurityFinding> {
    val appFindings = report.apps.flatMap { app ->
        app.reasons.map { FindingMeta.fromAppReason(it, app.pkg, s) }
    }
    val deviceFindings = report.issues.map { FindingMeta.fromIssue(it, s) }
    return (deviceFindings + appFindings)
        .sortedWith(compareByDescending<SecurityFinding> { it.severity.ordinal }
            .thenByDescending { it.points })
}

fun filterFindings(
    findings: List<SecurityFinding>,
    severity: Severity?,
    categoryPrefix: String?
): List<SecurityFinding> = findings.filter { f ->
    (severity == null || f.severity == severity) &&
        (categoryPrefix == null || f.id.startsWith(categoryPrefix))
}

fun severityCounts(findings: List<SecurityFinding>): Map<Severity, Int> =
    Severity.entries.associateWith { sev -> findings.count { it.severity == sev } }

/** Pure report text lines; unit-tested without Android. */
fun reportLines(
    report: Report,
    findings: List<SecurityFinding>,
    s: Strings,
    generatedAtMillis: Long
): List<String> {
    val lines = mutableListOf<String>()
    lines += s.appName + " — " + s.reportTitle
    lines += s.developerLine + " · " + s.versionLine
    lines += DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT)
        .format(Date(generatedAtMillis))
    lines += ""
    lines += s.scoreTitle + ": ${report.score}/100"
    lines += s.separateScores(report.breakdown.configScore, report.breakdown.appRiskScore)
    lines += s.deductionLine(report.breakdown.issueDeduction, report.breakdown.appDeduction)
    lines += s.riskCounts(
        report.breakdown.highRiskApps,
        report.breakdown.mediumRiskApps,
        report.breakdown.lowRiskApps
    )
    lines += s.scannedApps(report.scannedCount)
    lines += s.systemExcluded(report.systemExcludedCount)
    lines += ""
    lines += s.findingsTitle + " (${findings.size})"
    for (f in findings) {
        lines += "[${f.id}] ${s.severityText(f.severity)} · ${f.category} · " +
            "${s.confidenceLine(f.confidence)} · ${s.sourceText(f.source)}"
        lines += "  " + f.explanation
        if (f.evidence.isNotBlank()) lines += "  " + f.evidence
        lines += "  -> " + f.recommendedAction
    }
    lines += ""
    lines += s.offlineNote
    lines += s.scopeText
    return lines
}

/** Split lines into pages of at most [perPage] lines (pure, tested). */
fun paginate(lines: List<String>, perPage: Int): List<List<String>> {
    require(perPage > 0) { "perPage must be positive" }
    if (lines.isEmpty()) return listOf(emptyList())
    return lines.chunked(perPage)
}

/**
 * Render the report to a real PDF with Android PdfDocument.
 * Text uses the active language; Bengali rendering depends on the
 * device's system fonts and is verified in the phone test.
 */
/** Delete every generated report PDF from the app cache. */
fun deleteReportPdfs(context: Context) {
    val dir = File(context.cacheDir, "reports")
    runCatching {
        dir.listFiles()?.forEach { runCatching { it.delete() } }
    }
}

fun writeReportPdf(context: Context, lines: List<String>): File {
    // Phase 6: old reports contain package names and findings; do not
    // let them accumulate in the cache. Only the newest report exists.
    deleteReportPdfs(context)
    val dir = File(context.cacheDir, "reports").apply { mkdirs() }
    val file = File(dir, "safephone-report-${System.currentTimeMillis()}.pdf")
    val pageWidth = 595 // A4 at 72dpi
    val pageHeight = 842
    val margin = 42f
    val titlePaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { textSize = 17f; isFakeBoldText = true }
    val bodyPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { textSize = 11.5f }
    val maxWidth = pageWidth - margin * 2

    // Wrap long lines to the page width using real text measurement.
    fun wrap(line: String, paint: Paint): List<String> {
        if (line.isBlank()) return listOf("")
        val out = mutableListOf<String>()
        var rest = line
        while (rest.isNotEmpty()) {
            var count = paint.breakText(rest, true, maxWidth, null)
            if (count <= 0) count = 1
            if (count >= rest.length) {
                out += rest
                break
            }
            val cut = rest.lastIndexOf(' ', count).takeIf { it > count / 2 } ?: count
            out += rest.substring(0, cut).trimEnd()
            rest = rest.substring(cut).trimStart()
        }
        return out
    }

    val wrapped = lines.flatMapIndexed { index, line ->
        wrap(line, if (index == 0) titlePaint else bodyPaint)
    }
    val lineHeight = 16f
    val perPage = ((pageHeight - margin * 2) / lineHeight).toInt().coerceAtLeast(1)
    val pages = paginate(wrapped, perPage)

    val document = PdfDocument()
    try {
        pages.forEachIndexed { pageIndex, pageLines ->
            val info = PdfDocument.PageInfo.Builder(pageWidth, pageHeight, pageIndex + 1).create()
            val page = document.startPage(info)
            var y = margin + lineHeight
            pageLines.forEachIndexed { i, line ->
                val paint = if (pageIndex == 0 && i == 0) titlePaint else bodyPaint
                page.canvas.drawText(line, margin, y, paint)
                y += lineHeight
            }
            document.finishPage(page)
        }
        file.outputStream().use { document.writeTo(it) }
    } finally {
        document.close()
    }
    return file
}

/** Share a generated report through the Android Sharesheet. */
fun shareReport(context: Context, file: File, chooserTitle: String) {
    val uri = FileProvider.getUriForFile(
        context, context.packageName + ".fileprovider", file
    )
    val intent = Intent(Intent.ACTION_SEND).apply {
        type = "application/pdf"
        putExtra(Intent.EXTRA_STREAM, uri)
        addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    }
    context.startActivity(Intent.createChooser(intent, chooserTitle))
}
