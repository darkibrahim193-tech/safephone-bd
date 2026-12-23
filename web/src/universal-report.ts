/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import type {
  UniversalFinding, UniversalScanResult,
} from "./universal.js";
import { UNIVERSAL_VERSION } from "./universal.js";
import type { Severity } from "./types.js";
import { WATERMARK, ownershipMetadata } from "./ownership.js";

/** Phase 57 — consolidated Universal Scan reporting.
 * JSON / SARIF 2.1.0 / CSV / HTML / PDF from the normalized
 * finding set. SARIF is structurally validated by tests; the
 * official SARIF validator is not available offline and that
 * limitation is stated in every report. Evidence is already
 * redacted upstream and is never un-redacted here. */

export const SARIF_VALIDATION_NOTE =
  "SARIF 2.1.0 structure validated by project tests "
  + "(runs/tool/driver/rules/results/locations/partialFingerprints); "
  + "the official SARIF validator is unavailable offline.";

function findingRow(f: UniversalFinding) {
  return {
    findingId: f.findingId,
    ruleId: f.ruleId,
    analyzer: f.analyzer,
    contributingAnalyzers: f.contributingAnalyzers,
    language: f.language,
    kind: f.kind,
    file: f.file,
    line: f.line,
    column: f.column,
    severity: f.severity,
    confidence: f.confidence,
    validationStatus: f.validationStatus,
    cwe: f.cwe,
    owasp: f.owasp,
    category: f.category,
    affectedResource: f.affectedResource,
    evidence: f.evidence,
    description: f.description.en,
    descriptionBn: f.description.bn,
    impact: f.impact.en,
    remediation: f.remediation.en,
    remediationBn: f.remediation.bn,
    references: f.references,
    detectionMethod: f.detectionMethod,
    intel: f.intel,
    mergedFrom: f.mergedFrom,
    mergeExplanation: f.mergeExplanation,
    relatedFindingIds: f.relatedFindingIds,
    cached: f.cached,
  };
}

export function universalExecutiveSummary(
  result: UniversalScanResult,
): string[] {
  const scanned = result.files.filter((f) => !f.skippedReason).length;
  const lines = [
    `Universal scan (${result.mode})${result.cancelled
      ? " — CANCELLED, partial results" : ""}: ${scanned} of `
      + `${result.files.length} file(s) analyzed locally in `
      + `${result.durationMs} ms; nothing was executed, deployed `
      + "or connected to.",
    `Projects detected from file evidence: ${
      result.projects.length
        ? result.projects.map((p) => p.type).join(", ")
        : "none (no manifest/infrastructure evidence supplied)"}.`,
    `Findings: ${result.findings.length} after duplicate `
      + `correlation (${result.duplicates.beforeMerge} before, `
      + `${result.duplicates.merged} merged) — CRITICAL `
      + `${result.severityCounts.CRITICAL}, HIGH `
      + `${result.severityCounts.HIGH}, MEDIUM `
      + `${result.severityCounts.MEDIUM}, LOW `
      + `${result.severityCounts.LOW}, INFO `
      + `${result.severityCounts.INFO}.`,
    `Risk score ${result.risk.score}/100 (${result.risk.level}) — `
      + "transparent factor breakdown in the report; severity and "
      + "confidence are separate inputs, duplicates counted once.",
    result.intelNote + ".",
  ];
  if (result.skipped.length) {
    lines.push(`Skipped ${result.skipped.length} file(s) `
      + "(unsupported/oversized/filtered) — listed, never fake-scanned.");
  }
  return lines;
}

export function universalReportJson(
  result: UniversalScanResult,
): string {
  return JSON.stringify({
    tool: "SafePhone BD Universal Scanning Engine",
    ownership: ownershipMetadata(),
    version: UNIVERSAL_VERSION,
    rulesetVersion: result.rulesetVersion,
    generatedAt: new Date().toISOString(),
    mode: result.mode,
    cancelled: result.cancelled,
    durationMs: result.durationMs,
    executiveSummary: universalExecutiveSummary(result),
    projects: result.projects,
    languageCoverage: result.languageCoverage,
    analyzers: result.analyzers,
    severityCounts: result.severityCounts,
    findingsByLanguage: countBy(result.findings, (f) => f.language),
    findingsByAnalyzer: countBy(result.findings, (f) => f.analyzer),
    dependencyFindings: result.findings
      .filter((f) => f.kind === "dependency").map(findingRow),
    infrastructureFindings: result.findings
      .filter((f) => f.kind === "infra").map(findingRow),
    duplicateCorrelation: result.duplicates,
    risk: result.risk,
    findings: result.findings.map(findingRow),
    skipped: result.skipped,
    unsupported: result.unsupported,
    cacheStats: result.cacheStats,
    intelNote: result.intelNote,
    sarifValidation: SARIF_VALIDATION_NOTE,
    limitations: result.limitations,
  }, null, 2);
}

function countBy<T>(
  items: T[], key: (item: T) => string,
): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const item of items) counts[key(item)] = (counts[key(item)] ?? 0) + 1;
  return counts;
}

const SARIF_LEVEL: Record<Severity, string> = {
  CRITICAL: "error", HIGH: "error", MEDIUM: "warning",
  LOW: "note", INFO: "none",
};
const SECURITY_SEVERITY: Record<Severity, string> = {
  CRITICAL: "9.5", HIGH: "8.0", MEDIUM: "5.5", LOW: "3.0", INFO: "1.0",
};

export function universalReportSarif(
  result: UniversalScanResult,
): string {
  const ruleIds = [...new Set(result.findings.map((f) => f.ruleId))];
  const rules = ruleIds.map((id) => {
    const sample = result.findings.find((f) => f.ruleId === id)!;
    return {
      id,
      name: id.replace(/[^A-Za-z0-9]/g, ""),
      shortDescription: { text: `${id} (${sample.category})` },
      fullDescription: { text: sample.description.en },
      help: { text: sample.remediation.en },
      properties: {
        tags: ["security", sample.language,
          ...(sample.cwe ? [sample.cwe] : [])],
        "security-severity": SECURITY_SEVERITY[sample.severity],
      },
    };
  });
  const results = result.findings.map((f) => ({
    ruleId: f.ruleId,
    level: SARIF_LEVEL[f.severity],
    message: {
      text: `${f.ruleId} ${f.severity} (${f.validationStatus}, `
        + `confidence ${f.confidence}%): ${f.evidence} — `
        + f.remediation.en,
    },
    locations: [{
      physicalLocation: {
        artifactLocation: { uri: f.file },
        ...(f.line ? {
          region: {
            startLine: f.line,
            ...(f.column ? { startColumn: f.column } : {}),
          },
        } : {}),
      },
    }],
    partialFingerprints: {
      "safephoneFindingId/v1": f.findingId,
    },
    properties: {
      analyzer: f.analyzer,
      contributingAnalyzers: f.contributingAnalyzers,
      language: f.language,
      kind: f.kind,
      severity: f.severity,
      confidence: f.confidence,
      validationStatus: f.validationStatus,
      cwe: f.cwe,
      owasp: f.owasp,
      affectedResource: f.affectedResource,
      detectionMethod: f.detectionMethod,
      mergedFrom: f.mergedFrom,
      mergeExplanation: f.mergeExplanation,
    },
  }));
  return JSON.stringify({
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "SafePhone BD Universal Scanning Engine",
          version: UNIVERSAL_VERSION,
          informationUri: "https://darkibrahim193-tech.github.io/",
          properties: { ownership: ownershipMetadata() },
          rules,
        },
      },
      results,
      properties: {
        mode: result.mode,
        cancelled: result.cancelled,
        riskScore: result.risk.score,
        riskLevel: result.risk.level,
        duplicateCorrelation: result.duplicates,
        projects: result.projects.map((p) => p.type),
        sarifValidation: SARIF_VALIDATION_NOTE,
        limitations: result.limitations,
      },
    }],
  }, null, 2);
}

function csvCell(value: unknown): string {
  const s = String(value ?? "");
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export function universalReportCsv(
  result: UniversalScanResult,
): string {
  const header = [
    "finding_id", "rule_id", "analyzer", "language", "kind",
    "file", "line", "column", "severity", "confidence",
    "validation_status", "cwe", "owasp", "affected_resource",
    "evidence", "description", "remediation", "detection_method",
    "contributing_analyzers", "merged_from",
  ];
  const rows = result.findings.map((f) => [
    f.findingId, f.ruleId, f.analyzer, f.language, f.kind,
    f.file, f.line ?? "", f.column ?? "", f.severity, f.confidence,
    f.validationStatus, f.cwe ?? "", f.owasp ?? "",
    f.affectedResource ?? "", f.evidence, f.description.en,
    f.remediation.en, f.detectionMethod,
    f.contributingAnalyzers.join(";"), f.mergedFrom.join(";"),
  ].map(csvCell).join(","));
  return [header.join(","), ...rows].join("\n") + "\n";
}

function escapeHtml(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

export function universalReportHtml(
  result: UniversalScanResult,
): string {
  const summary = universalExecutiveSummary(result)
    .map((line) => `<li>${escapeHtml(line)}</li>`).join("");
  const coverage = result.languageCoverage.map((c) =>
    `<tr><td>${escapeHtml(c.language)}</td><td>${c.files}</td>`
    + `<td>${c.loc}</td><td>${c.findings}</td></tr>`).join("");
  const factors = result.risk.factors.map((f) =>
    `<tr><td>${escapeHtml(f.factor)}</td><td>${f.points}</td>`
    + `<td>${escapeHtml(f.detail)}</td></tr>`).join("");
  const rows = result.findings.map((f) =>
    `<tr><td>${escapeHtml(f.ruleId)}</td>`
    + `<td>${escapeHtml(f.file)}${f.line ? `:${f.line}` : ""}</td>`
    + `<td>${escapeHtml(f.severity)}</td>`
    + `<td>${escapeHtml(f.validationStatus)} ${f.confidence}%</td>`
    + `<td>${escapeHtml(f.cwe ?? "—")}</td>`
    + `<td>${escapeHtml(f.analyzer)}</td>`
    + `<td>${escapeHtml(f.evidence)}</td>`
    + `<td>${escapeHtml(f.remediation.en)}</td></tr>`).join("\n");
  const priorities = result.risk.priorities.map((p, i) =>
    `<li>#${i + 1} ${escapeHtml(p.ruleId)} `
    + `${escapeHtml(p.file)}${p.line ? `:${p.line}` : ""} `
    + `(${p.severity}, priority ${p.priorityScore}) — `
    + `${escapeHtml(p.rationale)}</li>`).join("");
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="author" content="DARK IBRAHIM">
<meta name="copyright" content="Copyright (c) 2026 DARK IBRAHIM. All rights reserved. License: CUSTOM-PROPRIETARY.">
<title>SafePhone BD Universal Scan Report</title>
<style>body{font-family:system-ui,sans-serif;background:#0b0b10;color:#f2f2f5;margin:0;padding:20px}
h1{font-size:20px}.card{background:#15151d;border:1px solid #e1062c55;border-radius:12px;padding:14px;margin:12px 0;overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{border-bottom:1px solid #333;padding:6px;text-align:left;vertical-align:top}
.muted{color:#aaa}</style></head><body>
<h1>SafePhone BD — Universal Scan Report</h1>
<p class="muted">Mode: ${escapeHtml(result.mode)}${result.cancelled
    ? " · CANCELLED (partial)" : ""} · Risk ${result.risk.score}/100
(${result.risk.level}) · Engine ${UNIVERSAL_VERSION}</p>
<div class="card"><strong>Executive summary</strong><ul>${summary}</ul></div>
<div class="card"><strong>Language coverage (measured)</strong>
<table><thead><tr><th>Language</th><th>Files</th><th>LOC</th>
<th>Findings</th></tr></thead><tbody>${coverage}</tbody></table></div>
<div class="card"><strong>Risk score factors</strong>
<table><thead><tr><th>Factor</th><th>Points</th><th>Explanation</th>
</tr></thead><tbody>${factors}</tbody></table>
${result.risk.chains.length
    ? `<p>${result.risk.chains.map(escapeHtml).join("<br>")}</p>` : ""}
</div>
<div class="card"><strong>Remediation priorities</strong>
<ol>${priorities || "<li>No findings to prioritize.</li>"}</ol></div>
<div class="card"><strong>Findings</strong>
<table><thead><tr><th>Rule</th><th>Location</th><th>Severity</th>
<th>Validation</th><th>CWE</th><th>Analyzer</th>
<th>Evidence (redacted)</th><th>Remediation</th></tr></thead>
<tbody>${rows
    || '<tr><td colspan="8">No findings in supplied files.</td></tr>'}
</tbody></table></div>
<div class="card"><strong>Duplicate correlation:</strong>
${result.duplicates.beforeMerge} before → ${result.duplicates.afterMerge}
after (${result.duplicates.merged} merged).
<ul>${result.duplicates.explanations
    .map((e) => `<li>${escapeHtml(e)}</li>`).join("")}</ul>
<strong>Limitations</strong><ul>${result.limitations
    .map((l) => `<li>${escapeHtml(l)}</li>`).join("")}</ul>
<p class="muted">${escapeHtml(SARIF_VALIDATION_NOTE)}</p></div>
<p class="muted">Static local analysis only — nothing was executed,
deployed or connected to. Secrets are redacted.</p>
<footer class="muted" style="border-top:1px solid #333;padding-top:10px">
${WATERMARK} SafePhone BD v2.0.0 · License: CUSTOM-PROPRIETARY ·
https://darkibrahim193-tech.github.io/</footer>
</body></html>`;
}

/* Zero-dependency PDF 1.4 writer (same approach as Phase 45+). */
export function universalReportPdf(
  result: UniversalScanResult,
): Uint8Array {
  const lines: string[] = [
    "SafePhone BD - Universal Scan Report",
    `Mode: ${result.mode}${result.cancelled ? " (CANCELLED, partial)" : ""}`
      + `  Risk: ${result.risk.score}/100 (${result.risk.level})`,
    `CRITICAL ${result.severityCounts.CRITICAL}  `
      + `HIGH ${result.severityCounts.HIGH}  `
      + `MEDIUM ${result.severityCounts.MEDIUM}  `
      + `LOW ${result.severityCounts.LOW}  `
      + `INFO ${result.severityCounts.INFO}`,
    "",
    "Executive summary:",
    ...universalExecutiveSummary(result).map((l) => `- ${l}`),
    "",
    "Language coverage (measured):",
    ...result.languageCoverage.map((c) =>
      `- ${c.language}: ${c.files} file(s), ${c.loc} LOC, `
      + `${c.findings} finding(s)`),
    "",
    "Risk factors:",
    ...result.risk.factors.map((f) =>
      `- ${f.factor}: ${f.points} points`),
    "",
    "Findings:",
  ];
  for (const f of result.findings.slice(0, 200)) {
    lines.push(`${f.ruleId} [${f.severity}/${f.validationStatus}] `
      + `${f.file}${f.line ? `:${f.line}` : ""} ${f.cwe ?? ""} `
      + `via ${f.analyzer}`);
    lines.push(`  Evidence: ${f.evidence.slice(0, 150)}`);
    lines.push(`  Fix: ${f.remediation.en.slice(0, 150)}`);
  }
  if (!result.findings.length) {
    lines.push("No findings in supplied files.");
  }
  lines.push("", "Limitations:");
  for (const l of result.limitations) lines.push(`- ${l}`);
  lines.push("", SARIF_VALIDATION_NOTE);
  lines.push("Static local analysis only. Secrets redacted.");
  lines.push("");
  lines.push("(C) DARK IBRAHIM - All Rights Reserved. "
    + "SafePhone BD v2.0.0, License: CUSTOM-PROPRIETARY, "
    + "https://darkibrahim193-tech.github.io/");
  const wrapped: string[] = [];
  for (const line of lines) {
    let rest = line.replace(/[^\x20-\x7E]/g, "?");
    while (rest.length > 105) {
      wrapped.push(rest.slice(0, 105));
      rest = `  ${rest.slice(105)}`;
    }
    wrapped.push(rest);
  }
  const pages: string[][] = [];
  for (let i = 0; i < wrapped.length; i += 46) {
    pages.push(wrapped.slice(i, i + 46));
  }
  if (!pages.length) pages.push(["(empty report)"]);
  const objects: string[] = [];
  const pageIds: number[] = [];
  const fontId = 3 + pages.length * 2;
  pages.forEach((pageLines, pageIndex) => {
    const contentId = 3 + pageIndex * 2;
    const pageId = contentId + 1;
    pageIds.push(pageId);
    const stream = ["BT /F1 9 Tf 40 800 Td 13 TL",
      ...pageLines.map((l) =>
        `(${l.replace(/\\/g, "\\\\").replace(/\(/g, "\\(")
          .replace(/\)/g, "\\)")}) Tj T*`),
      "ET"].join("\n");
    objects[contentId] =
      `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`;
    objects[pageId] = `<< /Type /Page /Parent 2 0 R `
      + `/MediaBox [0 0 595 842] /Contents ${contentId} 0 R `
      + `/Resources << /Font << /F1 ${fontId} 0 R >> >> >>`;
  });
  objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
  objects[2] = `<< /Type /Pages /Kids [${
    pageIds.map((id) => `${id} 0 R`).join(" ")}] /Count ${pages.length} >>`;
  objects[fontId] = "<< /Type /Font /Subtype /Type1 "
    + "/BaseFont /Helvetica >>";
  let pdf = "%PDF-1.4\n";
  const offsets: number[] = [0];
  for (let id = 1; id <= fontId; id++) {
    offsets[id] = pdf.length;
    pdf += `${id} 0 obj\n${objects[id] ?? "<<>>"}\nendobj\n`;
  }
  const xref = pdf.length;
  pdf += `xref\n0 ${fontId + 1}\n0000000000 65535 f \n`;
  for (let id = 1; id <= fontId; id++) {
    pdf += `${String(offsets[id]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${fontId + 1} /Root 1 0 R >>\n`
    + `startxref\n${xref}\n%%EOF`;
  return new TextEncoder().encode(pdf);
}
