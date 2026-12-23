/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { redact, ENGINE_VERSION } from "./tools.js";
import type { AnalysisResult, Finding, LocalizedText, Severity } from "./types.js";

/** Risk Prioritization Queue (Feature Expansion increment 2).
 *
 * Takes findings from the existing web tools (shared schema v1.0.0) and
 * produces ONE fix-first queue: what to fix first, second, third.
 *
 * Priority formula (explainable, deterministic, no invented CVSS or
 * exploitability claims — only data the findings actually carry):
 *
 *   score = severityBase + min(19, confidencePoints + exposurePoints
 *           + recurrencePoints + intelPoints)        (range 0–99)
 *
 *   severityBase      CRITICAL 80 · HIGH 60 · MEDIUM 40 · LOW 20 · INFO 0
 *   confidencePoints  round(9 × confidence/100)     (0–9)
 *   exposurePoints    5 = internet-facing or credential context
 *                     3 = source-code / file context
 *                     0 = no exposure signal in the finding
 *   recurrencePoints  min(5, (occurrences − 1) × 3) after deduplication
 *   intelPoints       Phase 16, only from imported dataset evidence:
 *                     5 = CISA KEV known-exploited
 *                     3 = CVSS ≥ 9.0, 2 = CVSS ≥ 7.0 (not KEV)
 *                     0 = no intel match
 *
 * The bonuses are capped at 19 in total, so a severity band can
 * never overtake the band above it: any CRITICAL outranks any HIGH,
 * and so on. Within a band, higher confidence, exposed context,
 * repeated sightings and known exploitation move an item up. This
 * is a triage ordering for the user, not a measured risk
 * probability. CVSS/KEV values come only from datasets MD imported;
 * nothing is invented when no dataset is loaded.
 *
 * Deduplication: identical findings (same rule + reference + evidence)
 * seen across tools or repeated runs collapse into one queue item with
 * an occurrence count. Grouping: findings whose remediation text is
 * identical share one fix action, so they form one queue group ranked
 * by its highest-priority item.
 *
 * Privacy: evidence and reference values pass through the same
 * redaction as every other tool before entering the queue, so a
 * secret value can never ride into the queue or its exports. */

export type Effort = "quick" | "moderate" | "deeper";

export interface PriorityFactors {
  severityBase: number;
  confidencePoints: number;
  exposurePoints: number;
  recurrencePoints: number;
  intelPoints: number;
}

export interface PriorityInfo {
  score: number;
  effort: Effort;
  occurrences: number;
  factors: PriorityFactors;
  why: LocalizedText;
}

export interface QueueItem {
  finding: Finding;
  priority: PriorityInfo;
  scanners: string[];
}

export interface QueueGroup {
  rank: number;
  score: number;
  effort: Effort;
  remediation: LocalizedText;
  why: LocalizedText;
  items: QueueItem[];
}

export interface RiskQueue {
  groups: QueueGroup[];
  items: QueueItem[];
  stats: {
    inputFindings: number;
    accepted: number;
    rejected: number;
    duplicatesRemoved: number;
    groupCount: number;
    actionable: number;
  };
  generatedAt: string;
}

const SEVERITY_BASE: Record<Severity, number> = {
  CRITICAL: 80, HIGH: 60, MEDIUM: 40, LOW: 20, INFO: 0,
};
const SEVERITIES: Severity[] = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];

/* Internet-facing or credential context: reachable/usable by an
 * attacker without first getting code or file access. */
const EXPOSED_CATEGORIES = new Set([
  "cors", "cookie", "http-header", "web-config",
  "dns-spf", "dns-dmarc", "dns-dkim", "certificate",
  "password", "hardcoded-secret", "cross-file",
  "url", "phishing", "scam", "tls",
]);
const EXPOSED_KINDS = new Set(["url", "domain", "header", "certificate", "record", "api"]);
/* Source-code / file context: real, but fixing or exploiting it
 * normally needs code, deployment or file access first. */
const CODE_CATEGORIES = new Set([
  "sql-injection", "command-injection", "code-injection", "xss",
  "path-traversal", "weak-crypto", "unsafe-deserialization",
  "tls-verification", "ssrf", "unsafe-memory", "dangerous-shell",
  "weak-config", "file-upload", "xxe", "dependency", "taint-flow",
  "file-identity", "integrity",
]);

export function exposurePoints(finding: Finding): number {
  if (EXPOSED_CATEGORIES.has(finding.category)) return 5;
  if (EXPOSED_KINDS.has(finding.reference.kind)) return 5;
  if (CODE_CATEGORIES.has(finding.category)) return 3;
  if (finding.reference.kind === "source" || finding.reference.kind === "file") return 3;
  return 0;
}

/** Effort hint, honestly derived from the fix type only. It is an
 * estimate label, never a time promise. */
export function effortFor(finding: Finding): Effort {
  const c = finding.category;
  if (["http-header", "cookie", "cors", "web-config",
    "dns-spf", "dns-dmarc", "dns-dkim", "password",
    "url", "phishing", "scam"].includes(c)) return "quick";
  if (["certificate", "integrity", "file-identity", "dependency",
    "hardcoded-secret", "cross-file", "weak-config"].includes(c)) return "moderate";
  if (CODE_CATEGORIES.has(c)) return "deeper";
  return "moderate";
}

const EFFORT_RANK: Record<Effort, number> = { quick: 0, moderate: 1, deeper: 2 };

/** Phase 16 intel bonus: only from imported-dataset evidence on the
 * finding (KEV known-exploited, or recorded CVSS). */
export function intelPoints(finding: Finding): number {
  const intel = finding.intel;
  if (!intel) return 0;
  if (intel.knownExploited) return 5;
  if (typeof intel.cvssScore === "number") {
    if (intel.cvssScore >= 9) return 3;
    if (intel.cvssScore >= 7) return 2;
  }
  return 0;
}

export function priorityFactors(finding: Finding, occurrences = 1): PriorityFactors {
  return {
    severityBase: SEVERITY_BASE[finding.severity],
    confidencePoints: Math.round(9 * Math.min(100, Math.max(0, finding.confidence)) / 100),
    exposurePoints: exposurePoints(finding),
    recurrencePoints: Math.min(5, Math.max(0, occurrences - 1) * 3),
    intelPoints: intelPoints(finding),
  };
}

export function priorityScore(finding: Finding, occurrences = 1): number {
  const f = priorityFactors(finding, occurrences);
  const bonus = Math.min(19,
    f.confidencePoints + f.exposurePoints + f.recurrencePoints + f.intelPoints);
  return f.severityBase + bonus;
}

function whyText(finding: Finding, factors: PriorityFactors, score: number, occurrences: number): LocalizedText {
  const exposureEn = factors.exposurePoints === 5
    ? "internet-facing/credential context"
    : factors.exposurePoints === 3 ? "code/file context" : "no exposure bonus";
  const exposureBn = factors.exposurePoints === 5
    ? "ইন্টারনেট-মুখী/credential প্রসঙ্গ"
    : factors.exposurePoints === 3 ? "code/ফাইল প্রসঙ্গ" : "exposure bonus নেই";
  const recurEn = occurrences > 1 ? `, seen ${occurrences} times (+${factors.recurrencePoints})` : "";
  const recurBn = occurrences > 1 ? `, ${occurrences} বার দেখা গেছে (+${factors.recurrencePoints})` : "";
  const intelEn = factors.intelPoints > 0
    ? (finding.intel?.knownExploited
      ? ` + known-exploited (CISA KEV) (+${factors.intelPoints})`
      : ` + CVSS ${finding.intel?.cvssScore} (+${factors.intelPoints})`)
    : "";
  const intelBn = factors.intelPoints > 0
    ? (finding.intel?.knownExploited
      ? ` + পরিচিতভাবে exploited (CISA KEV) (+${factors.intelPoints})`
      : ` + CVSS ${finding.intel?.cvssScore} (+${factors.intelPoints})`)
    : "";
  const rawBonus = factors.confidencePoints + factors.exposurePoints
    + factors.recurrencePoints + factors.intelPoints;
  const capEn = rawBonus > 19 ? " (bonus capped at 19)" : "";
  const capBn = rawBonus > 19 ? " (bonus সর্বোচ্চ 19)" : "";
  return {
    en: `${finding.severity} severity (base ${factors.severityBase}) + confidence ${finding.confidence}% (+${factors.confidencePoints}) + ${exposureEn} (+${factors.exposurePoints})${recurEn}${intelEn}${capEn} = ${score}. Fix higher scores first.`,
    bn: `${finding.severity} মাত্রা (ভিত্তি ${factors.severityBase}) + আস্থা ${finding.confidence}% (+${factors.confidencePoints}) + ${exposureBn} (+${factors.exposurePoints})${recurBn}${intelBn}${capBn} = ${score}। বেশি score আগে ঠিক করুন।`,
  };
}

/* ---------------- validation ---------------- */

function isPriorityRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function isLocalized(v: unknown): v is LocalizedText {
  return isPriorityRecord(v) && typeof v.bn === "string" && v.bn.length > 0
    && typeof v.en === "string" && v.en.length > 0;
}

/** Validate one raw finding against the shared-schema essentials.
 * Returns a sanitized copy (evidence/reference redacted) or null when
 * malformed — malformed input is rejected, never guessed at. */
export function validateFinding(raw: unknown): Finding | null {
  if (!isPriorityRecord(raw)) return null;
  if (typeof raw.findingId !== "string" || !/^[A-Z]{2,5}-[A-Z0-9]{3,}$/.test(raw.findingId)) return null;
  if (typeof raw.scannerId !== "string" || !raw.scannerId) return null;
  if (typeof raw.category !== "string" || !raw.category) return null;
  if (typeof raw.severity !== "string" || !SEVERITIES.includes(raw.severity as Severity)) return null;
  if (typeof raw.confidence !== "number" || !Number.isFinite(raw.confidence)
    || raw.confidence < 0 || raw.confidence > 100) return null;
  if (!isPriorityRecord(raw.reference)
    || typeof raw.reference.kind !== "string" || !raw.reference.kind
    || typeof raw.reference.value !== "string") return null;
  if (typeof raw.evidence !== "string") return null;
  if (!isLocalized(raw.explanation) || !isLocalized(raw.remediation)) return null;
  const line = typeof raw.reference.line === "number" && raw.reference.line >= 1
    ? Math.floor(raw.reference.line) : undefined;
  const column = typeof raw.reference.column === "number" && raw.reference.column >= 1
    ? Math.floor(raw.reference.column) : undefined;
  return {
    findingId: raw.findingId,
    scannerId: raw.scannerId,
    category: raw.category,
    severity: raw.severity as Severity,
    confidence: Math.round(raw.confidence),
    reference: {
      kind: raw.reference.kind,
      value: redact(raw.reference.value).slice(0, 2048),
      ...(line ? { line } : {}),
      ...(column ? { column } : {}),
    },
    evidence: redact(raw.evidence),
    explanation: { bn: raw.explanation.bn, en: raw.explanation.en },
    remediation: { bn: raw.remediation.bn, en: raw.remediation.en },
    engineVersion: typeof raw.engineVersion === "string" && raw.engineVersion
      ? raw.engineVersion : ENGINE_VERSION,
    ...(typeof raw.source === "string" ? { source: raw.source } : {}),
    ...(typeof raw.code === "string" ? { code: raw.code } : {}),
    ...(typeof raw.ruleId === "string" ? { ruleId: raw.ruleId } : {}),
    ...(typeof raw.language === "string" ? { language: raw.language } : {}),
    ...(typeof raw.analyzerVersion === "string" ? { analyzerVersion: raw.analyzerVersion } : {}),
    ...(isPriorityRecord(raw.intel) ? {
      intel: {
        ...(typeof raw.intel.cveId === "string"
          && /^CVE-\d{4}-\d{4,}$/i.test(raw.intel.cveId)
          ? { cveId: raw.intel.cveId.toUpperCase() } : {}),
        ...(typeof raw.intel.cvssScore === "number"
          && raw.intel.cvssScore >= 0 && raw.intel.cvssScore <= 10
          ? { cvssScore: raw.intel.cvssScore } : {}),
        ...(raw.intel.knownExploited === true ? { knownExploited: true } : {}),
        ...(typeof raw.intel.dataset === "string"
          ? { dataset: redact(raw.intel.dataset).slice(0, 256) } : {}),
      },
    } : {}),
  };
}

/* ---------------- queue building ---------------- */

function dedupKey(f: Finding): string {
  return [f.findingId, f.reference.kind, f.reference.value,
    f.reference.line ?? "", f.reference.column ?? "", f.evidence].join("|");
}

function compareItems(a: QueueItem, b: QueueItem): number {
  if (b.priority.score !== a.priority.score) return b.priority.score - a.priority.score;
  if (b.finding.confidence !== a.finding.confidence) {
    return b.finding.confidence - a.finding.confidence;
  }
  if (b.priority.occurrences !== a.priority.occurrences) {
    return b.priority.occurrences - a.priority.occurrences;
  }
  return a.finding.findingId.localeCompare(b.finding.findingId)
    || a.finding.reference.value.localeCompare(b.finding.reference.value);
}

/** Build the fix-first queue from session results (shared schema).
 * Accepts an array of results, a single result, or anything else —
 * malformed findings are counted as rejected, never crash the queue. */
export function buildRiskQueue(input: unknown): RiskQueue {
  const results: unknown[] = Array.isArray(input) ? input
    : isPriorityRecord(input) && Array.isArray(input.findings) ? [input] : [];

  let inputFindings = 0;
  let rejected = 0;
  const byKey = new Map<string, { finding: Finding; occurrences: number; scanners: Set<string> }>();

  for (const result of results) {
    if (!isPriorityRecord(result) || !Array.isArray(result.findings)) continue;
    for (const raw of result.findings) {
      inputFindings++;
      const finding = validateFinding(raw);
      if (!finding) { rejected++; continue; }
      const key = dedupKey(finding);
      const existing = byKey.get(key);
      if (existing) {
        existing.occurrences++;
        existing.scanners.add(finding.scannerId);
        // Keep the strongest sighting of the identical finding.
        if (SEVERITY_BASE[finding.severity] > SEVERITY_BASE[existing.finding.severity]
          || (finding.severity === existing.finding.severity
            && finding.confidence > existing.finding.confidence)) {
          existing.finding = finding;
        }
      } else {
        byKey.set(key, { finding, occurrences: 1, scanners: new Set([finding.scannerId]) });
      }
    }
  }

  const items: QueueItem[] = [...byKey.values()].map(({ finding, occurrences, scanners }) => {
    const factors = priorityFactors(finding, occurrences);
    const score = priorityScore(finding, occurrences);
    return {
      finding,
      scanners: [...scanners].sort(),
      priority: {
        score,
        effort: effortFor(finding),
        occurrences,
        factors,
        why: whyText(finding, factors, score, occurrences),
      },
    };
  }).sort(compareItems);

  /* Group by identical remediation = one fix action clears them all. */
  const groupMap = new Map<string, QueueItem[]>();
  for (const item of items) {
    const key = item.finding.remediation.en.trim().toLowerCase();
    const group = groupMap.get(key);
    if (group) group.push(item); else groupMap.set(key, [item]);
  }
  const groups: QueueGroup[] = [...groupMap.values()]
    .map((groupItems) => {
      const top = groupItems[0];
      const effort = groupItems.reduce<Effort>(
        (acc, i) => (EFFORT_RANK[i.priority.effort] > EFFORT_RANK[acc]
          ? i.priority.effort : acc), "quick");
      const why: LocalizedText = groupItems.length > 1
        ? {
          en: `${top.priority.why.en} ${groupItems.length} findings share this one fix, so a single change clears them all.`,
          bn: `${top.priority.why.bn} ${groupItems.length}টি finding-এর সমাধান একই, তাই একবার বদলালেই সবগুলো যাবে।`,
        }
        : top.priority.why;
      return {
        rank: 0,
        score: top.priority.score,
        effort,
        remediation: top.finding.remediation,
        why,
        items: groupItems,
      };
    })
    .sort((a, b) => compareItems(a.items[0], b.items[0])
      || b.items.length - a.items.length);
  groups.forEach((g, i) => { g.rank = i + 1; });

  return {
    groups,
    items,
    stats: {
      inputFindings,
      accepted: inputFindings - rejected,
      rejected,
      duplicatesRemoved: (inputFindings - rejected) - items.length,
      groupCount: groups.length,
      actionable: items.filter((i) => i.finding.severity !== "INFO").length,
    },
    generatedAt: new Date().toISOString(),
  };
}

/** The queue as a shared-schema result: findings in fix-first order,
 * each annotated with the optional `priority` extension object
 * (schema/result.schema.json, backward-compatible addition). */
export function queueToResult(queue: RiskQueue): AnalysisResult {
  const rankOf = new Map<QueueItem, number>();
  for (const group of queue.groups) {
    for (const item of group.items) rankOf.set(item, group.rank);
  }
  const worst = queue.items.reduce<Severity>(
    (acc, i) => (SEVERITY_BASE[i.finding.severity] > SEVERITY_BASE[acc]
      ? i.finding.severity : acc), "INFO");
  return {
    schemaVersion: "1.0.0",
    scannerId: "web-risk-priority",
    engineVersion: ENGINE_VERSION,
    generatedAt: queue.generatedAt,
    summary: { findingCount: queue.items.length, level: worst },
    details: {
      formula: "severityBase(80/60/40/20/0) + min(19, confidence(0-9) + exposure(0/3/5) + recurrence(0-5) + intel(0/2/3/5 KEV/CVSS))",
      groups: String(queue.stats.groupCount),
      duplicatesRemoved: String(queue.stats.duplicatesRemoved),
      rejected: String(queue.stats.rejected),
    },
    findings: queue.items.map((item) => ({
      ...item.finding,
      priority: {
        score: item.priority.score,
        rank: rankOf.get(item) ?? 0,
        effort: item.priority.effort,
        occurrences: item.priority.occurrences,
        why: item.priority.why,
      },
    })) as Finding[],
  };
}
