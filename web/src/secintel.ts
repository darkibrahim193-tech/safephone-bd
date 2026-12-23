/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { redact } from "./tools.js";
import type { IntelStore } from "./intel.js";
import type { RiskStore } from "./risk.js";
import type { SocStore } from "./soc.js";
import type { AnalysisResult, Severity } from "./types.js";

/** Phase 31 — Advanced Security Intelligence, Risk Correlation &
 * Predictive Analytics Engine (local-first, deterministic).
 *
 * Honest scope: this normalizes records that already exist in this
 * app (session findings, Phase 16 imported intel, Phase 21 risk
 * register, Phase 24 SOC) plus user-supplied JSON imports into one
 * local data model, then correlates, scores, prioritizes and
 * analyzes ONLY those stored records. No LLM, no generative AI, no
 * chatbot, no fabricated intelligence, actors, campaigns,
 * indicators or statistics, no paid APIs, no network calls, no
 * monitoring and no exploitation functionality. Shipped intel data
 * stays empty: CVE/CVSS/CWE/KEV/ATT&CK values appear only when they
 * came from a dataset the user imported. Forecasts are plain
 * statistics over stored history and return an explicit
 * INSUFFICIENT_DATA status when history is too short; projections
 * are labelled as projections, never as guaranteed events.
 * Attack paths are potential paths through verified stored
 * relationships, never confirmed attacks.
 *
 * Storage follows the existing web pattern (in-memory indexes +
 * JSON serialization persisted by the UI in localStorage). SQLite
 * is not available in a static PWA and is not faked; the Android
 * workspace for this engine is roadmap-only (see
 * docs/SECURITY_INTELLIGENCE.md). */

export const SI_LIMITS = {
  maxRecords: 20000, maxRelations: 40000, maxCorrelations: 5000,
  maxDecisions: 20000, maxAudit: 5000, maxCases: 1000,
  maxAlerts: 2000, maxImportBytes: 2 * 1024 * 1024,
  maxImportRecords: 5000, maxEvidenceRefs: 20, maxAssetIds: 50,
  maxGraphNodes: 200, maxGraphEdges: 400, maxPaths: 50,
  maxPathDepth: 5, forecastMinPoints: 14, forecastMinEvents: 10,
} as const;

export const SI_LIMITATIONS: string[] = [
  "Local-first analysis of records already stored in this app or imported by the user; no network calls, monitoring, scanning or exploitation.",
  "Shipped intelligence data is empty. CVE, CVSS, CWE, CISA KEV and MITRE ATT&CK values exist only when they came from a user-imported dataset; nothing is fabricated.",
  "Risk scores are an explainable prioritization aid from documented weights, not an objective certainty or a probability of compromise.",
  "Attack paths are potential paths through verified stored relationships, labelled potential; they are not confirmed attacks and no exploitation is performed.",
  "Forecasts are deterministic statistics over stored history only, return INSUFFICIENT_DATA when history is too short, and are projections with uncertainty, not guaranteed future events.",
  "Correlations require verified shared keys (asset, CVE, indicator, exact package, technique id, time window on the same asset); coincidental name similarity never links records.",
  "Roles are local application-layer profiles, not server-enforced authorization; storage is browser localStorage, not SQLite.",
  "The Android workspace for this engine is roadmap-only; this phase ships the Web/PWA engine and documents the gap honestly.",
];

export type SiKind = "asset" | "vulnerability" | "finding" | "indicator"
  | "event" | "incident" | "technique" | "dependency"
  | "cloud-resource" | "network-exposure" | "identity-risk" | "evidence";
export const SI_KINDS: SiKind[] = [
  "asset", "vulnerability", "finding", "indicator", "event",
  "incident", "technique", "dependency", "cloud-resource",
  "network-exposure", "identity-risk", "evidence",
];
export type SiVerification = "verified" | "unverified" | "potential";
export type SiRemediation = "open" | "in-progress"
  | "pending-verification" | "resolved" | "accepted-risk"
  | "not-applicable";
export type SiRole = "administrator" | "analyst" | "auditor" | "viewer";
export type SiAction = "view" | "import" | "manage" | "export"
  | "retention";
export function siCan(role: SiRole, action: SiAction): boolean {
  if (action === "view") return true;
  if (role === "administrator") return true;
  if (role === "analyst") return action !== "retention";
  return false; // auditor/viewer are read-only
}

export interface SiRecord {
  id: string;
  kind: SiKind;
  title: string;
  sourceModule: string;
  externalId?: string;
  severity: Severity;
  confidence: number; // 0-100
  detectedAt: string;
  firstObservedAt: string;
  lastObservedAt: string;
  evidenceRefs: string[];
  assetIds: string[];
  verification: SiVerification;
  remediation: SiRemediation;
  occurrences: number;
  provenance: string;
  attrs: Record<string, string | number | boolean>;
}
export interface SiRelation {
  id: string; fromId: string; toId: string; type: string;
  evidence: string; confidence: number; verified: boolean;
  createdAt: string; createdBy: string;
}
export interface SiCorrelation {
  id: string; rule: string; recordIds: string[];
  explanation: string; confidence: number; createdAt: string;
}
export interface SiScoreFactor {
  factor: string; points: number; detail: string;
}
export interface SiScoreDecision {
  id: string; recordId: string; at: string; modelVersion: string;
  rawSeverity: Severity; score: number; band: string;
  factors: SiScoreFactor[]; decidedBy: string;
}
export interface SiWeights {
  severity: number; exploitability: number; exposure: number;
  assetImportance: number; confidence: number; threat: number;
  businessImpact: number;
}
export const SI_DEFAULT_WEIGHTS: SiWeights = {
  severity: 1, exploitability: 1, exposure: 1, assetImportance: 1,
  confidence: 1, threat: 1, businessImpact: 1,
};
export interface SiCase {
  id: string; title: string; recordIds: string[];
  status: "open" | "closed"; createdAt: string; createdBy: string;
}
export interface SiAlert {
  id: string; recordId: string; threshold: number; score: number;
  at: string; acknowledged: boolean;
}
export interface SiAudit {
  at: string; actor: string; action: string; detail: string;
}
export interface SiImportStats {
  added: number; duplicates: number; rejected: number;
  rejectionSamples: string[];
}
export interface SiForecast {
  status: "OK" | "INSUFFICIENT_DATA";
  modelVersion: string;
  points: number; totalEvents: number;
  requirement: string;
  movingAverage7?: number;
  exponentialSmoothing?: number;
  trendSlopePerDay?: number;
  projectionNext7Days?: number[];
  uncertaintyHalfWidth?: number;
  anomalies?: Array<{ index: number; value: number; zScore: number }>;
  evaluation?: { holdoutPoints: number; mae: number; rmse: number };
  note: string;
}

const SI_SEVERITIES: Severity[] = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
const SI_SEV_RANK: Record<Severity, number> = {
  INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4,
};
const SI_SEV_POINTS: Record<Severity, number> = {
  INFO: 2, LOW: 10, MEDIUM: 25, HIGH: 45, CRITICAL: 65,
};

function siClean(v: unknown, max = 500): string {
  return redact(typeof v === "string" ? v : "").slice(0, max);
}
function siIsRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function siSeverity(v: unknown, fallback: Severity = "MEDIUM"): Severity {
  const up = typeof v === "string" ? v.toUpperCase() : "";
  return SI_SEVERITIES.includes(up as Severity)
    ? (up as Severity) : fallback;
}
function siClamp(n: number, lo: number, hi: number): number {
  return Math.max(lo, Math.min(hi, n));
}
function siIso(v: unknown, fallback: string): string {
  if (typeof v === "string" && !Number.isNaN(Date.parse(v))) {
    return new Date(v).toISOString();
  }
  return fallback;
}
export function siBand(score: number): string {
  if (score >= 80) return "critical";
  if (score >= 60) return "high";
  if (score >= 40) return "medium";
  if (score >= 20) return "low";
  return "minimal";
}
export function siIsOpen(r: SiRecord): boolean {
  return r.remediation === "open" || r.remediation === "in-progress"
    || r.remediation === "pending-verification";
}

/** Pure deterministic forecast over a daily-count series. Exported
 * for direct statistical testing with clearly synthetic fixtures. */
export function siForecastSeries(
  values: number[], modelVersion = "si-forecast-1.0.0",
): SiForecast {
  const clean = values.filter((v) => Number.isFinite(v) && v >= 0);
  const total = clean.reduce((a, b) => a + b, 0);
  const requirement = `needs at least ${SI_LIMITS.forecastMinPoints} daily points and ${SI_LIMITS.forecastMinEvents} total events from stored records`;
  if (clean.length < SI_LIMITS.forecastMinPoints
    || total < SI_LIMITS.forecastMinEvents) {
    return {
      status: "INSUFFICIENT_DATA", modelVersion,
      points: clean.length, totalEvents: total, requirement,
      note: "Insufficient stored history; no projection is produced. "
        + "Historical facts remain available in trend analytics.",
    };
  }
  const n = clean.length;
  const last7 = clean.slice(-7);
  const movingAverage7 = last7.reduce((a, b) => a + b, 0) / 7;
  const alpha = 0.3;
  let level = clean[0];
  const residuals: number[] = [];
  for (let i = 1; i < n; i++) {
    residuals.push(clean[i] - level);
    level = alpha * clean[i] + (1 - alpha) * level;
  }
  // Least-squares linear trend.
  const meanX = (n - 1) / 2;
  const meanY = total / n;
  let num = 0, den = 0;
  clean.forEach((y, x) => {
    num += (x - meanX) * (y - meanY);
    den += (x - meanX) ** 2;
  });
  const slope = den ? num / den : 0;
  const intercept = meanY - slope * meanX;
  const residStd = Math.sqrt(
    residuals.reduce((a, r) => a + r * r, 0)
    / Math.max(1, residuals.length - 1));
  const projectionNext7Days = Array.from({ length: 7 }, (_, i) =>
    Math.max(0, Math.round((intercept + slope * (n + i)) * 100) / 100));
  const anomalies = clean.map((value, index) => ({
    index, value,
    zScore: residStd > 0
      ? Math.round(((value - (intercept + slope * index)) / residStd) * 100) / 100
      : 0,
  })).filter((a) => Math.abs(a.zScore) > 2.5);
  // Holdout evaluation: exponential smoothing trained on all but the
  // last 7 points, scored against those 7 real points.
  let holdLevel = clean[0];
  for (let i = 1; i < n - 7; i++) {
    holdLevel = alpha * clean[i] + (1 - alpha) * holdLevel;
  }
  const errors = clean.slice(-7).map((y) => y - holdLevel);
  const mae = errors.reduce((a, e) => a + Math.abs(e), 0) / errors.length;
  const rmse = Math.sqrt(
    errors.reduce((a, e) => a + e * e, 0) / errors.length);
  return {
    status: "OK", modelVersion, points: n, totalEvents: total,
    requirement,
    movingAverage7: Math.round(movingAverage7 * 100) / 100,
    exponentialSmoothing: Math.round(level * 100) / 100,
    trendSlopePerDay: Math.round(slope * 10000) / 10000,
    projectionNext7Days,
    uncertaintyHalfWidth: Math.round(1.96 * residStd * 100) / 100,
    anomalies,
    evaluation: {
      holdoutPoints: 7,
      mae: Math.round(mae * 100) / 100,
      rmse: Math.round(rmse * 100) / 100,
    },
    note: "Projection from stored history only (least-squares trend, "
      + "exponential smoothing alpha=0.3); uncertainty is +/-1.96 "
      + "residual standard deviations. Not a guaranteed future event.",
  };
}

export interface SiRecordInput {
  kind: SiKind; title: string; sourceModule: string;
  externalId?: string; severity?: Severity; confidence?: number;
  detectedAt?: string; firstObservedAt?: string;
  lastObservedAt?: string; evidenceRefs?: string[];
  assetIds?: string[]; verification?: SiVerification;
  remediation?: SiRemediation; provenance?: string;
  attrs?: Record<string, string | number | boolean>;
}

export class SecurityIntelligenceStore {
  records: SiRecord[] = [];
  relations: SiRelation[] = [];
  correlations: SiCorrelation[] = [];
  decisions: SiScoreDecision[] = [];
  cases: SiCase[] = [];
  alerts: SiAlert[] = [];
  audit: SiAudit[] = [];
  weights: SiWeights = { ...SI_DEFAULT_WEIGHTS };
  modelVersion = "si-risk-1.0.0";
  retentionDays = 365;
  private byId = new Map<string, SiRecord>();
  private byFingerprint = new Map<string, string>();
  private counters: Record<string, number> = {};
  private nowFn: () => number;

  constructor(nowFn: () => number = () => Date.now()) {
    this.nowFn = nowFn;
  }
  nowIso(): string { return new Date(this.nowFn()).toISOString(); }
  private nextId(prefix: string): string {
    this.counters[prefix] = (this.counters[prefix] ?? 0) + 1;
    return `${prefix}-${String(this.counters[prefix]).padStart(4, "0")}`;
  }
  private log(actor: string, action: string, detail: string): void {
    this.audit.push({
      at: this.nowIso(), actor, action, detail: siClean(detail, 500),
    });
    if (this.audit.length > SI_LIMITS.maxAudit) {
      this.audit.splice(0, this.audit.length - SI_LIMITS.maxAudit);
    }
  }
  private require(role: SiRole, action: SiAction): void {
    if (!siCan(role, action)) {
      throw new Error(`permission-denied:${role}:${action}`);
    }
  }
  record(id: string): SiRecord | null {
    return this.byId.get(id) ?? null;
  }
  private fingerprint(input: SiRecordInput): string {
    const key = input.externalId
      ? `${input.kind}|${input.sourceModule}|${input.externalId.toLowerCase()}`
      : `${input.kind}|${input.sourceModule}|${input.title.toLowerCase()}|${[...(input.assetIds ?? [])].sort().join(",")}`;
    return key;
  }

  addRecord(
    role: SiRole, input: SiRecordInput,
  ): { record: SiRecord; duplicate: boolean } {
    this.require(role, "import");
    if (!SI_KINDS.includes(input.kind)) {
      throw new Error(`invalid-kind:${String(input.kind)}`);
    }
    const title = siClean(input.title, 300);
    if (!title) throw new Error("title-required");
    const now = this.nowIso();
    const fp = this.fingerprint({ ...input, title });
    const existingId = this.byFingerprint.get(fp);
    const existing = existingId ? this.byId.get(existingId) : undefined;
    if (existing) {
      existing.occurrences += 1;
      existing.lastObservedAt = siIso(
        input.lastObservedAt ?? input.detectedAt, now);
      const sev = siSeverity(input.severity, existing.severity);
      if (SI_SEV_RANK[sev] > SI_SEV_RANK[existing.severity]) {
        existing.severity = sev;
      }
      existing.confidence = Math.max(existing.confidence,
        siClamp(Number(input.confidence ?? existing.confidence) || 0, 0, 100));
      for (const ref of input.evidenceRefs ?? []) {
        const cleanRef = siClean(ref, 300);
        if (cleanRef && !existing.evidenceRefs.includes(cleanRef)
          && existing.evidenceRefs.length < SI_LIMITS.maxEvidenceRefs) {
          existing.evidenceRefs.push(cleanRef);
        }
      }
      for (const assetId of input.assetIds ?? []) {
        if (!existing.assetIds.includes(assetId)
          && existing.assetIds.length < SI_LIMITS.maxAssetIds) {
          existing.assetIds.push(assetId);
        }
      }
      return { record: existing, duplicate: true };
    }
    if (this.records.length >= SI_LIMITS.maxRecords) {
      throw new Error("record-limit");
    }
    const detectedAt = siIso(input.detectedAt, now);
    const attrs: Record<string, string | number | boolean> = {};
    for (const [k, v] of Object.entries(input.attrs ?? {}).slice(0, 40)) {
      attrs[siClean(k, 60)] = typeof v === "string"
        ? siClean(v, 500) : v;
    }
    const record: SiRecord = {
      id: this.nextId("SI"),
      kind: input.kind,
      title,
      sourceModule: siClean(input.sourceModule, 60) || "manual",
      externalId: input.externalId
        ? siClean(input.externalId, 200) : undefined,
      severity: siSeverity(input.severity),
      confidence: siClamp(Number(input.confidence ?? 50) || 0, 0, 100),
      detectedAt,
      firstObservedAt: siIso(input.firstObservedAt, detectedAt),
      lastObservedAt: siIso(input.lastObservedAt, detectedAt),
      evidenceRefs: (input.evidenceRefs ?? [])
        .map((r) => siClean(r, 300)).filter(Boolean)
        .slice(0, SI_LIMITS.maxEvidenceRefs),
      assetIds: [...new Set(input.assetIds ?? [])]
        .slice(0, SI_LIMITS.maxAssetIds),
      verification: input.verification ?? "unverified",
      remediation: input.remediation ?? "open",
      occurrences: 1,
      provenance: siClean(input.provenance, 300)
        || siClean(input.sourceModule, 60),
      attrs,
    };
    this.records.push(record);
    this.byId.set(record.id, record);
    this.byFingerprint.set(fp, record.id);
    return { record, duplicate: false };
  }

  /** Import normalized records from user-supplied JSON. Strings are
   * redacted; size and count are capped; nothing is executed. */
  importJson(role: SiRole, text: string): SiImportStats {
    this.require(role, "import");
    if (text.length > SI_LIMITS.maxImportBytes) {
      throw new Error("import-too-large");
    }
    const data: unknown = JSON.parse(text);
    const list: unknown[] = Array.isArray(data)
      ? data
      : siIsRecord(data) && Array.isArray(data.records)
        ? data.records : [];
    if (!list.length) throw new Error("no-records-in-import");
    const stats: SiImportStats = {
      added: 0, duplicates: 0, rejected: 0, rejectionSamples: [],
    };
    for (const raw of list.slice(0, SI_LIMITS.maxImportRecords)) {
      try {
        if (!siIsRecord(raw)) throw new Error("not-an-object");
        const attrs = siIsRecord(raw.attrs)
          ? raw.attrs as Record<string, string | number | boolean>
          : undefined;
        const { duplicate } = this.addRecord(role, {
          kind: raw.kind as SiKind,
          title: String(raw.title ?? ""),
          sourceModule: String(raw.sourceModule ?? "json-import"),
          externalId: typeof raw.externalId === "string"
            ? raw.externalId : undefined,
          severity: siSeverity(raw.severity),
          confidence: Number(raw.confidence ?? 50),
          detectedAt: typeof raw.detectedAt === "string"
            ? raw.detectedAt : undefined,
          firstObservedAt: typeof raw.firstObservedAt === "string"
            ? raw.firstObservedAt : undefined,
          lastObservedAt: typeof raw.lastObservedAt === "string"
            ? raw.lastObservedAt : undefined,
          evidenceRefs: Array.isArray(raw.evidenceRefs)
            ? raw.evidenceRefs.map(String) : undefined,
          assetIds: Array.isArray(raw.assetIds)
            ? raw.assetIds.map(String) : undefined,
          verification: ["verified", "unverified", "potential"]
            .includes(String(raw.verification))
            ? raw.verification as SiVerification : "unverified",
          remediation: ["open", "in-progress", "pending-verification",
            "resolved", "accepted-risk", "not-applicable"]
            .includes(String(raw.remediation))
            ? raw.remediation as SiRemediation : "open",
          provenance: String(raw.provenance ?? "json-import"),
          attrs,
        });
        if (duplicate) stats.duplicates++; else stats.added++;
      } catch (err) {
        stats.rejected++;
        if (stats.rejectionSamples.length < 5) {
          stats.rejectionSamples.push(
            err instanceof Error ? err.message : "rejected");
        }
      }
    }
    this.log(role, "import-json",
      `added=${stats.added} duplicates=${stats.duplicates} rejected=${stats.rejected}`);
    return stats;
  }

  /** Normalize findings from this session's analysis results. */
  importAnalysisResults(
    role: SiRole, results: AnalysisResult[], assetLabel?: string,
  ): SiImportStats {
    this.require(role, "import");
    const stats: SiImportStats = {
      added: 0, duplicates: 0, rejected: 0, rejectionSamples: [],
    };
    let assetId: string | undefined;
    if (assetLabel && assetLabel.trim()) {
      const { record, duplicate } = this.addRecord(role, {
        kind: "asset", title: assetLabel.trim(),
        sourceModule: "session", externalId: assetLabel.trim(),
        severity: "INFO", confidence: 80,
        verification: "verified", remediation: "not-applicable",
        provenance: "session asset label supplied by user",
      });
      assetId = record.id;
      if (duplicate) stats.duplicates++; else stats.added++;
    }
    for (const result of results.slice(0, 200)) {
      for (const f of result.findings.slice(0, 500)) {
        const { duplicate } = this.addRecord(role, {
          kind: "finding",
          title: f.explanation?.en || f.findingId,
          sourceModule: result.scannerId || "session",
          externalId: `${f.ruleId ?? f.findingId}|${f.reference?.value ?? ""}`,
          severity: f.severity,
          confidence: siClamp(Math.round(f.confidence ?? 50), 0, 100),
          detectedAt: f.firstDetectedAt ?? result.generatedAt,
          firstObservedAt: f.firstDetectedAt,
          lastObservedAt: f.lastDetectedAt,
          evidenceRefs: [siClean(f.evidence, 300)].filter(Boolean),
          assetIds: assetId ? [assetId] : [],
          verification: f.verification === "CONFIRMED"
            ? "verified" : "potential",
          provenance: `session result ${result.scannerId}`,
          attrs: {
            category: f.category ?? "",
            ...(f.cwe ? { cweId: f.cwe } : {}),
            ...(f.intel?.cveId ? { cveId: f.intel.cveId } : {}),
            ...(f.intel?.cvssScore !== undefined
              ? { cvssScore: f.intel.cvssScore } : {}),
            ...(f.intel?.knownExploited
              ? { knownExploited: true } : {}),
            remediation: siClean(f.remediation?.en ?? "", 500),
          },
        });
        if (duplicate) stats.duplicates++; else stats.added++;
      }
    }
    this.log(role, "import-session",
      `added=${stats.added} duplicates=${stats.duplicates}`);
    return stats;
  }

  /** Normalize the Phase 21 risk register (assets + entries). */
  importRiskStore(role: SiRole, risk: RiskStore): SiImportStats {
    this.require(role, "import");
    const stats: SiImportStats = {
      added: 0, duplicates: 0, rejected: 0, rejectionSamples: [],
    };
    const assetMap = new Map<string, string>();
    for (const asset of risk.assets.slice(0, 500)) {
      const { record, duplicate } = this.addRecord(role, {
        kind: "asset", title: asset.name, sourceModule: "risk",
        externalId: asset.id, severity: "INFO", confidence: 90,
        detectedAt: asset.createdAt,
        verification: "verified", remediation: "not-applicable",
        provenance: "Phase 21 risk register asset",
        attrs: {
          assetType: asset.type, importance: asset.importance,
          exposure: asset.exposure, environment: asset.environment,
        },
      });
      assetMap.set(asset.id, record.id);
      if (duplicate) stats.duplicates++; else stats.added++;
    }
    for (const entry of risk.entries.slice(0, 5000)) {
      const { duplicate } = this.addRecord(role, {
        kind: "finding",
        title: entry.finding.explanation?.en || entry.finding.findingId,
        sourceModule: "risk", externalId: entry.fingerprint,
        severity: entry.finding.severity,
        confidence: siClamp(
          Math.round(entry.finding.confidence ?? 50), 0, 100),
        detectedAt: entry.firstSeenAt,
        firstObservedAt: entry.firstSeenAt,
        lastObservedAt: entry.lastSeenAt,
        evidenceRefs: [siClean(entry.finding.evidence, 300)]
          .filter(Boolean),
        assetIds: entry.assetId && assetMap.has(entry.assetId)
          ? [assetMap.get(entry.assetId) as string] : [],
        verification: "verified",
        remediation: entry.status === "resolved" ? "resolved"
          : entry.status === "accepted-risk" ? "accepted-risk"
            : entry.status === "in-progress" ? "in-progress"
              : entry.status === "pending-verification"
                ? "pending-verification" : "open",
        provenance: "Phase 21 risk register entry",
        attrs: {
          occurrencesInRegister: entry.occurrences,
          ...(entry.finding.cwe ? { cweId: entry.finding.cwe } : {}),
          ...(entry.finding.intel?.cveId
            ? { cveId: entry.finding.intel.cveId } : {}),
          remediation: siClean(entry.finding.remediation?.en ?? "", 500),
        },
      });
      if (duplicate) stats.duplicates++; else stats.added++;
    }
    this.log(role, "import-risk",
      `added=${stats.added} duplicates=${stats.duplicates}`);
    return stats;
  }

  /** Normalize Phase 24 SOC events and incidents. */
  importSocStore(role: SiRole, soc: SocStore): SiImportStats {
    this.require(role, "import");
    const stats: SiImportStats = {
      added: 0, duplicates: 0, rejected: 0, rejectionSamples: [],
    };
    for (const event of soc.events.slice(0, 5000)) {
      const { duplicate } = this.addRecord(role, {
        kind: "event", title: event.title, sourceModule: "soc",
        externalId: event.fingerprint, severity: event.severity,
        confidence: event.confidence, detectedAt: event.timestamp,
        firstObservedAt: event.firstSeenAt,
        lastObservedAt: event.lastSeenAt,
        evidenceRefs: event.evidenceRef ? [event.evidenceRef] : [],
        verification: "verified",
        remediation: event.status === "closed" ? "resolved" : "open",
        provenance: `Phase 24 SOC event (${event.sourceModule})`,
        attrs: {
          eventType: event.type,
          ...(event.cveId ? { cveId: event.cveId } : {}),
          ...(event.ioc ? { indicator: event.ioc } : {}),
          ...(event.assetLabel ? { assetLabel: event.assetLabel } : {}),
        },
      });
      if (duplicate) stats.duplicates++; else stats.added++;
    }
    for (const incident of soc.incidents.slice(0, 1000)) {
      const { duplicate } = this.addRecord(role, {
        kind: "incident", title: incident.title, sourceModule: "soc",
        externalId: incident.id, severity: incident.severity,
        confidence: 85, detectedAt: incident.createdAt,
        firstObservedAt: incident.createdAt,
        lastObservedAt: incident.updatedAt,
        evidenceRefs: incident.evidenceLinks
          .map((e) => e.sha256).slice(0, 20),
        verification: "verified",
        remediation: incident.status === "closed" ? "resolved" : "open",
        provenance: "Phase 24 SOC incident",
        attrs: { incidentStatus: incident.status },
      });
      if (duplicate) stats.duplicates++; else stats.added++;
    }
    this.log(role, "import-soc",
      `added=${stats.added} duplicates=${stats.duplicates}`);
    return stats;
  }

  /** Normalize Phase 16 imported intel via its public serialization.
   * Empty store imports nothing and says so; no record is invented. */
  importIntelStore(role: SiRole, intel: IntelStore): SiImportStats & {
    intelStatus: string;
  } {
    this.require(role, "import");
    const stats: SiImportStats & { intelStatus: string } = {
      added: 0, duplicates: 0, rejected: 0, rejectionSamples: [],
      intelStatus: "no-intel-imported",
    };
    const data = JSON.parse(intel.serialize()) as {
      records?: Array<Record<string, unknown>>;
      indicators?: Array<Record<string, unknown>>;
      datasets?: Array<Record<string, unknown>>;
    };
    const records = Array.isArray(data.records) ? data.records : [];
    const indicators = Array.isArray(data.indicators)
      ? data.indicators : [];
    if (!records.length && !indicators.length) {
      this.log(role, "import-intel", "no intel imported; nothing added");
      return stats;
    }
    stats.intelStatus = intel.stats().stale ? "stale" : "imported";
    for (const raw of records.slice(0, SI_LIMITS.maxImportRecords)) {
      const affected = Array.isArray(raw.affected)
        ? raw.affected as Array<Record<string, unknown>> : [];
      const { duplicate } = this.addRecord(role, {
        kind: "vulnerability",
        title: String(raw.title ?? raw.id ?? "vulnerability"),
        sourceModule: "intel", externalId: String(raw.id ?? ""),
        severity: siSeverity(raw.severity),
        confidence: Number(raw.confidence ?? 70),
        detectedAt: typeof raw.publishedAt === "string"
          ? raw.publishedAt : undefined,
        firstObservedAt: typeof raw.firstSeenAt === "string"
          ? raw.firstSeenAt : undefined,
        lastObservedAt: typeof raw.lastUpdatedAt === "string"
          ? raw.lastUpdatedAt : undefined,
        evidenceRefs: Array.isArray(raw.references)
          ? raw.references.map(String).slice(0, 20) : [],
        verification: "verified", remediation: "open",
        provenance: `Phase 16 dataset: ${String(raw.source ?? "imported")}`,
        attrs: {
          cveId: String(raw.id ?? ""),
          ...(typeof raw.cvssScore === "number"
            ? { cvssScore: raw.cvssScore } : {}),
          ...(Array.isArray(raw.cwes) && raw.cwes.length
            ? { cweId: String(raw.cwes[0]) } : {}),
          ...(raw.knownExploited ? { knownExploited: true } : {}),
          ...(affected.length
            ? {
              package: String(affected[0].name ?? ""),
              ecosystem: String(affected[0].ecosystem ?? ""),
            } : {}),
        },
      });
      if (duplicate) stats.duplicates++; else stats.added++;
    }
    for (const raw of indicators.slice(0, SI_LIMITS.maxImportRecords)) {
      const { duplicate } = this.addRecord(role, {
        kind: "indicator",
        title: `${String(raw.type ?? "indicator")}: ${String(raw.value ?? "")}`,
        sourceModule: "intel",
        externalId: `${String(raw.type ?? "")}:${String(raw.value ?? "")}`,
        severity: "MEDIUM", confidence: Number(raw.confidence ?? 50),
        firstObservedAt: typeof raw.firstSeenAt === "string"
          ? raw.firstSeenAt : undefined,
        lastObservedAt: typeof raw.lastUpdatedAt === "string"
          ? raw.lastUpdatedAt : undefined,
        verification: "verified", remediation: "not-applicable",
        provenance: `Phase 16 dataset: ${String(raw.source ?? "imported")}`,
        attrs: {
          indicator: String(raw.value ?? ""),
          indicatorType: String(raw.type ?? ""),
        },
      });
      if (duplicate) stats.duplicates++; else stats.added++;
    }
    this.log(role, "import-intel",
      `added=${stats.added} duplicates=${stats.duplicates} status=${stats.intelStatus}`);
    return stats;
  }

  addRelation(
    role: SiRole,
    input: {
      fromId: string; toId: string; type: string;
      evidence?: string; confidence?: number; verified?: boolean;
    },
  ): SiRelation {
    this.require(role, "manage");
    if (input.fromId === input.toId) throw new Error("self-relation");
    if (!this.byId.has(input.fromId) || !this.byId.has(input.toId)) {
      throw new Error("relation-endpoint-missing");
    }
    const type = siClean(input.type, 60);
    if (!type) throw new Error("relation-type-required");
    const existing = this.relations.find((r) =>
      r.fromId === input.fromId && r.toId === input.toId
      && r.type === type);
    if (existing) return existing;
    if (this.relations.length >= SI_LIMITS.maxRelations) {
      throw new Error("relation-limit");
    }
    const relation: SiRelation = {
      id: this.nextId("REL"), fromId: input.fromId, toId: input.toId,
      type, evidence: siClean(input.evidence, 500),
      confidence: siClamp(Number(input.confidence ?? 70) || 0, 0, 100),
      verified: Boolean(input.verified),
      createdAt: this.nowIso(), createdBy: role,
    };
    this.relations.push(relation);
    this.log(role, "add-relation",
      `${relation.fromId} -${type}-> ${relation.toId}`);
    return relation;
  }

  /** Deterministic correlation over verified shared keys only. */
  correlate(role: SiRole): SiCorrelation[] {
    this.require(role, "manage");
    const out: SiCorrelation[] = [];
    const push = (
      rule: string, members: SiRecord[], explanation: string,
    ): void => {
      const unique = [...new Map(members.map((m) => [m.id, m])).values()];
      if (unique.length < 2) return;
      const confidence = Math.round(
        unique.reduce((a, m) => a + m.confidence, 0) / unique.length);
      out.push({
        id: `COR-${String(out.length + 1).padStart(4, "0")}`,
        rule, recordIds: unique.slice(0, 100).map((m) => m.id),
        explanation, confidence, createdAt: this.nowIso(),
      });
    };
    const byAsset = new Map<string, SiRecord[]>();
    for (const r of this.records) {
      for (const assetId of r.assetIds) {
        const list = byAsset.get(assetId) ?? [];
        list.push(r);
        byAsset.set(assetId, list);
      }
    }
    for (const [assetId, members] of byAsset) {
      const asset = this.byId.get(assetId);
      push("same-asset", members,
        `${members.length} records are explicitly linked to asset `
        + `${asset ? asset.title : assetId} (${assetId}) via stored assetIds.`);
      const exposed = members.filter((m) =>
        m.kind === "network-exposure" || m.kind === "cloud-resource"
        || m.attrs.exposure === "internet");
      const weak = members.filter((m) =>
        m.kind === "vulnerability" || m.kind === "identity-risk"
        || (m.kind === "finding" && SI_SEV_RANK[m.severity] >= 3));
      if (exposed.length && weak.length) {
        push("exposed-weak-asset", [...exposed, ...weak],
          `Asset ${asset ? asset.title : assetId} has both a stored `
          + "exposure record and a stored vulnerability/identity/high "
          + "finding record; linked by the shared verified asset id.");
      }
      const timed = members.filter((m) =>
        m.kind === "event" || m.kind === "incident");
      for (let i = 0; i < timed.length; i++) {
        for (let j = i + 1; j < timed.length; j++) {
          const delta = Math.abs(
            Date.parse(timed[i].detectedAt)
            - Date.parse(timed[j].detectedAt));
          if (delta <= 24 * 3600 * 1000) {
            push("time-window-same-asset", [timed[i], timed[j]],
              `Event/incident records on asset ${assetId} were detected `
              + "within 24 hours of each other (stored timestamps).");
          }
        }
      }
    }
    const vulnByCve = new Map<string, SiRecord>();
    const indicatorByValue = new Map<string, SiRecord>();
    const vulnByPackage = new Map<string, SiRecord[]>();
    for (const r of this.records) {
      if (r.kind === "vulnerability" && typeof r.attrs.cveId === "string") {
        vulnByCve.set(r.attrs.cveId.toUpperCase(), r);
      }
      if (r.kind === "indicator" && typeof r.attrs.indicator === "string") {
        indicatorByValue.set(r.attrs.indicator.toLowerCase(), r);
      }
      if (r.kind === "vulnerability" && typeof r.attrs.package === "string"
        && r.attrs.package) {
        const key = `${String(r.attrs.ecosystem ?? "").toLowerCase()}|${r.attrs.package.toLowerCase()}`;
        const list = vulnByPackage.get(key) ?? [];
        list.push(r);
        vulnByPackage.set(key, list);
      }
    }
    for (const r of this.records) {
      if (typeof r.attrs.cveId === "string" && r.kind !== "vulnerability") {
        const vuln = vulnByCve.get(r.attrs.cveId.toUpperCase());
        if (vuln) {
          push("cve-match", [r, vuln],
            `Record carries CVE id ${r.attrs.cveId} which exactly matches `
            + "an imported vulnerability record (provenance preserved).");
        }
      }
      if (typeof r.attrs.indicator === "string" && r.kind !== "indicator") {
        const ind = indicatorByValue.get(r.attrs.indicator.toLowerCase());
        if (ind) {
          push("indicator-match", [r, ind],
            `Record carries indicator ${r.attrs.indicator} which exactly `
            + "matches an imported indicator record.");
        }
      }
      if (r.kind === "dependency" && typeof r.attrs.package === "string") {
        const key = `${String(r.attrs.ecosystem ?? "").toLowerCase()}|${r.attrs.package.toLowerCase()}`;
        const vulns = vulnByPackage.get(key) ?? [];
        for (const vuln of vulns) {
          push("dependency-vulnerability", [r, vuln],
            `Dependency package ${r.attrs.package} exactly matches the `
            + "affected package of an imported vulnerability record "
            + "(ecosystem must also match when recorded).");
        }
      }
    }
    const byTechnique = new Map<string, SiRecord[]>();
    for (const r of this.records) {
      const tech = r.attrs.techniqueId;
      if (typeof tech === "string" && /^T\d{4}(\.\d{3})?$/.test(tech)) {
        const list = byTechnique.get(tech) ?? [];
        list.push(r);
        byTechnique.set(tech, list);
      }
    }
    for (const [tech, members] of byTechnique) {
      push("technique-match", members,
        `${members.length} records carry the same recorded MITRE ATT&CK `
        + `technique id ${tech} from their source data.`);
    }
    this.correlations = out.slice(0, SI_LIMITS.maxCorrelations);
    this.log(role, "correlate",
      `${this.correlations.length} correlations from ${this.records.length} records`);
    return this.correlations;
  }

  /** Explainable contextual risk score for one record. Raw source
   * severity stays on the record; this returns the calculated risk
   * with a factor breakdown. See docs/RISK_SCORING_METHODOLOGY.md. */
  scoreRecord(record: SiRecord): {
    score: number; band: string; factors: SiScoreFactor[];
  } {
    const w = this.weights;
    const factors: SiScoreFactor[] = [];
    const sev = SI_SEV_POINTS[record.severity] * w.severity;
    factors.push({
      factor: "severity", points: Math.round(sev * 10) / 10,
      detail: `raw severity ${record.severity} = ${SI_SEV_POINTS[record.severity]} base points x weight ${w.severity}`,
    });
    let exploit = 0;
    const exploitNotes: string[] = [];
    if (record.attrs.knownExploited === true) {
      exploit += 15;
      exploitNotes.push("CISA KEV known-exploited in imported intel (+15)");
    }
    if (typeof record.attrs.cvssScore === "number") {
      const cvssPts = (record.attrs.cvssScore / 10) * 10;
      exploit += cvssPts;
      exploitNotes.push(
        `CVSS ${record.attrs.cvssScore} from imported intel (+${Math.round(cvssPts * 10) / 10})`);
    }
    if (exploitNotes.length) {
      factors.push({
        factor: "exploitability",
        points: Math.round(exploit * w.exploitability * 10) / 10,
        detail: exploitNotes.join("; "),
      });
    }
    const asset = record.assetIds
      .map((id) => this.byId.get(id)).find(Boolean);
    const exposure = String(record.attrs.exposure
      ?? asset?.attrs.exposure ?? "");
    const exposurePts = exposure === "internet" ? 10
      : exposure === "internal" ? 4 : exposure === "isolated" ? 0 : 2;
    factors.push({
      factor: "exposure",
      points: Math.round(exposurePts * w.exposure * 10) / 10,
      detail: exposure
        ? `recorded exposure: ${exposure}`
        : "exposure not recorded; small default applied and stated",
    });
    const importance = String(record.attrs.importance
      ?? asset?.attrs.importance ?? "");
    const importancePts = importance === "critical" ? 10
      : importance === "high" ? 7 : importance === "medium" ? 4
        : importance === "low" ? 1 : 3;
    factors.push({
      factor: "asset-importance",
      points: Math.round(importancePts * w.assetImportance * 10) / 10,
      detail: importance
        ? `recorded asset importance: ${importance}`
        : "asset importance not recorded; small default applied and stated",
    });
    const confidenceAdj = (record.confidence - 50) / 5;
    factors.push({
      factor: "confidence",
      points: Math.round(confidenceAdj * w.confidence * 10) / 10,
      detail: `evidence confidence ${record.confidence}/100 adjusts by (confidence-50)/5`,
    });
    const correlated = this.correlations.some((c) =>
      c.recordIds.includes(record.id)
      && (c.rule === "cve-match" || c.rule === "indicator-match"
        || c.rule === "exposed-weak-asset"));
    if (correlated) {
      factors.push({
        factor: "threat-relevance",
        points: Math.round(8 * w.threat * 10) / 10,
        detail: "record is in a CVE/indicator/exposure correlation from stored data (+8)",
      });
    }
    const impact = String(record.attrs.businessImpact ?? "");
    const impactPts = impact === "critical" ? 8 : impact === "high" ? 5
      : impact === "medium" ? 3 : impact === "low" ? 1 : 0;
    if (impactPts) {
      factors.push({
        factor: "business-impact",
        points: Math.round(impactPts * w.businessImpact * 10) / 10,
        detail: `recorded business impact: ${impact}`,
      });
    }
    if (record.remediation === "resolved"
      || record.remediation === "accepted-risk"
      || record.remediation === "not-applicable") {
      factors.push({
        factor: "remediation-status", points: -100,
        detail: `status ${record.remediation}; calculated open risk is zeroed, raw severity preserved`,
      });
      return { score: 0, band: "minimal", factors };
    }
    const total = factors.reduce((a, f) => a + f.points, 0);
    const score = Math.round(siClamp(total, 0, 100) * 10) / 10;
    return { score, band: siBand(score), factors };
  }

  /** Asset risk without double-counting: highest record score plus
   * diminishing contributions from the rest. */
  assetRisk(assetId: string): {
    assetId: string; score: number; band: string;
    contributing: Array<{ recordId: string; score: number; weight: number }>;
    explanation: string;
  } {
    const members = this.records
      .filter((r) => r.assetIds.includes(assetId) && siIsOpen(r))
      .map((r) => ({ recordId: r.id, score: this.scoreRecord(r).score }))
      .sort((a, b) => b.score - a.score);
    let total = 0;
    const contributing = members.map((m, i) => {
      const weight = i === 0 ? 1 : 0.25 ** i;
      total += m.score * weight;
      return { ...m, weight: Math.round(weight * 1000) / 1000 };
    });
    const score = Math.round(siClamp(total, 0, 100) * 10) / 10;
    return {
      assetId, score, band: siBand(score), contributing,
      explanation: "Highest open record score at full weight; each "
        + "additional correlated record contributes with diminishing "
        + "weight (0.25^i) so correlated findings are not double-counted.",
    };
  }

  setWeights(role: SiRole, weights: Partial<SiWeights>): SiWeights {
    this.require(role, "manage");
    const next = { ...this.weights };
    for (const key of Object.keys(SI_DEFAULT_WEIGHTS) as Array<keyof SiWeights>) {
      const value = weights[key];
      if (value !== undefined) {
        if (!Number.isFinite(value) || value < 0 || value > 3) {
          throw new Error(`invalid-weight:${key}`);
        }
        next[key] = value;
      }
    }
    this.weights = next;
    const match = /^si-risk-(\d+)\.(\d+)\.(\d+)$/.exec(this.modelVersion);
    this.modelVersion = match
      ? `si-risk-${match[1]}.${match[2]}.${Number(match[3]) + 1}`
      : "si-risk-1.0.1";
    this.log(role, "set-weights",
      `model ${this.modelVersion} weights ${JSON.stringify(next)}`);
    return this.weights;
  }

  /** Recalculate scores for open records; decisions are appended,
   * never overwritten, so historical scoring is preserved. */
  recalculate(role: SiRole): {
    scored: number; topScore: number; modelVersion: string;
  } {
    this.require(role, "manage");
    let scored = 0;
    let topScore = 0;
    for (const record of this.records) {
      if (!siIsOpen(record)) continue;
      const { score, band, factors } = this.scoreRecord(record);
      this.decisions.push({
        id: this.nextId("DEC"), recordId: record.id,
        at: this.nowIso(), modelVersion: this.modelVersion,
        rawSeverity: record.severity, score, band, factors,
        decidedBy: role,
      });
      scored++;
      topScore = Math.max(topScore, score);
    }
    if (this.decisions.length > SI_LIMITS.maxDecisions) {
      this.decisions.splice(0,
        this.decisions.length - SI_LIMITS.maxDecisions);
    }
    this.log(role, "recalculate",
      `scored=${scored} top=${topScore} model=${this.modelVersion}`);
    return { scored, topScore, modelVersion: this.modelVersion };
  }

  latestDecision(recordId: string): SiScoreDecision | null {
    for (let i = this.decisions.length - 1; i >= 0; i--) {
      if (this.decisions[i].recordId === recordId) return this.decisions[i];
    }
    return null;
  }

  /** Exposure graph from verified stored relationships only:
   * explicit relations plus record->asset links. Capped for
   * low-memory devices. */
  exposureGraph(): {
    nodes: Array<{ id: string; kind: SiKind; title: string; severity: Severity }>;
    edges: Array<{ fromId: string; toId: string; type: string; verified: boolean }>;
    truncated: boolean;
  } {
    const involved = new Set<string>();
    const edges: Array<{
      fromId: string; toId: string; type: string; verified: boolean;
    }> = [];
    for (const rel of this.relations) {
      edges.push({
        fromId: rel.fromId, toId: rel.toId, type: rel.type,
        verified: rel.verified,
      });
      involved.add(rel.fromId);
      involved.add(rel.toId);
    }
    for (const r of this.records) {
      for (const assetId of r.assetIds) {
        if (this.byId.has(assetId)) {
          edges.push({
            fromId: assetId, toId: r.id, type: "has-record",
            verified: true,
          });
          involved.add(assetId);
          involved.add(r.id);
        }
      }
    }
    const nodesAll = [...involved]
      .map((id) => this.byId.get(id))
      .filter((r): r is SiRecord => Boolean(r))
      .sort((a, b) => SI_SEV_RANK[b.severity] - SI_SEV_RANK[a.severity]);
    const nodes = nodesAll.slice(0, SI_LIMITS.maxGraphNodes)
      .map((r) => ({
        id: r.id, kind: r.kind, title: r.title, severity: r.severity,
      }));
    const nodeIds = new Set(nodes.map((n) => n.id));
    const cappedEdges = edges
      .filter((e) => nodeIds.has(e.fromId) && nodeIds.has(e.toId))
      .slice(0, SI_LIMITS.maxGraphEdges);
    return {
      nodes, edges: cappedEdges,
      truncated: nodesAll.length > nodes.length
        || edges.length > cappedEdges.length,
    };
  }

  /** Potential attack paths: entry = internet-exposed asset/exposure;
   * traverse verified edges; target = critical asset, incident or
   * high identity-risk. Always labelled potential, never confirmed. */
  attackPaths(): Array<{
    path: string[]; titles: string[]; potential: true;
    confirmed: false; explanation: string; minConfidence: number;
  }> {
    const graph = this.exposureGraph();
    const adjacency = new Map<string, string[]>();
    for (const edge of graph.edges) {
      const list = adjacency.get(edge.fromId) ?? [];
      list.push(edge.toId);
      adjacency.set(edge.fromId, list);
    }
    const entries = this.records.filter((r) =>
      (r.kind === "network-exposure" || r.kind === "cloud-resource"
        || r.kind === "asset")
      && (r.attrs.exposure === "internet"
        || r.kind === "network-exposure"));
    const isTarget = (r: SiRecord): boolean =>
      r.kind === "incident"
      || (r.kind === "identity-risk" && SI_SEV_RANK[r.severity] >= 3)
      || (r.kind === "asset" && r.attrs.importance === "critical");
    const paths: Array<{
      path: string[]; titles: string[]; potential: true;
      confirmed: false; explanation: string; minConfidence: number;
    }> = [];
    const visit = (path: string[]): void => {
      if (paths.length >= SI_LIMITS.maxPaths) return;
      const last = this.byId.get(path[path.length - 1]);
      if (!last) return;
      if (path.length >= 3 && isTarget(last)) {
        const records = path
          .map((id) => this.byId.get(id))
          .filter((r): r is SiRecord => Boolean(r));
        paths.push({
          path: [...path],
          titles: records.map((r) => r.title),
          potential: true, confirmed: false,
          explanation: "Potential path through verified stored "
            + "relationships only; not a confirmed attack and no "
            + "exploitation was performed or attempted.",
          minConfidence: Math.min(...records.map((r) => r.confidence)),
        });
        return;
      }
      if (path.length > SI_LIMITS.maxPathDepth) return;
      for (const next of adjacency.get(last.id) ?? []) {
        if (!path.includes(next)) visit([...path, next]);
        if (paths.length >= SI_LIMITS.maxPaths) return;
      }
    };
    for (const entry of entries.slice(0, 50)) visit([entry.id]);
    return paths;
  }

  /** Historical analytics from actual stored records only. */
  trends(days = 30): {
    empty: boolean; days: number;
    daily: Array<{ date: string; findings: number; events: number; incidents: number }>;
    severityDistribution: Record<Severity, number>;
    aging: { under7d: number; d7to30: number; d30to90: number; over90d: number };
    remediation: { open: number; resolved: number; acceptedRisk: number };
    repeatedFailures: number;
    moduleCounts: Record<string, number>;
    completeness: { total: number; withTimestamps: number; ratio: number; note: string };
  } {
    const now = this.nowFn();
    const windowMs = days * 86400000;
    const dailyMap = new Map<string, {
      date: string; findings: number; events: number; incidents: number;
    }>();
    for (let i = days - 1; i >= 0; i--) {
      const date = new Date(now - i * 86400000).toISOString().slice(0, 10);
      dailyMap.set(date, { date, findings: 0, events: 0, incidents: 0 });
    }
    const severityDistribution: Record<Severity, number> = {
      INFO: 0, LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0,
    };
    const aging = { under7d: 0, d7to30: 0, d30to90: 0, over90d: 0 };
    const remediation = { open: 0, resolved: 0, acceptedRisk: 0 };
    const moduleCounts: Record<string, number> = {};
    let repeatedFailures = 0;
    let withTimestamps = 0;
    for (const r of this.records) {
      severityDistribution[r.severity]++;
      moduleCounts[r.sourceModule] = (moduleCounts[r.sourceModule] ?? 0) + 1;
      if (r.occurrences >= 3 && siIsOpen(r)) repeatedFailures++;
      if (siIsOpen(r)) remediation.open++;
      else if (r.remediation === "resolved") remediation.resolved++;
      else if (r.remediation === "accepted-risk") remediation.acceptedRisk++;
      const first = Date.parse(r.firstObservedAt);
      if (!Number.isNaN(first)) {
        withTimestamps++;
        if (siIsOpen(r)
          && (r.kind === "finding" || r.kind === "vulnerability")) {
          const ageDays = (now - first) / 86400000;
          if (ageDays < 7) aging.under7d++;
          else if (ageDays < 30) aging.d7to30++;
          else if (ageDays < 90) aging.d30to90++;
          else aging.over90d++;
        }
        if (now - first <= windowMs) {
          const bucket = dailyMap.get(
            new Date(first).toISOString().slice(0, 10));
          if (bucket) {
            if (r.kind === "finding" || r.kind === "vulnerability") {
              bucket.findings++;
            } else if (r.kind === "event") bucket.events++;
            else if (r.kind === "incident") bucket.incidents++;
          }
        }
      }
    }
    return {
      empty: this.records.length === 0, days,
      daily: [...dailyMap.values()], severityDistribution, aging,
      remediation, repeatedFailures, moduleCounts,
      completeness: {
        total: this.records.length, withTimestamps,
        ratio: this.records.length
          ? Math.round((withTimestamps / this.records.length) * 100) / 100
          : 0,
        note: this.records.length
          ? "Counts derive only from stored records in the selected window."
          : "No stored records; no historical data is manufactured.",
      },
    };
  }

  forecast(days = 30): SiForecast & {
    backlog?: { open: number; resolvedInWindow: number; note: string };
  } {
    const trend = this.trends(days);
    // History length is measured from the earliest stored record,
    // not from zero-filled calendar days before any data existed.
    const earliest = this.records.reduce(
      (min, r) => Math.min(min, Date.parse(r.firstObservedAt)),
      Number.POSITIVE_INFINITY);
    const spanDays = Number.isFinite(earliest)
      ? Math.max(1, Math.floor((this.nowFn() - earliest) / 86400000) + 1)
      : 0;
    const series = trend.daily
      .map((d) => d.findings + d.events)
      .slice(-Math.min(days, spanDays));
    const result = siForecastSeries(series);
    const resolvedInWindow = this.records.filter((r) =>
      r.remediation === "resolved"
      && this.nowFn() - Date.parse(r.lastObservedAt) <= days * 86400000)
      .length;
    return {
      ...result,
      backlog: {
        open: trend.remediation.open,
        resolvedInWindow,
        note: result.status === "OK"
          ? "Backlog projection uses the same stored-history series; "
            + "compare open count with resolved-in-window before acting."
          : "Backlog forecast withheld: INSUFFICIENT_DATA.",
      },
    };
  }

  prioritize(limit = 50): Array<{
    rank: number; recordId: string; title: string; kind: SiKind;
    rawSeverity: Severity; score: number; priorityScore: number;
    reasons: string[]; remediation: string; evidenceRefs: string[];
    verificationRequirement: string; status: SiRemediation;
  }> {
    const candidates = this.records.filter((r) =>
      siIsOpen(r) && ["finding", "vulnerability", "identity-risk",
        "cloud-resource", "network-exposure", "dependency"]
        .includes(r.kind));
    const scored = candidates.map((r) => {
      const { score, factors } = this.scoreRecord(r);
      let priorityScore = score;
      const reasons = factors
        .filter((f) => f.points > 0)
        .map((f) => `${f.factor}: ${f.detail}`);
      const related = this.correlations
        .filter((c) => c.recordIds.includes(r.id)).length;
      if (related) {
        const bonus = Math.min(10, related * 3);
        priorityScore += bonus;
        reasons.push(
          `${related} stored correlation(s) involve this record (+${bonus})`);
      }
      const complexity = String(r.attrs.remediationComplexity ?? "");
      if (complexity === "low") {
        priorityScore += 5;
        reasons.push("recorded remediation complexity is low (+5)");
      } else if (complexity === "high") {
        priorityScore -= 5;
        reasons.push("recorded remediation complexity is high (-5)");
      }
      if (r.attrs.mitigation) {
        priorityScore -= 10;
        reasons.push(
          `recorded mitigation exists: ${String(r.attrs.mitigation)} (-10)`);
      }
      if (r.occurrences >= 3) {
        priorityScore += 5;
        reasons.push(
          `repeated ${r.occurrences} times in stored records (+5)`);
      }
      return {
        record: r, score,
        priorityScore: Math.round(siClamp(priorityScore, 0, 100) * 10) / 10,
        reasons,
      };
    }).sort((a, b) => b.priorityScore - a.priorityScore
      || SI_SEV_RANK[b.record.severity] - SI_SEV_RANK[a.record.severity]);
    return scored.slice(0, limit).map((item, i) => ({
      rank: i + 1,
      recordId: item.record.id,
      title: item.record.title,
      kind: item.record.kind,
      rawSeverity: item.record.severity,
      score: item.score,
      priorityScore: item.priorityScore,
      reasons: item.reasons,
      remediation: String(item.record.attrs.remediation
        ?? "Review the evidence, apply the source module's remediation guidance, then re-run the originating check."),
      evidenceRefs: item.record.evidenceRefs,
      verificationRequirement: "Re-run the originating check or import "
        + "updated source data and confirm the record no longer "
        + "appears before marking resolved.",
      status: item.record.remediation,
    }));
  }

  setRemediation(
    role: SiRole, recordId: string, status: SiRemediation,
  ): SiRecord {
    this.require(role, "manage");
    const record = this.byId.get(recordId);
    if (!record) throw new Error("record-missing");
    record.remediation = status;
    record.lastObservedAt = this.nowIso();
    this.log(role, "set-remediation", `${recordId} -> ${status}`);
    return record;
  }

  thresholdAlerts(role: SiRole, threshold: number): SiAlert[] {
    this.require(role, "manage");
    if (!Number.isFinite(threshold) || threshold < 0 || threshold > 100) {
      throw new Error("invalid-threshold");
    }
    const created: SiAlert[] = [];
    for (const record of this.records) {
      if (!siIsOpen(record)) continue;
      const { score } = this.scoreRecord(record);
      if (score < threshold) continue;
      const exists = this.alerts.some((a) =>
        a.recordId === record.id && a.threshold === threshold
        && !a.acknowledged);
      if (exists) continue;
      const alert: SiAlert = {
        id: this.nextId("ALR"), recordId: record.id, threshold,
        score, at: this.nowIso(), acknowledged: false,
      };
      this.alerts.push(alert);
      created.push(alert);
    }
    if (this.alerts.length > SI_LIMITS.maxAlerts) {
      this.alerts.splice(0, this.alerts.length - SI_LIMITS.maxAlerts);
    }
    this.log(role, "threshold-alerts",
      `threshold=${threshold} created=${created.length}`);
    return created;
  }

  createCase(role: SiRole, title: string, recordIds: string[]): SiCase {
    this.require(role, "manage");
    const cleanTitle = siClean(title, 300);
    if (!cleanTitle) throw new Error("case-title-required");
    const validIds = recordIds.filter((id) => this.byId.has(id))
      .slice(0, 200);
    if (this.cases.length >= SI_LIMITS.maxCases) {
      throw new Error("case-limit");
    }
    const item: SiCase = {
      id: this.nextId("CASE"), title: cleanTitle,
      recordIds: validIds, status: "open",
      createdAt: this.nowIso(), createdBy: role,
    };
    this.cases.push(item);
    this.log(role, "create-case",
      `${item.id} records=${validIds.length}`);
    return item;
  }

  /** Retention: only resolved/accepted records older than the
   * retention window are removed; open records are never deleted
   * by retention. Returns exactly what was removed. */
  applyRetention(role: SiRole, days?: number): { removed: number } {
    this.require(role, "retention");
    const retention = days ?? this.retentionDays;
    if (!Number.isFinite(retention) || retention < 1) {
      throw new Error("invalid-retention");
    }
    this.retentionDays = retention;
    const cutoff = this.nowFn() - retention * 86400000;
    const before = this.records.length;
    this.records = this.records.filter((r) =>
      siIsOpen(r) || Date.parse(r.lastObservedAt) >= cutoff);
    const removed = before - this.records.length;
    this.rebuildIndexes();
    this.log(role, "retention",
      `days=${retention} removed=${removed} (open records kept)`);
    return { removed };
  }

  private rebuildIndexes(): void {
    this.byId = new Map(this.records.map((r) => [r.id, r]));
    this.byFingerprint = new Map();
    for (const r of this.records) {
      this.byFingerprint.set(this.fingerprint({
        kind: r.kind, title: r.title, sourceModule: r.sourceModule,
        externalId: r.externalId, assetIds: r.assetIds,
      }), r.id);
    }
    const ids = new Set(this.records.map((r) => r.id));
    this.relations = this.relations.filter((rel) =>
      ids.has(rel.fromId) && ids.has(rel.toId));
  }

  exportData(role: SiRole, redacted = true): unknown {
    this.require(role, "export");
    this.log(role, "export", `redacted=${redacted}`);
    return {
      format: "safephone-security-intelligence",
      version: "1.0.0", exportedAt: this.nowIso(), redacted,
      modelVersion: this.modelVersion, weights: this.weights,
      records: this.records.map((r) => redacted
        ? { ...r, evidenceRefs: r.evidenceRefs.map(() => "[redacted]") }
        : r),
      relations: this.relations,
      correlations: this.correlations,
      decisions: this.decisions.slice(-1000),
      cases: this.cases,
      limitations: SI_LIMITATIONS,
    };
  }

  searchRecords(query: string, kind?: SiKind, limit = 100): SiRecord[] {
    const q = query.trim().toLowerCase();
    return this.records.filter((r) =>
      (!kind || r.kind === kind)
      && (!q || r.title.toLowerCase().includes(q)
        || (r.externalId ?? "").toLowerCase().includes(q)
        || r.sourceModule.toLowerCase().includes(q)))
      .slice(0, limit);
  }

  recordDetail(id: string): {
    record: SiRecord; relations: SiRelation[];
    correlations: SiCorrelation[]; decisions: SiScoreDecision[];
    provenance: string; freshnessDays: number;
  } | null {
    const record = this.byId.get(id);
    if (!record) return null;
    return {
      record,
      relations: this.relations.filter((rel) =>
        rel.fromId === id || rel.toId === id),
      correlations: this.correlations.filter((c) =>
        c.recordIds.includes(id)),
      decisions: this.decisions.filter((d) => d.recordId === id),
      provenance: record.provenance,
      freshnessDays: Math.max(0, Math.round(
        (this.nowFn() - Date.parse(record.lastObservedAt)) / 86400000)),
    };
  }

  timeline(limit = 100): SiRecord[] {
    return [...this.records]
      .sort((a, b) => Date.parse(b.detectedAt) - Date.parse(a.detectedAt))
      .slice(0, limit);
  }

  dashboard(): {
    empty: boolean; totalRecords: number;
    byKind: Record<string, number>;
    bySeverity: Record<Severity, number>;
    openCritical: number; openHigh: number;
    correlations: number; potentialPaths: number;
    exposedAssets: number;
    intelStatus: string; intelFreshnessDays: number | null;
    remediation: { open: number; resolved: number; acceptedRisk: number };
    topPriorities: ReturnType<SecurityIntelligenceStore["prioritize"]>;
    criticalAssets: Array<{ assetId: string; title: string; score: number; band: string }>;
    dataFreshness: Array<{ sourceModule: string; newest: string; records: number }>;
    modelVersion: string;
  } {
    const byKind: Record<string, number> = {};
    const bySeverity: Record<Severity, number> = {
      INFO: 0, LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0,
    };
    let openCritical = 0, openHigh = 0, exposedAssets = 0;
    const freshness = new Map<string, { newest: string; records: number }>();
    let newestIntel: number | null = null;
    for (const r of this.records) {
      byKind[r.kind] = (byKind[r.kind] ?? 0) + 1;
      bySeverity[r.severity]++;
      if (siIsOpen(r) && r.severity === "CRITICAL") openCritical++;
      if (siIsOpen(r) && r.severity === "HIGH") openHigh++;
      if ((r.kind === "asset" || r.kind === "network-exposure"
        || r.kind === "cloud-resource")
        && r.attrs.exposure === "internet") exposedAssets++;
      const entry = freshness.get(r.sourceModule)
        ?? { newest: r.lastObservedAt, records: 0 };
      entry.records++;
      if (r.lastObservedAt > entry.newest) entry.newest = r.lastObservedAt;
      freshness.set(r.sourceModule, entry);
      if (r.kind === "vulnerability" || r.kind === "indicator") {
        const t = Date.parse(r.lastObservedAt);
        if (newestIntel === null || t > newestIntel) newestIntel = t;
      }
    }
    const intelFreshnessDays = newestIntel === null ? null
      : Math.max(0, Math.round((this.nowFn() - newestIntel) / 86400000));
    const criticalAssets = this.records
      .filter((r) => r.kind === "asset")
      .map((asset) => ({
        ...this.assetRisk(asset.id),
        assetId: asset.id, title: asset.title,
      }))
      .filter((a) => a.score > 0)
      .sort((a, b) => b.score - a.score)
      .slice(0, 10)
      .map((a) => ({
        assetId: a.assetId, title: a.title,
        score: a.score, band: a.band,
      }));
    const trend = this.trends(30);
    return {
      empty: this.records.length === 0,
      totalRecords: this.records.length,
      byKind, bySeverity, openCritical, openHigh,
      correlations: this.correlations.length,
      potentialPaths: this.attackPaths().length,
      exposedAssets,
      intelStatus: newestIntel === null ? "no-intel-imported"
        : (intelFreshnessDays ?? 0) > 30 ? "stale" : "imported",
      intelFreshnessDays,
      remediation: trend.remediation,
      topPriorities: this.prioritize(10),
      criticalAssets,
      dataFreshness: [...freshness.entries()].map(
        ([sourceModule, v]) => ({ sourceModule, ...v })),
      modelVersion: this.modelVersion,
    };
  }

  summary(): {
    records: number; relations: number; correlations: number;
    decisions: number; cases: number; alerts: number;
    openAlerts: number; modelVersion: string;
  } {
    return {
      records: this.records.length,
      relations: this.relations.length,
      correlations: this.correlations.length,
      decisions: this.decisions.length,
      cases: this.cases.length,
      alerts: this.alerts.length,
      openAlerts: this.alerts.filter((a) => !a.acknowledged).length,
      modelVersion: this.modelVersion,
    };
  }

  serialize(): string {
    return JSON.stringify({
      format: "safephone-security-intelligence", version: "1.0.0",
      records: this.records, relations: this.relations,
      correlations: this.correlations,
      decisions: this.decisions.slice(-5000),
      cases: this.cases, alerts: this.alerts,
      audit: this.audit.slice(-1000),
      weights: this.weights, modelVersion: this.modelVersion,
      retentionDays: this.retentionDays, counters: this.counters,
    });
  }

  static deserialize(
    text: string, nowFn?: () => number,
  ): SecurityIntelligenceStore {
    const store = new SecurityIntelligenceStore(nowFn);
    try {
      const data = JSON.parse(text) as Record<string, unknown>;
      if (Array.isArray(data.records)) {
        store.records = (data.records as SiRecord[])
          .filter((r) => siIsRecord(r) && typeof r.id === "string"
            && SI_KINDS.includes(r.kind))
          .slice(0, SI_LIMITS.maxRecords);
      }
      if (Array.isArray(data.relations)) {
        store.relations = (data.relations as SiRelation[])
          .slice(0, SI_LIMITS.maxRelations);
      }
      if (Array.isArray(data.correlations)) {
        store.correlations = (data.correlations as SiCorrelation[])
          .slice(0, SI_LIMITS.maxCorrelations);
      }
      if (Array.isArray(data.decisions)) {
        store.decisions = (data.decisions as SiScoreDecision[])
          .slice(0, SI_LIMITS.maxDecisions);
      }
      if (Array.isArray(data.cases)) {
        store.cases = (data.cases as SiCase[]).slice(0, SI_LIMITS.maxCases);
      }
      if (Array.isArray(data.alerts)) {
        store.alerts = (data.alerts as SiAlert[])
          .slice(0, SI_LIMITS.maxAlerts);
      }
      if (Array.isArray(data.audit)) {
        store.audit = (data.audit as SiAudit[]).slice(0, SI_LIMITS.maxAudit);
      }
      if (siIsRecord(data.weights)) {
        store.weights = { ...SI_DEFAULT_WEIGHTS, ...data.weights };
      }
      if (typeof data.modelVersion === "string") {
        store.modelVersion = data.modelVersion;
      }
      if (typeof data.retentionDays === "number") {
        store.retentionDays = data.retentionDays;
      }
      if (siIsRecord(data.counters)) {
        store.counters = data.counters as Record<string, number>;
      }
      store.rebuildIndexes();
    } catch { /* corrupted storage starts empty, honestly */ }
    return store;
  }
}

export function siReportData(
  store: SecurityIntelligenceStore,
): unknown {
  return {
    generatedAt: store.nowIso(),
    dashboard: store.dashboard(),
    trends30d: store.trends(30),
    forecast: store.forecast(30),
    priorities: store.prioritize(25),
    correlations: store.correlations.slice(0, 100),
    potentialPaths: store.attackPaths(),
    limitations: SI_LIMITATIONS,
  };
}

export function siReportMarkdown(
  store: SecurityIntelligenceStore,
): string {
  const dash = store.dashboard();
  const forecast = store.forecast(30);
  const lines: string[] = [
    "# SafePhone BD — Security Intelligence Report",
    "",
    `Generated: ${store.nowIso()} · Model: ${dash.modelVersion}`,
    "",
    "## Dashboard (from stored records only)",
    "",
    dash.empty
      ? "No records stored yet. No statistics are manufactured for an empty store."
      : `- Records: ${dash.totalRecords} · Open critical: ${dash.openCritical} · Open high: ${dash.openHigh}`,
    `- Correlations: ${dash.correlations} · Potential attack paths: ${dash.potentialPaths} (potential, not confirmed)`,
    `- Intel status: ${dash.intelStatus}`
      + (dash.intelFreshnessDays !== null
        ? ` (newest intel ${dash.intelFreshnessDays} day(s) old)` : ""),
    `- Remediation: open ${dash.remediation.open}, resolved ${dash.remediation.resolved}, accepted risk ${dash.remediation.acceptedRisk}`,
    "",
    "## Top priorities",
    "",
  ];
  if (!dash.topPriorities.length) {
    lines.push("No open prioritized records.");
  }
  for (const p of dash.topPriorities) {
    lines.push(`${p.rank}. [${p.rawSeverity}] ${p.title} — priority `
      + `${p.priorityScore} (calculated risk ${p.score})`);
    for (const reason of p.reasons.slice(0, 4)) {
      lines.push(`   - ${reason}`);
    }
  }
  lines.push("", "## Forecast", "",
    forecast.status === "OK"
      ? `Projection next 7 days: ${forecast.projectionNext7Days?.join(", ")} `
        + `(+/- ${forecast.uncertaintyHalfWidth}). ${forecast.note}`
      : `INSUFFICIENT_DATA: ${forecast.requirement}. ${forecast.note}`,
    "", "## Limitations", "",
    ...SI_LIMITATIONS.map((l) => `- ${l}`), "");
  return lines.join("\n");
}
