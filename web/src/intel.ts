/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { makeResult, redact, ENGINE_VERSION } from "./tools.js";
import type { FindingSpec } from "./tools.js";
import { isManifest, parseManifest } from "./source.js";
import type { SourceFileInput } from "./source.js";
import type { AnalysisResult, Severity } from "./types.js";

/** Phase 16 — Threat Intelligence & Vulnerability Intelligence.
 *
 * Local-first, offline, import-only. The shipped dataset is EMPTY:
 * no CVE, indicator or blocklist entry is invented here. MD imports
 * dataset files he chooses (NVD JSON, CISA KEV JSON, OSV JSON, or
 * the SafePhone threat-data format); nothing is downloaded
 * automatically and imported data is never executed.
 *
 * A dependency is reported vulnerable ONLY when ecosystem+package
 * (or a documented product-name match for CPE data) AND the version
 * falls inside a recorded affected range. A non-matching version
 * produces no finding.
 *
 * Storage: in-memory indexes + JSON serialization. The web UI
 * persists the serialized store in localStorage (the existing
 * storage pattern for this app) when it fits; larger datasets stay
 * session-only and the UI says so. SQLite is not available in a
 * static PWA and is not faked; the Android SQLite / future
 * PostgreSQL design is documented in docs/THREAT-INTELLIGENCE.md
 * (NOT IMPLEMENTED there yet). */

export const INTEL_API_VERSION = "1.0.0";
export const MAX_DATASET_BYTES = 32 * 1024 * 1024;
export const MAX_RECORDS_PER_IMPORT = 50000;
export const STALE_AFTER_DAYS = 30;
const MAX_TEXT = 2000;
const MAX_REFS = 20;

/* ---------------- data model ---------------- */

export interface VersionRange {
  /** Inclusive lower bound; "0" or absent = from the beginning. */
  introduced?: string;
  /** Exclusive upper bound (first fixed version). */
  fixed?: string;
  /** Inclusive upper bound (last affected version). */
  lastAffected?: string;
}

export interface AffectedPackage {
  ecosystem: string;
  name: string;
  ranges: VersionRange[];
  /** Explicit affected versions (OSV `versions` list). */
  versions?: string[];
}

export interface KnownExploited {
  dateAdded: string;
  dueDate?: string;
  ransomwareUse?: string;
  requiredAction?: string;
}

export interface VulnRecord {
  id: string;
  aliases: string[];
  title?: string;
  description?: string;
  cvssScore?: number;
  cvssVector?: string;
  severity: Severity;
  cwes: string[];
  affected: AffectedPackage[];
  publishedAt?: string;
  modifiedAt?: string;
  status: string;
  references: string[];
  knownExploited?: KnownExploited;
  /** Dataset this record came from (name shown in evidence). */
  source: string;
  confidence: number;
  firstSeenAt: string;
  lastUpdatedAt: string;
}

export type IndicatorType = "domain" | "hash" | "url";

export interface Indicator {
  type: IndicatorType;
  value: string;
  confidence: number;
  source: string;
  firstSeenAt: string;
  lastUpdatedAt: string;
}

export interface DatasetMeta {
  name: string;
  format: DatasetFormat;
  version: string;
  sourceUpdatedAt?: string;
  importedAt: string;
  recordCount: number;
  kevCount: number;
  indicatorCount: number;
  rejected: number;
  duplicates: number;
  sha256: string;
}

export type DatasetFormat = "nvd" | "kev" | "osv" | "safephone-threat" | "unknown";

export interface ImportResult {
  format: DatasetFormat;
  records: VulnRecord[];
  indicators: Indicator[];
  rejected: number;
  duplicates: number;
  rejectionSamples: string[];
  datasetVersion: string;
  sourceUpdatedAt?: string;
}

/* ---------------- small helpers ---------------- */

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function cleanText(v: unknown, cap = MAX_TEXT): string | undefined {
  if (typeof v !== "string") return undefined;
  const s = v.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, "").trim();
  return s ? s.slice(0, cap) : undefined;
}
function cleanDate(v: unknown): string | undefined {
  const s = cleanText(v, 64);
  if (!s) return undefined;
  const t = Date.parse(s);
  return Number.isFinite(t) ? new Date(t).toISOString() : undefined;
}
function nowIso(): string { return new Date().toISOString(); }

/* ---------------- SHA-256 (pure TS, offline-safe) ----------------
 * crypto.subtle is unavailable in some offline/file contexts, so
 * dataset integrity uses this self-contained implementation.
 * Verified against FIPS 180-4 test vectors in the test suite. */

const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

export function sha256Hex(text: string): string {
  const bytes = new TextEncoder().encode(text);
  const bitLen = bytes.length * 8;
  const padded = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 4, bitLen >>> 0);
  view.setUint32(padded.length - 8, Math.floor(bitLen / 2 ** 32));
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));
  for (let block = 0; block < padded.length; block += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(block + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + s1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (s0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((x) => x.toString(16).padStart(8, "0")).join("");
}

export function verifyDatasetIntegrity(
  text: string, expectedSha256: string,
): "match" | "mismatch" | "malformed" {
  const expected = expectedSha256.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(expected)) return "malformed";
  return sha256Hex(text) === expected ? "match" : "mismatch";
}

/* ---------------- CVE / CVSS ---------------- */

const CVE_RE = /^CVE-(\d{4})-(\d{4,})$/i;

export function parseCveId(raw: unknown): { id: string; year: number } | null {
  if (typeof raw !== "string") return null;
  const m = raw.trim().match(CVE_RE);
  if (!m) return null;
  const year = Number(m[1]);
  if (year < 1999 || year > 2100) return null;
  return { id: `CVE-${m[1]}-${m[2]}`, year };
}
export function isCveId(raw: unknown): boolean { return parseCveId(raw) !== null; }

/** CVSS v3 severity bands (FIRST specification). */
export function cvssBand(score: number): Severity {
  if (!Number.isFinite(score) || score <= 0) return "INFO";
  if (score < 4.0) return "LOW";
  if (score < 7.0) return "MEDIUM";
  if (score < 9.0) return "HIGH";
  return "CRITICAL";
}

function severityFromText(raw: unknown, fallback: Severity): Severity {
  const s = typeof raw === "string" ? raw.toUpperCase() : "";
  if (s === "CRITICAL" || s === "HIGH" || s === "MEDIUM" || s === "LOW") return s;
  if (s === "NONE") return "INFO";
  return fallback;
}

/** CVSS 3.1 base score from a vector string (FIRST formula).
 * Returns null for malformed or non-3.x vectors — never guessed. */
export function cvss31BaseScore(vector: string): number | null {
  const m = vector.trim().match(
    /^CVSS:3\.[01]\/AV:([NALP])\/AC:([LH])\/PR:([NLH])\/UI:([NR])\/S:([UC])\/C:([NLH])\/I:([NLH])\/A:([NLH])$/,
  );
  if (!m) return null;
  const [, av, ac, pr, ui, s, c, i, a] = m;
  const AV: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const AC: Record<string, number> = { L: 0.77, H: 0.44 };
  const PR_U: Record<string, number> = { N: 0.85, L: 0.62, H: 0.27 };
  const PR_C: Record<string, number> = { N: 0.85, L: 0.68, H: 0.5 };
  const UI: Record<string, number> = { N: 0.85, R: 0.62 };
  const CIA: Record<string, number> = { N: 0, L: 0.22, H: 0.56 };
  const iss = 1 - (1 - CIA[c]) * (1 - CIA[i]) * (1 - CIA[a]);
  const impact = s === "U"
    ? 6.42 * iss
    : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  if (impact <= 0) return 0;
  const exploitability = 8.22 * AV[av] * AC[ac]
    * (s === "U" ? PR_U[pr] : PR_C[pr]) * UI[ui];
  const raw = s === "U"
    ? Math.min(impact + exploitability, 10)
    : Math.min(1.08 * (impact + exploitability), 10);
  // FIRST round-up to one decimal.
  const intInput = Math.round(raw * 100000);
  if (intInput % 10000 === 0) return intInput / 100000;
  return (Math.floor(intInput / 10000) + 1) / 10;
}

export function parseCwe(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const m = raw.trim().match(/^CWE-(\d{1,6})$/i);
  return m ? `CWE-${m[1]}` : null;
}

/* ---------------- version comparison / ranges ---------------- */

/** Semver-ish comparison: numeric segments, then prerelease
 * (1.0.0-alpha < 1.0.0). Ecosystem-specific schemes (Maven
 * qualifiers, Debian epochs) are approximated — documented limit. */
export function compareVersions(a: string, b: string): number {
  const norm = (v: string) => v.trim().replace(/^v/i, "").split("+")[0];
  const [coreA, preA] = norm(a).split("-", 2);
  const [coreB, preB] = norm(b).split("-", 2);
  const pa = coreA.split(".");
  const pb = coreB.split(".");
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const na = parseInt(pa[i] ?? "0", 10);
    const nb = parseInt(pb[i] ?? "0", 10);
    const va = Number.isFinite(na) ? na : 0;
    const vb = Number.isFinite(nb) ? nb : 0;
    if (va !== vb) return va - vb;
    if ((pa[i] ?? "0") !== (pb[i] ?? "0") && (!Number.isFinite(na) || !Number.isFinite(nb))) {
      return (pa[i] ?? "").localeCompare(pb[i] ?? "");
    }
  }
  if (preA === undefined && preB === undefined) return 0;
  if (preA === undefined) return 1;
  if (preB === undefined) return -1;
  const qa = preA.split(".");
  const qb = preB.split(".");
  for (let i = 0; i < Math.max(qa.length, qb.length); i++) {
    if (qa[i] === undefined) return -1;
    if (qb[i] === undefined) return 1;
    const na = Number(qa[i]);
    const nb = Number(qb[i]);
    if (Number.isFinite(na) && Number.isFinite(nb)) {
      if (na !== nb) return na - nb;
    } else if (qa[i] !== qb[i]) {
      return qa[i].localeCompare(qb[i]);
    }
  }
  return 0;
}

/** Strip a manifest version spec to the concrete version it pins,
 * or null when it does not pin one (range/wildcard/URL) — an
 * unpinned spec is never claimed vulnerable. */
export function pinnedVersion(spec: string): string | null {
  const v = spec.trim();
  if (!v || v === "*" || /latest/i.test(v)) return null;
  if (/^(?:git\+|https?:|file:)/.test(v)) return null;
  const m = v.match(/^(?:==|=|v)?\s*([\w][\w.+-]*)$/);
  if (!m) return null;
  if (/[*xX]$/.test(m[1]) || m[1].includes("*")) return null;
  return m[1];
}

export function versionInRange(version: string, range: VersionRange): boolean {
  if (range.introduced && range.introduced !== "0"
    && compareVersions(version, range.introduced) < 0) return false;
  if (range.fixed && compareVersions(version, range.fixed) >= 0) return false;
  if (range.lastAffected && compareVersions(version, range.lastAffected) > 0) return false;
  return Boolean(range.introduced || range.fixed || range.lastAffected);
}

export function rangeText(range: VersionRange): string {
  const parts: string[] = [];
  if (range.introduced && range.introduced !== "0") parts.push(`>= ${range.introduced}`);
  if (range.fixed) parts.push(`< ${range.fixed}`);
  if (range.lastAffected) parts.push(`<= ${range.lastAffected}`);
  return parts.join(", ") || "all versions";
}

/** Parse a comparator string like ">=2.0.0, <2.15.0" into a range. */
export function parseComparatorRange(text: string): VersionRange | null {
  const range: VersionRange = {};
  for (const part of text.split(",")) {
    const m = part.trim().match(/^(<=|>=|<|>|=)?\s*v?([\w][\w.+-]*)$/);
    if (!m) return null;
    const op = m[1] ?? "=";
    if (op === ">=") range.introduced = m[2];
    else if (op === "<") range.fixed = m[2];
    else if (op === "<=") range.lastAffected = m[2];
    else if (op === "=") { range.introduced = m[2]; range.lastAffected = m[2]; }
    else return null; // bare ">" has no exact semver successor here
  }
  return range;
}

/* ---------------- dataset importers ---------------- */

export function detectDatasetFormat(data: unknown): DatasetFormat {
  if (Array.isArray(data)) {
    if (data.length && isRecord(data[0]) && typeof data[0].id === "string"
      && (Array.isArray(data[0].affected) || Array.isArray(data[0].aliases))) return "osv";
    return "unknown";
  }
  if (!isRecord(data)) return "unknown";
  if (Array.isArray(data.vulnerabilities)) {
    const first = data.vulnerabilities[0];
    if (isRecord(first) && isRecord(first.cve)) return "nvd";
    if (isRecord(first) && typeof first.cveID === "string") return "kev";
    if (data.vulnerabilities.length === 0 && typeof data.catalogVersion === "string") return "kev";
    return "unknown";
  }
  if (Array.isArray(data.vulns)) return "osv";
  if (typeof data.id === "string" && (Array.isArray(data.affected)
    || Array.isArray(data.aliases) || typeof data.summary === "string")) return "osv";
  if (Array.isArray(data.blockedDomains) || Array.isArray(data.blockedHashes)) {
    return "safephone-threat";
  }
  return "unknown";
}

function dedupeRecords(
  records: VulnRecord[],
): { records: VulnRecord[]; duplicates: number } {
  const byId = new Map<string, VulnRecord>();
  let duplicates = 0;
  for (const record of records) {
    const existing = byId.get(record.id);
    if (!existing) { byId.set(record.id, record); continue; }
    duplicates++;
    // Keep the most recently modified copy; merge KEV evidence.
    const newer = (record.modifiedAt ?? "") > (existing.modifiedAt ?? "")
      ? record : existing;
    const older = newer === record ? existing : record;
    if (!newer.knownExploited && older.knownExploited) {
      newer.knownExploited = older.knownExploited;
    }
    byId.set(record.id, newer);
  }
  return { records: [...byId.values()], duplicates };
}

function baseRecord(partial: Partial<VulnRecord> & { id: string; source: string }): VulnRecord {
  const at = nowIso();
  return {
    aliases: [], cwes: [], affected: [], status: "unknown",
    references: [], confidence: 90,
    severity: "MEDIUM", firstSeenAt: at, lastUpdatedAt: at,
    ...partial,
  };
}

/* ---- NVD API 2.0 JSON ---- */

function parseCpe(criteria: string): { vendor: string; product: string } | null {
  // cpe:2.3:a:vendor:product:version:...
  const parts = criteria.split(":");
  if (parts.length < 5 || parts[0] !== "cpe") return null;
  const vendor = cleanText(parts[3], 128);
  const product = cleanText(parts[4], 128);
  if (!vendor || !product || product === "*" || product === "-") return null;
  return { vendor, product };
}

export function parseNvd(data: unknown, sourceName = "NVD"): ImportResult {
  const out: ImportResult = {
    format: "nvd", records: [], indicators: [], rejected: 0,
    duplicates: 0, rejectionSamples: [], datasetVersion: "unknown",
  };
  if (!isRecord(data) || !Array.isArray(data.vulnerabilities)) {
    out.rejected = 1;
    out.rejectionSamples.push("not an NVD 2.0 dataset (no vulnerabilities array)");
    return out;
  }
  out.datasetVersion = cleanText(data.timestamp, 64) ?? "unknown";
  out.sourceUpdatedAt = cleanDate(data.timestamp);
  const items = data.vulnerabilities.slice(0, MAX_RECORDS_PER_IMPORT);
  if (data.vulnerabilities.length > MAX_RECORDS_PER_IMPORT) {
    out.rejected += data.vulnerabilities.length - MAX_RECORDS_PER_IMPORT;
    out.rejectionSamples.push(`record cap ${MAX_RECORDS_PER_IMPORT} exceeded`);
  }
  for (const item of items) {
    const cve = isRecord(item) && isRecord(item.cve) ? item.cve : null;
    const parsed = cve ? parseCveId(cve.id) : null;
    if (!cve || !parsed) {
      out.rejected++;
      if (out.rejectionSamples.length < 5) out.rejectionSamples.push("missing/invalid CVE id");
      continue;
    }
    let cvssScore: number | undefined;
    let cvssVector: string | undefined;
    let severity: Severity = "MEDIUM";
    const metrics = isRecord(cve.metrics) ? cve.metrics : {};
    for (const key of ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]) {
      const list = metrics[key];
      if (!Array.isArray(list) || !list.length) continue;
      const entry = list.find((e) => isRecord(e) && e.type === "Primary")
        ?? list[0];
      const cvssData = isRecord(entry) && isRecord(entry.cvssData) ? entry.cvssData : null;
      if (cvssData && typeof cvssData.baseScore === "number"
        && cvssData.baseScore >= 0 && cvssData.baseScore <= 10) {
        cvssScore = cvssData.baseScore;
        cvssVector = cleanText(cvssData.vectorString, 128);
        severity = severityFromText(cvssData.baseSeverity, cvssBand(cvssScore));
        break;
      }
    }
    const cwes: string[] = [];
    if (Array.isArray(cve.weaknesses)) {
      for (const w of cve.weaknesses) {
        if (!isRecord(w) || !Array.isArray(w.description)) continue;
        for (const d of w.description) {
          const cwe = isRecord(d) ? parseCwe(d.value) : null;
          if (cwe && !cwes.includes(cwe)) cwes.push(cwe);
        }
      }
    }
    const affected: AffectedPackage[] = [];
    if (Array.isArray(cve.configurations)) {
      for (const config of cve.configurations) {
        if (!isRecord(config) || !Array.isArray(config.nodes)) continue;
        for (const node of config.nodes) {
          if (!isRecord(node) || !Array.isArray(node.cpeMatch)) continue;
          for (const match of node.cpeMatch) {
            if (!isRecord(match) || match.vulnerable === false) continue;
            const cpe = typeof match.criteria === "string"
              ? parseCpe(match.criteria) : null;
            if (!cpe) continue;
            const range: VersionRange = {};
            const startInc = cleanText(match.versionStartIncluding, 64);
            const startExc = cleanText(match.versionStartExcluding, 64);
            const endExc = cleanText(match.versionEndExcluding, 64);
            const endInc = cleanText(match.versionEndIncluding, 64);
            if (startInc) range.introduced = startInc;
            else if (startExc) range.introduced = startExc; // approximated, noted in docs
            if (endExc) range.fixed = endExc;
            if (endInc) range.lastAffected = endInc;
            const name = `${cpe.vendor}:${cpe.product}`;
            const existing = affected.find((a) => a.name === name);
            if (existing) existing.ranges.push(range);
            else affected.push({ ecosystem: "cpe", name, ranges: [range] });
          }
        }
      }
    }
    const descriptions = Array.isArray(cve.descriptions) ? cve.descriptions : [];
    const en = descriptions.find((d) => isRecord(d) && d.lang === "en");
    const references: string[] = [];
    if (Array.isArray(cve.references)) {
      for (const ref of cve.references.slice(0, MAX_REFS)) {
        const url = isRecord(ref) ? cleanText(ref.url, 512) : undefined;
        if (url && /^https?:\/\//.test(url)) references.push(url);
      }
    }
    out.records.push(baseRecord({
      id: parsed.id, source: sourceName, cvssScore, cvssVector, severity,
      cwes, affected, references,
      description: isRecord(en) ? cleanText(en.value) : undefined,
      publishedAt: cleanDate(cve.published),
      modifiedAt: cleanDate(cve.lastModified),
      status: cleanText(cve.vulnStatus, 64) ?? "unknown",
    }));
  }
  const deduped = dedupeRecords(out.records);
  out.records = deduped.records;
  out.duplicates = deduped.duplicates;
  return out;
}

/* ---- CISA KEV JSON ---- */

export function parseKev(data: unknown, sourceName = "CISA KEV"): ImportResult {
  const out: ImportResult = {
    format: "kev", records: [], indicators: [], rejected: 0,
    duplicates: 0, rejectionSamples: [], datasetVersion: "unknown",
  };
  if (!isRecord(data) || !Array.isArray(data.vulnerabilities)) {
    out.rejected = 1;
    out.rejectionSamples.push("not a CISA KEV catalog (no vulnerabilities array)");
    return out;
  }
  out.datasetVersion = cleanText(data.catalogVersion, 64) ?? "unknown";
  out.sourceUpdatedAt = cleanDate(data.dateReleased);
  const items = data.vulnerabilities.slice(0, MAX_RECORDS_PER_IMPORT);
  if (data.vulnerabilities.length > MAX_RECORDS_PER_IMPORT) {
    out.rejected += data.vulnerabilities.length - MAX_RECORDS_PER_IMPORT;
    out.rejectionSamples.push(`record cap ${MAX_RECORDS_PER_IMPORT} exceeded`);
  }
  for (const item of items) {
    const parsed = isRecord(item) ? parseCveId(item.cveID) : null;
    if (!isRecord(item) || !parsed) {
      out.rejected++;
      if (out.rejectionSamples.length < 5) out.rejectionSamples.push("missing/invalid cveID");
      continue;
    }
    const vendor = cleanText(item.vendorProject, 128) ?? "unknown";
    const product = cleanText(item.product, 128) ?? "unknown";
    const cwes: string[] = [];
    if (Array.isArray(item.cwes)) {
      for (const raw of item.cwes) {
        const cwe = parseCwe(raw);
        if (cwe && !cwes.includes(cwe)) cwes.push(cwe);
      }
    }
    out.records.push(baseRecord({
      id: parsed.id, source: sourceName,
      // KEV carries no CVSS; known exploitation alone justifies HIGH
      // triage severity, labelled as such — not an invented CVSS.
      severity: "HIGH",
      title: cleanText(item.vulnerabilityName, 256),
      description: cleanText(item.shortDescription),
      cwes,
      affected: [{ ecosystem: "kev", name: `${vendor}:${product}`, ranges: [] }],
      publishedAt: cleanDate(item.dateAdded),
      modifiedAt: cleanDate(item.dateAdded),
      status: "known-exploited",
      knownExploited: {
        dateAdded: cleanDate(item.dateAdded) ?? nowIso(),
        dueDate: cleanDate(item.dueDate),
        ransomwareUse: cleanText(item.knownRansomwareCampaignUse, 64),
        requiredAction: cleanText(item.requiredAction, 512),
      },
    }));
  }
  const deduped = dedupeRecords(out.records);
  out.records = deduped.records;
  out.duplicates = deduped.duplicates;
  return out;
}

/* ---- OSV JSON (single record, array, or {vulns:[...]}) ---- */

function parseOsvRecord(raw: unknown, sourceName: string): VulnRecord | null {
  if (!isRecord(raw)) return null;
  const id = cleanText(raw.id, 128);
  if (!id || !/^[\w][\w.:-]*$/.test(id)) return null;
  const aliases: string[] = [];
  if (Array.isArray(raw.aliases)) {
    for (const alias of raw.aliases.slice(0, 16)) {
      const a = cleanText(alias, 128);
      if (a && a !== id && !aliases.includes(a)) aliases.push(a);
    }
  }
  let cvssScore: number | undefined;
  let cvssVector: string | undefined;
  if (Array.isArray(raw.severity)) {
    for (const sev of raw.severity) {
      if (!isRecord(sev) || typeof sev.score !== "string") continue;
      if (sev.type === "CVSS_V3") {
        const score = cvss31BaseScore(sev.score);
        if (score !== null) { cvssScore = score; cvssVector = sev.score; break; }
      }
    }
  }
  const affected: AffectedPackage[] = [];
  if (Array.isArray(raw.affected)) {
    for (const entry of raw.affected.slice(0, 64)) {
      if (!isRecord(entry) || !isRecord(entry.package)) continue;
      const ecosystem = cleanText(entry.package.ecosystem, 64);
      const name = cleanText(entry.package.name, 256);
      if (!ecosystem || !name) continue;
      const ranges: VersionRange[] = [];
      if (Array.isArray(entry.ranges)) {
        for (const r of entry.ranges.slice(0, 16)) {
          if (!isRecord(r) || !Array.isArray(r.events)) continue;
          // OSV events form a timeline; each introduced opens a range
          // closed by the next fixed/last_affected event.
          let open: VersionRange | null = null;
          for (const event of r.events.slice(0, 64)) {
            if (!isRecord(event)) continue;
            if (typeof event.introduced === "string") {
              if (open) ranges.push(open);
              open = { introduced: cleanText(event.introduced, 64) ?? "0" };
            } else if (typeof event.fixed === "string") {
              const range = open ?? {};
              range.fixed = cleanText(event.fixed, 64);
              ranges.push(range);
              open = null;
            } else if (typeof event.last_affected === "string") {
              const range = open ?? {};
              range.lastAffected = cleanText(event.last_affected, 64);
              ranges.push(range);
              open = null;
            }
          }
          if (open) ranges.push(open);
        }
      }
      const versions: string[] = [];
      if (Array.isArray(entry.versions)) {
        for (const v of entry.versions.slice(0, 512)) {
          const s = cleanText(v, 64);
          if (s) versions.push(s);
        }
      }
      affected.push({ ecosystem, name, ranges, ...(versions.length ? { versions } : {}) });
    }
  }
  const references: string[] = [];
  if (Array.isArray(raw.references)) {
    for (const ref of raw.references.slice(0, MAX_REFS)) {
      const url = isRecord(ref) ? cleanText(ref.url, 512) : undefined;
      if (url && /^https?:\/\//.test(url)) references.push(url);
    }
  }
  const dbSpecific = isRecord(raw.database_specific) ? raw.database_specific : {};
  const cwes: string[] = [];
  if (Array.isArray(dbSpecific.cwe_ids)) {
    for (const rawCwe of dbSpecific.cwe_ids) {
      const cwe = parseCwe(rawCwe);
      if (cwe && !cwes.includes(cwe)) cwes.push(cwe);
    }
  }
  return baseRecord({
    id, aliases, source: sourceName, cvssScore, cvssVector,
    severity: cvssScore !== undefined
      ? cvssBand(cvssScore)
      : severityFromText(dbSpecific.severity, "MEDIUM"),
    title: cleanText(raw.summary, 256),
    description: cleanText(raw.details),
    cwes, affected, references,
    publishedAt: cleanDate(raw.published),
    modifiedAt: cleanDate(raw.modified),
    status: raw.withdrawn ? "withdrawn" : "published",
  });
}

export function parseOsv(data: unknown, sourceName = "OSV"): ImportResult {
  const out: ImportResult = {
    format: "osv", records: [], indicators: [], rejected: 0,
    duplicates: 0, rejectionSamples: [], datasetVersion: "unknown",
  };
  const list: unknown[] = Array.isArray(data) ? data
    : isRecord(data) && Array.isArray(data.vulns) ? data.vulns
    : isRecord(data) ? [data] : [];
  if (!list.length) {
    out.rejected = 1;
    out.rejectionSamples.push("not an OSV dataset");
    return out;
  }
  const items = list.slice(0, MAX_RECORDS_PER_IMPORT);
  if (list.length > MAX_RECORDS_PER_IMPORT) {
    out.rejected += list.length - MAX_RECORDS_PER_IMPORT;
    out.rejectionSamples.push(`record cap ${MAX_RECORDS_PER_IMPORT} exceeded`);
  }
  let latestModified: string | undefined;
  for (const item of items) {
    const record = parseOsvRecord(item, sourceName);
    if (!record) {
      out.rejected++;
      if (out.rejectionSamples.length < 5) out.rejectionSamples.push("invalid OSV record");
      continue;
    }
    if (record.modifiedAt && (!latestModified || record.modifiedAt > latestModified)) {
      latestModified = record.modifiedAt;
    }
    out.records.push(record);
  }
  out.sourceUpdatedAt = latestModified;
  out.datasetVersion = latestModified ?? "unknown";
  const deduped = dedupeRecords(out.records);
  out.records = deduped.records;
  out.duplicates = deduped.duplicates;
  return out;
}

/* ---- SafePhone threat-data JSON (Android import format) ---- */

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/;
const HASH_RE = /^[0-9a-f]{32,128}$/;

export function normalizeDomain(raw: string): string | null {
  let s = raw.trim().toLowerCase();
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, "").split("/")[0].split(":")[0];
  s = s.replace(/^www\./, "").replace(/\.$/, "");
  return DOMAIN_RE.test(s) ? s : null;
}

export function parseSafePhoneThreat(
  data: unknown, sourceName = "SafePhone threat data",
): ImportResult {
  const out: ImportResult = {
    format: "safephone-threat", records: [], indicators: [], rejected: 0,
    duplicates: 0, rejectionSamples: [], datasetVersion: "unknown",
  };
  if (!isRecord(data)) {
    out.rejected = 1;
    out.rejectionSamples.push("not a SafePhone threat-data file");
    return out;
  }
  const source = cleanText(data.source, 128) ?? sourceName;
  out.datasetVersion = data.dataVersion !== undefined
    ? String(data.dataVersion) : "unknown";
  out.sourceUpdatedAt = cleanDate(data.updatedAt);
  const at = nowIso();
  const seen = new Set<string>();
  const addIndicator = (type: IndicatorType, value: string | null) => {
    if (!value) {
      out.rejected++;
      if (out.rejectionSamples.length < 5) {
        out.rejectionSamples.push(`invalid ${type} indicator`);
      }
      return;
    }
    const key = `${type}|${value}`;
    if (seen.has(key)) { out.duplicates++; return; }
    seen.add(key);
    out.indicators.push({
      type, value, confidence: 90, source,
      firstSeenAt: at, lastUpdatedAt: out.sourceUpdatedAt ?? at,
    });
  };
  if (Array.isArray(data.blockedDomains)) {
    for (const raw of data.blockedDomains.slice(0, MAX_RECORDS_PER_IMPORT)) {
      addIndicator("domain", typeof raw === "string" ? normalizeDomain(raw) : null);
    }
  }
  if (Array.isArray(data.blockedHashes)) {
    for (const raw of data.blockedHashes.slice(0, MAX_RECORDS_PER_IMPORT)) {
      const hash = typeof raw === "string" ? raw.trim().toLowerCase() : "";
      addIndicator("hash", HASH_RE.test(hash) ? hash : null);
    }
  }
  return out;
}

/** Parse any supported dataset text. Throws only on unparseable JSON
 * or size-cap violation; record-level problems are counted. */
export function parseDataset(
  text: string, sourceName?: string,
): ImportResult & { sha256: string } {
  if (text.length > MAX_DATASET_BYTES) throw new Error("dataset-too-large");
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error("dataset-invalid-json");
  }
  const format = detectDatasetFormat(data);
  const name = sourceName?.trim() || undefined;
  let result: ImportResult;
  switch (format) {
    case "nvd": result = parseNvd(data, name ?? "NVD"); break;
    case "kev": result = parseKev(data, name ?? "CISA KEV"); break;
    case "osv": result = parseOsv(data, name ?? "OSV"); break;
    case "safephone-threat":
      result = parseSafePhoneThreat(data, name ?? "SafePhone threat data");
      break;
    default:
      result = {
        format: "unknown", records: [], indicators: [], rejected: 1,
        duplicates: 0, datasetVersion: "unknown",
        rejectionSamples: ["unrecognized dataset format (expected NVD, CISA KEV, OSV, or SafePhone threat data)"],
      };
  }
  return { ...result, sha256: sha256Hex(text) };
}

/* ---------------- intelligence store ---------------- */

export interface MergeStats {
  added: number;
  updated: number;
  unchanged: number;
  kevEnriched: number;
  indicatorsAdded: number;
  indicatorsUpdated: number;
}

export interface IntelStats {
  recordCount: number;
  kevCount: number;
  indicatorCount: number;
  domainIndicators: number;
  hashIndicators: number;
  datasets: DatasetMeta[];
  /** True when the newest dataset is older than STALE_AFTER_DAYS. */
  stale: boolean;
  newestSourceUpdatedAt?: string;
}

const pkgKey = (ecosystem: string, name: string) =>
  `${ecosystem.toLowerCase()}|${name.toLowerCase()}`;

/** Modular local intelligence store with in-memory indexes.
 * Merge semantics (incremental update): a record with the same id
 * replaces the stored one only when its modifiedAt is newer (or the
 * stored copy has none); KEV evidence is always merged in.
 * Indicators merge by type+value, keeping earliest first-seen. */
export class IntelStore {
  private byId = new Map<string, VulnRecord>();
  private byAlias = new Map<string, string>();
  private byPackage = new Map<string, Set<string>>();
  private domains = new Map<string, Indicator>();
  private hashes = new Map<string, Indicator>();
  private datasets: DatasetMeta[] = [];

  get size(): number { return this.byId.size; }

  private indexRecord(record: VulnRecord): void {
    for (const alias of record.aliases) this.byAlias.set(alias, record.id);
    for (const pkg of record.affected) {
      const key = pkgKey(pkg.ecosystem, pkg.name);
      let set = this.byPackage.get(key);
      if (!set) { set = new Set(); this.byPackage.set(key, set); }
      set.add(record.id);
    }
  }
  private unindexRecord(record: VulnRecord): void {
    for (const pkg of record.affected) {
      this.byPackage.get(pkgKey(pkg.ecosystem, pkg.name))?.delete(record.id);
    }
  }

  merge(result: ImportResult & { sha256: string }, datasetName: string): MergeStats {
    const stats: MergeStats = {
      added: 0, updated: 0, unchanged: 0, kevEnriched: 0,
      indicatorsAdded: 0, indicatorsUpdated: 0,
    };
    for (const record of result.records) {
      // A KEV record for a CVE already stored enriches it instead of
      // replacing richer NVD/OSV metadata.
      const existing = this.byId.get(record.id)
        ?? this.lookup(record.id) ?? undefined;
      if (!existing) {
        this.byId.set(record.id, record);
        this.indexRecord(record);
        stats.added++;
        continue;
      }
      let changed = false;
      if (record.knownExploited && !existing.knownExploited) {
        existing.knownExploited = record.knownExploited;
        existing.status = "known-exploited";
        stats.kevEnriched++;
        changed = true;
      }
      const incomingNewer = (record.modifiedAt ?? "") > (existing.modifiedAt ?? "")
        && record.affected.some((a) => a.ranges.length || a.versions?.length);
      if (incomingNewer) {
        const firstSeenAt = existing.firstSeenAt;
        const kev = existing.knownExploited;
        this.unindexRecord(existing);
        record.firstSeenAt = firstSeenAt;
        if (!record.knownExploited && kev) record.knownExploited = kev;
        this.byId.set(record.id, record);
        this.indexRecord(record);
        stats.updated++;
        changed = true;
      }
      if (!changed) stats.unchanged++;
      else existing.lastUpdatedAt = nowIso();
    }
    for (const indicator of result.indicators) {
      const map = indicator.type === "hash" ? this.hashes : this.domains;
      const existing = map.get(indicator.value);
      if (!existing) {
        map.set(indicator.value, indicator);
        stats.indicatorsAdded++;
      } else {
        existing.lastUpdatedAt = indicator.lastUpdatedAt;
        existing.confidence = Math.max(existing.confidence, indicator.confidence);
        stats.indicatorsUpdated++;
      }
    }
    this.datasets.push({
      name: datasetName,
      format: result.format,
      version: result.datasetVersion,
      sourceUpdatedAt: result.sourceUpdatedAt,
      importedAt: nowIso(),
      recordCount: result.records.length,
      kevCount: result.records.filter((r) => r.knownExploited).length,
      indicatorCount: result.indicators.length,
      rejected: result.rejected,
      duplicates: result.duplicates,
      sha256: result.sha256,
    });
    return stats;
  }

  /** CVE/vuln lookup by id or alias (case-insensitive for CVE ids). */
  lookup(id: string): VulnRecord | null {
    const direct = this.byId.get(id);
    if (direct) return direct;
    const cve = parseCveId(id);
    if (cve) {
      const byCve = this.byId.get(cve.id);
      if (byCve) return byCve;
    }
    const aliasTarget = this.byAlias.get(id)
      ?? (cve ? this.byAlias.get(cve.id) : undefined);
    return aliasTarget ? this.byId.get(aliasTarget) ?? null : null;
  }

  /** Free-text search over id/alias/title/package (bounded). */
  search(query: string, limit = 50): VulnRecord[] {
    const q = query.trim().toLowerCase();
    if (!q) return [];
    const out: VulnRecord[] = [];
    for (const record of this.byId.values()) {
      if (record.id.toLowerCase().includes(q)
        || record.aliases.some((a) => a.toLowerCase().includes(q))
        || (record.title ?? "").toLowerCase().includes(q)
        || record.affected.some((a) => a.name.toLowerCase().includes(q))) {
        out.push(record);
        if (out.length >= limit) break;
      }
    }
    return out;
  }

  recordsForPackage(ecosystem: string, name: string): VulnRecord[] {
    const ids = this.byPackage.get(pkgKey(ecosystem, name));
    if (!ids) return [];
    return [...ids].map((id) => this.byId.get(id))
      .filter((r): r is VulnRecord => Boolean(r));
  }

  /** All records whose affected package name matches (any ecosystem). */
  recordsForPackageName(name: string): VulnRecord[] {
    const wanted = name.toLowerCase();
    const out: VulnRecord[] = [];
    for (const record of this.byId.values()) {
      if (record.affected.some((a) => packageNameMatches(a, wanted))) {
        out.push(record);
      }
    }
    return out;
  }

  lookupDomain(domain: string): Indicator | null {
    const normalized = normalizeDomain(domain);
    if (!normalized) return null;
    // Exact match, or a subdomain of a blocked registrable domain.
    let current = normalized;
    for (;;) {
      const hit = this.domains.get(current);
      if (hit) return hit;
      const dot = current.indexOf(".");
      if (dot < 0) return null;
      current = current.slice(dot + 1);
      if (!current.includes(".")) return this.domains.get(current) ?? null;
    }
  }

  lookupHash(hash: string): Indicator | null {
    const normalized = hash.trim().toLowerCase();
    if (!HASH_RE.test(normalized)) return null;
    return this.hashes.get(normalized) ?? null;
  }

  knownExploited(): VulnRecord[] {
    return [...this.byId.values()].filter((r) => r.knownExploited);
  }

  stats(now: Date = new Date()): IntelStats {
    const newest = this.datasets
      .map((d) => d.sourceUpdatedAt)
      .filter((d): d is string => Boolean(d))
      .sort().pop();
    const stale = this.datasets.length > 0 && (!newest
      || now.getTime() - Date.parse(newest) > STALE_AFTER_DAYS * 86400000);
    return {
      recordCount: this.byId.size,
      kevCount: this.knownExploited().length,
      indicatorCount: this.domains.size + this.hashes.size,
      domainIndicators: this.domains.size,
      hashIndicators: this.hashes.size,
      datasets: [...this.datasets],
      stale,
      newestSourceUpdatedAt: newest,
    };
  }

  serialize(): string {
    return JSON.stringify({
      intelApiVersion: INTEL_API_VERSION,
      records: [...this.byId.values()],
      indicators: [...this.domains.values(), ...this.hashes.values()],
      datasets: this.datasets,
    });
  }

  static deserialize(text: string): IntelStore | null {
    try {
      const data = JSON.parse(text) as Record<string, unknown>;
      if (!Array.isArray(data.records) || !Array.isArray(data.indicators)) return null;
      const store = new IntelStore();
      for (const raw of data.records.slice(0, MAX_RECORDS_PER_IMPORT)) {
        if (!isRecord(raw) || typeof raw.id !== "string") continue;
        const record = raw as unknown as VulnRecord;
        store.byId.set(record.id, record);
        store.indexRecord(record);
      }
      for (const raw of data.indicators.slice(0, MAX_RECORDS_PER_IMPORT)) {
        if (!isRecord(raw) || typeof raw.value !== "string") continue;
        const indicator = raw as unknown as Indicator;
        (indicator.type === "hash" ? store.hashes : store.domains)
          .set(indicator.value, indicator);
      }
      if (Array.isArray(data.datasets)) {
        store.datasets = data.datasets as DatasetMeta[];
      }
      return store;
    } catch {
      return null;
    }
  }
}

/** Documented name matching: exact, or dependency name ending in
 * ":product" / "/product" for CPE-style vendor:product records
 * (e.g. Maven org.apache.logging.log4j:log4j-core vs apache:log4j
 * does NOT match — product differs; log4j-core vs log4j-core does). */
function packageNameMatches(pkg: AffectedPackage, depNameLower: string): boolean {
  const name = pkg.name.toLowerCase();
  if (name === depNameLower) return true;
  const product = name.includes(":") ? name.split(":").pop() ?? name : name;
  return depNameLower.endsWith(`:${product}`) || depNameLower.endsWith(`/${product}`);
}

/* ---------------- correlation ---------------- */

export interface DependencyRef {
  name: string;
  version: string;
  ecosystem?: string;
  file?: string;
  line?: number;
}

const MANIFEST_ECOSYSTEMS: Record<string, string> = {
  "package.json": "npm",
  "requirements.txt": "PyPI",
  "pipfile": "PyPI",
  "composer.json": "Packagist",
  "go.mod": "Go",
  "cargo.toml": "crates.io",
  "pubspec.yaml": "Pub",
  "gemfile": "RubyGems",
  "pom.xml": "Maven",
  "build.gradle": "Maven",
  "build.gradle.kts": "Maven",
  "package.swift": "SwiftURL",
};

export function ecosystemForManifest(name: string): string {
  const base = name.split("/").pop()?.toLowerCase() ?? "";
  if (base.endsWith(".csproj")) return "NuGet";
  return MANIFEST_ECOSYSTEMS[base] ?? "generic";
}

export interface DependencyMatch {
  record: VulnRecord;
  dep: DependencyRef;
  pinned: string;
  matchedRange: string;
  /** true = ecosystem+name exact; false = documented name match. */
  ecosystemExact: boolean;
}

/** Match dependencies against imported records. No package+version
 * match → no result. Unpinned version specs are never matched. */
export function matchDependencies(
  deps: DependencyRef[], store: IntelStore,
): DependencyMatch[] {
  const matches: DependencyMatch[] = [];
  for (const dep of deps) {
    const pinned = pinnedVersion(dep.version);
    if (!pinned) continue;
    const ecosystem = dep.ecosystem ?? "generic";
    const exact = store.recordsForPackage(ecosystem, dep.name);
    const exactIds = new Set(exact.map((r) => r.id));
    const candidates: Array<{ record: VulnRecord; ecosystemExact: boolean }> = [
      ...exact.map((record) => ({ record, ecosystemExact: true })),
      ...store.recordsForPackageName(dep.name)
        .filter((r) => !exactIds.has(r.id))
        .map((record) => ({ record, ecosystemExact: false })),
    ];
    for (const { record, ecosystemExact } of candidates) {
      if (record.status === "withdrawn") continue;
      for (const pkg of record.affected) {
        const nameOk = ecosystemExact
          ? pkg.ecosystem.toLowerCase() === ecosystem.toLowerCase()
            && pkg.name.toLowerCase() === dep.name.toLowerCase()
          : packageNameMatches(pkg, dep.name.toLowerCase());
        if (!nameOk) continue;
        const hitRange = pkg.ranges.find((r) => versionInRange(pinned, r));
        const hitVersion = pkg.versions?.some(
          (v) => compareVersions(v, pinned) === 0);
        if (hitRange || hitVersion) {
          matches.push({
            record, dep, pinned, ecosystemExact,
            matchedRange: hitRange ? rangeText(hitRange) : `= ${pinned}`,
          });
          break;
        }
      }
    }
  }
  return matches;
}

const INTEL_TEXT = {
  depExplanation: {
    bn: "এই dependency-র সংস্করণ আমদানি করা vulnerability dataset-এর পরিচিত দুর্বল range-এর মধ্যে পড়ে।",
    en: "This dependency version falls inside a known-vulnerable range from the imported vulnerability dataset.",
  },
  depRemediation: {
    bn: "Dataset-এ উল্লেখিত fixed সংস্করণ বা তার পরের সংস্করণে update করুন, তারপর আবার যাচাই করুন।",
    en: "Update to the fixed version named in the dataset (or later), then re-check.",
  },
  domainExplanation: {
    bn: "এই domain আমদানি করা threat indicator তালিকায় আছে।",
    en: "This domain appears in the imported threat indicator list.",
  },
  domainRemediation: {
    bn: "লিংকটি খুলবেন না, তথ্য দেবেন না। সন্দেহ হলে অফিসিয়াল অ্যাপ/ওয়েবসাইট নিজে লিখে যান।",
    en: "Do not open the link or enter information. Type the official app/site address yourself.",
  },
  hashExplanation: {
    bn: "এই ফাইলের hash আমদানি করা threat indicator তালিকায় আছে।",
    en: "This file hash appears in the imported threat indicator list.",
  },
  hashRemediation: {
    bn: "ফাইলটি চালাবেন না। মুছে ফেলুন এবং বিশ্বস্ত উৎস থেকে আবার নিন।",
    en: "Do not run the file. Delete it and re-download from a trusted source.",
  },
};

function matchToSpec(match: DependencyMatch, datasetLabel: string): FindingSpec {
  const { record, dep, pinned } = match;
  const kev = record.knownExploited
    ? `; CISA KEV known-exploited since ${record.knownExploited.dateAdded.slice(0, 10)}`
    : "";
  const cvss = record.cvssScore !== undefined ? `; CVSS ${record.cvssScore}` : "";
  return {
    id: "INT-001", ruleId: "INT-001",
    category: "dependency",
    severity: record.severity,
    confidence: match.ecosystemExact ? 95 : 85,
    referenceValue: dep.file ?? dep.name,
    line: dep.line, column: 1,
    evidence: redact(
      `${dep.name} ${pinned} matches ${record.id}` +
      (record.aliases.length ? ` (${record.aliases.join(", ")})` : "") +
      ` affected ${match.matchedRange} (dataset: ${datasetLabel})${cvss}${kev}`),
    explanation: INTEL_TEXT.depExplanation,
    remediation: INTEL_TEXT.depRemediation,
    intel: {
      cveId: parseCveId(record.id)?.id
        ?? record.aliases.find((a) => isCveId(a)),
      cvssScore: record.cvssScore,
      knownExploited: Boolean(record.knownExploited),
      dataset: datasetLabel,
    },
  };
}

/** Correlate manifest files against the store → shared-schema result. */
export function correlateManifests(
  files: SourceFileInput[], store: IntelStore,
): AnalysisResult {
  const manifests = files.filter((f) => isManifest(f.name));
  if (!manifests.length) throw new Error("no-manifest");
  const deps: DependencyRef[] = [];
  for (const file of manifests) {
    const ecosystem = ecosystemForManifest(file.name);
    for (const dep of parseManifest(file.name, file.text)) {
      deps.push({
        name: dep.name, version: dep.version, ecosystem,
        file: dep.file, line: dep.line,
      });
    }
  }
  const stats = store.stats();
  const datasetLabel = stats.datasets.length
    ? stats.datasets.map((d) => `${d.name} ${d.version}`).join(", ")
    : "no dataset imported";
  const matches = matchDependencies(deps, store);
  const specs = matches.map((m) => matchToSpec(m, datasetLabel));
  return makeResult("web-intel", { kind: "source", value: manifests[0].name },
    specs, {
      manifests: manifests.map((m) => m.name).join(", "),
      dependencies: String(deps.length),
      intelRecords: String(stats.recordCount),
      knownExploited: String(stats.kevCount),
      datasets: datasetLabel,
      stale: stats.stale ? "yes — dataset may be outdated" : "no",
    });
}

/** Domain indicator lookup → shared-schema result (INT-003). */
export function correlateDomain(domain: string, store: IntelStore): AnalysisResult {
  const normalized = normalizeDomain(domain) ?? domain.trim().toLowerCase();
  const hit = store.lookupDomain(domain);
  const specs: FindingSpec[] = hit ? [{
    id: "INT-003", ruleId: "INT-003", category: "phishing",
    severity: "HIGH", confidence: hit.confidence,
    referenceValue: normalized,
    evidence: redact(`${normalized} matched indicator ${hit.value} (source: ${hit.source})`),
    explanation: INTEL_TEXT.domainExplanation,
    remediation: INTEL_TEXT.domainRemediation,
    intel: { dataset: hit.source },
  }] : [];
  return makeResult("web-intel", { kind: "domain", value: normalized }, specs, {
    domain: normalized,
    domainIndicators: String(store.stats().domainIndicators),
    matched: hit ? "yes" : "no",
  });
}

/** File-hash indicator lookup → shared-schema result (INT-004). */
export function correlateHash(hash: string, store: IntelStore): AnalysisResult {
  const normalized = hash.trim().toLowerCase();
  const hit = store.lookupHash(hash);
  const specs: FindingSpec[] = hit ? [{
    id: "INT-004", ruleId: "INT-004", category: "integrity",
    severity: "CRITICAL", confidence: hit.confidence,
    referenceValue: normalized.slice(0, 64),
    evidence: redact(`hash matched imported indicator (source: ${hit.source})`),
    explanation: INTEL_TEXT.hashExplanation,
    remediation: INTEL_TEXT.hashRemediation,
    intel: { dataset: hit.source },
  }] : [];
  return makeResult("web-intel", { kind: "file", value: normalized.slice(0, 64) },
    specs, {
      hashIndicators: String(store.stats().hashIndicators),
      matched: hit ? "yes" : "no",
    });
}

/* ---------------- versioned interface (v1) ----------------
 * The contract Android (Kotlin/SQLite) and any future backend
 * implement. Web implementation: IntelStore + functions above.
 * Full design: docs/THREAT-INTELLIGENCE.md. */

export interface IntelApiV1 {
  apiVersion: typeof INTEL_API_VERSION;
  lookupVuln(id: string): VulnRecord | null;
  searchVulns(query: string, limit?: number): VulnRecord[];
  matchDependencies(deps: DependencyRef[]): DependencyMatch[];
  lookupDomain(domain: string): Indicator | null;
  lookupHash(hash: string): Indicator | null;
  importDataset(text: string, name?: string): {
    meta: DatasetMeta; merge: MergeStats; rejected: number;
    rejectionSamples: string[];
  };
  stats(): IntelStats;
}

export function createIntelApi(store: IntelStore): IntelApiV1 {
  return {
    apiVersion: INTEL_API_VERSION,
    lookupVuln: (id) => store.lookup(id),
    searchVulns: (query, limit) => store.search(query, limit),
    matchDependencies: (deps) => matchDependencies(deps, store),
    lookupDomain: (domain) => store.lookupDomain(domain),
    lookupHash: (hash) => store.lookupHash(hash),
    importDataset: (text, name) => {
      const parsed = parseDataset(text, name);
      const datasetName = name?.trim() || parsed.format;
      const merge = store.merge(parsed, datasetName);
      const meta = store.stats().datasets.at(-1) as DatasetMeta;
      return {
        meta, merge,
        rejected: parsed.rejected,
        rejectionSamples: parsed.rejectionSamples,
      };
    },
    stats: () => store.stats(),
  };
}

export { ENGINE_VERSION };
