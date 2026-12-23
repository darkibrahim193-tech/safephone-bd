/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { redact, ENGINE_VERSION } from "./tools.js";
import { exposurePoints, validateFinding } from "./priority.js";
import type { AnalysisResult, Finding, Severity } from "./types.js";

/** Phase 21 — Enterprise Risk Management & Security Compliance Center.
 *
 * One central register for findings produced by every SafePhone BD
 * module (web tools, source analyzers, API, supply chain, forensics,
 * threat intelligence, plugins), with assets, transparent risk
 * prioritization, compliance mapping, remediation workflow, policies,
 * snapshots and reports. Everything is local: no cloud, no paid API,
 * no LLM, no asset discovery or scanning is performed here — assets
 * and findings are added manually or imported by the user.
 *
 * Honesty rules (enforced in code and tests):
 * - Missing evidence is "Not Assessed", never "Compliant". A control
 *   is Compliant only after an explicit manual assessment that
 *   carries an evidence note, and only while no mapped finding is
 *   open. This tool never claims formal compliance or certification.
 * - Exploitation status comes only from imported intel evidence on a
 *   finding (CISA KEV flag / recorded CVSS). Nothing is invented.
 * - Risk acceptance and false-positive closure require a written
 *   explanation and an authorized role; they are never silent.
 * - Roles (Admin/Analyst/Viewer) are local in-app profiles for a
 *   single-user web app. They gate actions in this UI and in this
 *   module, but they are NOT server-enforced access control: anyone
 *   with the device/browser profile can change role. Documented in
 *   docs/RISK-COMPLIANCE.md.
 * - Evidence/reference values are redacted on ingest (shared
 *   redaction), so secrets cannot ride into the register or reports. */

export type Role = "admin" | "analyst" | "viewer";
export type AssetType = "website" | "api" | "application" | "repository"
  | "project" | "dependency" | "android-app" | "network";
export type Importance = "critical" | "high" | "medium" | "low";
export type Exposure = "internet" | "internal" | "isolated";
export type EntryStatus = "open" | "in-progress" | "pending-verification"
  | "resolved" | "accepted-risk" | "false-positive";
export type ControlStatus = "compliant" | "partially-compliant"
  | "non-compliant" | "not-assessed" | "not-applicable";
export type RiskAction = "view" | "import" | "manage-assets" | "remediate"
  | "accept-risk" | "assess-compliance" | "manage-policy" | "export";

const ROLE_PERMISSIONS: Record<Role, RiskAction[]> = {
  admin: ["view", "import", "manage-assets", "remediate", "accept-risk",
    "assess-compliance", "manage-policy", "export"],
  analyst: ["view", "import", "manage-assets", "remediate",
    "assess-compliance", "export"],
  viewer: ["view"],
};

export function canPerform(role: Role, action: RiskAction): boolean {
  return ROLE_PERMISSIONS[role]?.includes(action) ?? false;
}

function requireRole(role: Role, action: RiskAction): void {
  if (!canPerform(role, action)) {
    throw new Error(`permission-denied: role "${role}" cannot "${action}"`);
  }
}

export interface Asset {
  id: string;
  name: string;
  type: AssetType;
  owner: string;
  environment: string;
  importance: Importance;
  exposure: Exposure;
  createdAt: string;
  lastAssessmentAt?: string;
}

export interface Activity {
  at: string;
  actor: Role;
  action: string;
  detail: string;
}

export interface RegisterEntry {
  id: string;
  fingerprint: string;
  finding: Finding;
  assetId?: string;
  occurrences: number;
  scanners: string[];
  sources: string[];
  firstSeenAt: string;
  lastSeenAt: string;
  status: EntryStatus;
  statusReason?: string;
  owner?: string;
  history: Activity[];
}

export interface RemediationTask {
  id: string;
  entryId: string;
  title: string;
  owner: string;
  priority: number;
  targetDate: string;
  status: EntryStatus;
  statusReason?: string;
  createdAt: string;
  history: Activity[];
}

export interface ManualAssessment {
  controlId: string;
  status: "compliant" | "partially-compliant" | "not-applicable";
  evidence: string;
  assessor: string;
  owner?: string;
  reviewDate?: string;
  at: string;
}

export interface Policies {
  slaDays: Record<Severity, number>;
  retentionDays: number;
  assessmentScheduleDays: number;
  riskAcceptancePolicy: string;
}

export interface Snapshot {
  at: string;
  totalEntries: number;
  openBySeverity: Record<Severity, number>;
  resolved: number;
  acceptedRisk: number;
  overdueTasks: number;
}

export interface AuditEvent {
  at: string;
  actor: Role;
  action: string;
  detail: string;
}

export const DEFAULT_POLICIES: Policies = {
  slaDays: { CRITICAL: 7, HIGH: 30, MEDIUM: 90, LOW: 180, INFO: 365 },
  retentionDays: 365,
  assessmentScheduleDays: 90,
  riskAcceptancePolicy:
    "Risk acceptance requires a written explanation and an Admin action; " +
    "accepted risks are reviewed at the next assessment.",
};

const RISK_SEVERITIES: Severity[] = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
const RISK_SEVERITY_BASE: Record<Severity, number> = {
  CRITICAL: 80, HIGH: 60, MEDIUM: 40, LOW: 20, INFO: 0,
};
export const MAX_ENTRIES = 5000;
export const MAX_ASSETS = 500;
export const MAX_IMPORT_BYTES = 5 * 1024 * 1024;

function riskNowIso(): string { return new Date().toISOString(); }
let idCounter = 0;
function newId(prefix: string): string {
  idCounter++;
  return `${prefix}-${Date.now().toString(36)}-${idCounter.toString(36)}`;
}
function clean(text: unknown, max = 512): string {
  return typeof text === "string" ? redact(text).slice(0, max).trim() : "";
}

/** Stable fingerprint: same rule + asset + reference + evidence is the
 * same risk, counted once with an occurrence count. */
export function fingerprintOf(finding: Finding, assetId?: string): string {
  const raw = [finding.findingId, assetId ?? "", finding.reference.kind,
    finding.reference.value, finding.reference.line ?? "",
    finding.evidence].join("|");
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < raw.length; i++) {
    h1 = Math.imul(h1 ^ raw.charCodeAt(i), 0x01000193) >>> 0;
    h2 = Math.imul(h2 + raw.charCodeAt(i), 31) >>> 0;
  }
  return `fp-${h1.toString(16).padStart(8, "0")}${h2.toString(16).padStart(8, "0")}`;
}

/* ---------------- risk prioritization v2 ---------------- */

export interface RiskFactor { factor: string; points: number; detail: string }
export interface RiskScore {
  score: number;
  band: string;
  factors: RiskFactor[];
  remediationAvailable: boolean;
}

/** Transparent score 0–99. Severity base keeps bands ordered (bonus
 * capped at 19, as in the Phase 10 queue); every factor is listed
 * with its points and the evidence behind it. KEV/CVSS points exist
 * only when imported intel put them on the finding. */
export function riskScore(entry: RegisterEntry, asset?: Asset): RiskScore {
  const f = entry.finding;
  const factors: RiskFactor[] = [];
  const base = RISK_SEVERITY_BASE[f.severity];
  factors.push({ factor: "severity", points: base, detail: `${f.severity} base` });
  const confidence = Math.round(9 * Math.min(100, Math.max(0, f.confidence)) / 100);
  factors.push({
    factor: "confidence", points: confidence,
    detail: `finding confidence ${f.confidence}%`,
  });
  const exposure = asset
    ? (asset.exposure === "internet" ? 5 : asset.exposure === "internal" ? 3 : 0)
    : exposurePoints(f);
  factors.push({
    factor: "exposure", points: exposure,
    detail: asset ? `asset exposure: ${asset.exposure}`
      : "exposure signal from finding context (no asset linked)",
  });
  const importance = asset
    ? ({ critical: 5, high: 3, medium: 1, low: 0 } as Record<Importance, number>)[asset.importance]
    : 0;
  factors.push({
    factor: "asset-importance", points: importance,
    detail: asset ? `asset importance: ${asset.importance}` : "no asset linked",
  });
  let intel = 0;
  let intelDetail = "no imported intel evidence on this finding";
  if (f.intel?.knownExploited) {
    intel = 8;
    intelDetail = `known exploited per imported dataset${f.intel.cveId ? ` (${f.intel.cveId}, CISA KEV)` : " (CISA KEV)"}`;
  } else if (typeof f.intel?.cvssScore === "number") {
    intel = f.intel.cvssScore >= 9 ? 5 : f.intel.cvssScore >= 7 ? 3
      : f.intel.cvssScore >= 4 ? 1 : 0;
    intelDetail = `CVSS ${f.intel.cvssScore} from imported dataset${f.intel.cveId ? ` (${f.intel.cveId})` : ""}`;
  }
  factors.push({ factor: "exploitation-evidence", points: intel, detail: intelDetail });
  const recurrence = Math.min(5, Math.max(0, entry.occurrences - 1) * 3);
  factors.push({
    factor: "recurrence", points: recurrence,
    detail: `seen ${entry.occurrences} time(s) after deduplication`,
  });
  const bonusRaw = confidence + exposure + importance + intel + recurrence;
  const bonus = Math.min(19, bonusRaw);
  if (bonusRaw > 19) {
    factors.push({
      factor: "bonus-cap", points: 19 - bonusRaw,
      detail: "bonus capped at 19 so severity bands never cross",
    });
  }
  const score = base + bonus;
  const band = score >= 80 ? "P1-critical" : score >= 60 ? "P2-high"
    : score >= 40 ? "P3-medium" : score >= 20 ? "P4-low" : "P5-info";
  return {
    score, band, factors,
    remediationAvailable: Boolean(f.remediation.en.trim()),
  };
}

/* ---------------- compliance catalogs ----------------
 * Official identifiers with short paraphrased titles. ASVS, NIST CSF
 * categories and ISO Annex A are representative SUBSETS, labelled as
 * such everywhere they are shown — full catalogs are large licensed /
 * versioned documents and are not reproduced here. Mapping a finding
 * to a control is an aid for review, not a compliance verdict. */

export interface Control {
  id: string;
  framework: string;
  title: string;
}

export interface Framework {
  id: string;
  name: string;
  subset: boolean;
  controls: Control[];
}

function controls(framework: string, rows: Array<[string, string]>): Control[] {
  return rows.map(([id, title]) => ({ id, framework, title }));
}

export const FRAMEWORKS: Framework[] = [
  {
    id: "owasp-top10", name: "OWASP Top 10 (2021)", subset: false,
    controls: controls("owasp-top10", [
      ["A01:2021", "Broken Access Control"],
      ["A02:2021", "Cryptographic Failures"],
      ["A03:2021", "Injection"],
      ["A04:2021", "Insecure Design"],
      ["A05:2021", "Security Misconfiguration"],
      ["A06:2021", "Vulnerable and Outdated Components"],
      ["A07:2021", "Identification and Authentication Failures"],
      ["A08:2021", "Software and Data Integrity Failures"],
      ["A09:2021", "Security Logging and Monitoring Failures"],
      ["A10:2021", "Server-Side Request Forgery (SSRF)"],
    ]),
  },
  {
    id: "owasp-api-top10", name: "OWASP API Security Top 10 (2023)", subset: false,
    controls: controls("owasp-api-top10", [
      ["API1:2023", "Broken Object Level Authorization"],
      ["API2:2023", "Broken Authentication"],
      ["API3:2023", "Broken Object Property Level Authorization"],
      ["API4:2023", "Unrestricted Resource Consumption"],
      ["API5:2023", "Broken Function Level Authorization"],
      ["API6:2023", "Unrestricted Access to Sensitive Business Flows"],
      ["API7:2023", "Server Side Request Forgery"],
      ["API8:2023", "Security Misconfiguration"],
      ["API9:2023", "Improper Inventory Management"],
      ["API10:2023", "Unsafe Consumption of APIs"],
    ]),
  },
  {
    id: "owasp-asvs", name: "OWASP ASVS 4.0 (representative subset)", subset: true,
    controls: controls("owasp-asvs", [
      ["V2.1.1", "User-set passwords at least 12 characters"],
      ["V2.1.7", "Passwords checked against breached-password lists"],
      ["V3.4.1", "Session cookies use the Secure attribute"],
      ["V3.4.2", "Session cookies use the HttpOnly attribute"],
      ["V3.4.3", "Session cookies use SameSite"],
      ["V4.1.1", "Access control enforced on trusted server side"],
      ["V4.2.1", "Sensitive data/functions protected from IDOR"],
      ["V5.3.4", "SQL injection prevented (parameterized queries)"],
      ["V7.1.1", "Sensitive data not logged"],
      ["V9.1.1", "TLS used for all client connectivity"],
      ["V10.3.2", "Auto-updates over secure channels with signature checks"],
      ["V14.2.1", "Components are up to date"],
      ["V14.4.1", "Security headers present on responses"],
      ["V14.4.3", "Content Security Policy configured"],
    ]),
  },
  {
    id: "cis-v8", name: "CIS Controls v8", subset: false,
    controls: controls("cis-v8", [
      ["CIS-1", "Inventory and Control of Enterprise Assets"],
      ["CIS-2", "Inventory and Control of Software Assets"],
      ["CIS-3", "Data Protection"],
      ["CIS-4", "Secure Configuration of Enterprise Assets and Software"],
      ["CIS-5", "Account Management"],
      ["CIS-6", "Access Control Management"],
      ["CIS-7", "Continuous Vulnerability Management"],
      ["CIS-8", "Audit Log Management"],
      ["CIS-9", "Email and Web Browser Protections"],
      ["CIS-10", "Malware Defenses"],
      ["CIS-11", "Data Recovery"],
      ["CIS-12", "Network Infrastructure Management"],
      ["CIS-13", "Network Monitoring and Defense"],
      ["CIS-14", "Security Awareness and Skills Training"],
      ["CIS-15", "Service Provider Management"],
      ["CIS-16", "Application Software Security"],
      ["CIS-17", "Incident Response Management"],
      ["CIS-18", "Penetration Testing"],
    ]),
  },
  {
    id: "nist-csf", name: "NIST CSF 2.0 (functions + representative categories)", subset: true,
    controls: controls("nist-csf", [
      ["GV.OC", "Govern: Organizational Context"],
      ["GV.RM", "Govern: Risk Management Strategy"],
      ["GV.SC", "Govern: Cybersecurity Supply Chain Risk Management"],
      ["ID.AM", "Identify: Asset Management"],
      ["ID.RA", "Identify: Risk Assessment"],
      ["ID.IM", "Identify: Improvement"],
      ["PR.AA", "Protect: Identity Management, Authentication and Access Control"],
      ["PR.AT", "Protect: Awareness and Training"],
      ["PR.DS", "Protect: Data Security"],
      ["PR.PS", "Protect: Platform Security"],
      ["DE.CM", "Detect: Continuous Monitoring"],
      ["DE.AE", "Detect: Adverse Event Analysis"],
      ["RS.MA", "Respond: Incident Management"],
      ["RC.RP", "Recover: Incident Recovery Plan Execution"],
    ]),
  },
  {
    id: "iso-27001", name: "ISO/IEC 27001:2022 Annex A (representative subset)", subset: true,
    controls: controls("iso-27001", [
      ["ISO-5.1", "Policies for information security"],
      ["ISO-5.15", "Access control"],
      ["ISO-5.17", "Authentication information"],
      ["ISO-5.19", "Information security in supplier relationships"],
      ["ISO-5.28", "Collection of evidence"],
      ["ISO-5.31", "Legal, statutory, regulatory and contractual requirements"],
      ["ISO-6.3", "Information security awareness, education and training"],
      ["ISO-8.2", "Privileged access rights"],
      ["ISO-8.3", "Information access restriction"],
      ["ISO-8.8", "Management of technical vulnerabilities"],
      ["ISO-8.9", "Configuration management"],
      ["ISO-8.13", "Information backup"],
      ["ISO-8.15", "Logging"],
      ["ISO-8.24", "Use of cryptography"],
      ["ISO-8.26", "Application security requirements"],
      ["ISO-8.28", "Secure coding"],
    ]),
  },
];

export const ALL_CONTROLS: Control[] = FRAMEWORKS.flatMap((f) => f.controls);
const CONTROL_IDS = new Set(ALL_CONTROLS.map((c) => c.id));

/** Rule-family / category → control mapping. Defensible, coarse
 * mapping for review triage; CWE and MITRE ATT&CK references are
 * attached separately where the link is well established. */
const CATEGORY_CONTROLS: Record<string, string[]> = {
  "http-header": ["A05:2021", "API8:2023", "V14.4.1", "CIS-4", "PR.PS", "ISO-8.9"],
  "web-config": ["A05:2021", "API8:2023", "V14.4.3", "CIS-4", "PR.PS", "ISO-8.9"],
  "cors": ["A05:2021", "API8:2023", "CIS-4", "PR.PS", "ISO-8.9"],
  "cookie": ["A05:2021", "V3.4.1", "V3.4.2", "V3.4.3", "CIS-4", "PR.PS"],
  "certificate": ["A02:2021", "V9.1.1", "CIS-3", "PR.DS", "ISO-8.24"],
  "tls": ["A02:2021", "V9.1.1", "CIS-3", "PR.DS", "ISO-8.24"],
  "tls-verification": ["A02:2021", "V9.1.1", "CIS-16", "PR.DS", "ISO-8.24"],
  "dns-spf": ["A05:2021", "CIS-9", "PR.PS"],
  "dns-dmarc": ["A05:2021", "CIS-9", "PR.PS"],
  "dns-dkim": ["A05:2021", "CIS-9", "PR.PS"],
  "password": ["A07:2021", "API2:2023", "V2.1.1", "V2.1.7", "CIS-5", "PR.AA", "ISO-5.17"],
  "hardcoded-secret": ["A07:2021", "CIS-3", "CIS-16", "PR.AA", "ISO-8.28"],
  "cross-file": ["A07:2021", "CIS-3", "CIS-16", "PR.AA", "ISO-8.28"],
  "sql-injection": ["A03:2021", "V5.3.4", "CIS-16", "PR.PS", "ISO-8.28"],
  "command-injection": ["A03:2021", "CIS-16", "PR.PS", "ISO-8.28"],
  "code-injection": ["A03:2021", "CIS-16", "PR.PS", "ISO-8.28"],
  "xss": ["A03:2021", "CIS-16", "PR.PS", "ISO-8.28"],
  "path-traversal": ["A01:2021", "CIS-16", "PR.AA", "ISO-8.3"],
  "ssrf": ["A10:2021", "API7:2023", "CIS-16", "PR.PS"],
  "weak-crypto": ["A02:2021", "CIS-3", "PR.DS", "ISO-8.24"],
  "unsafe-deserialization": ["A08:2021", "CIS-16", "PR.PS", "ISO-8.28"],
  "xxe": ["A05:2021", "CIS-16", "PR.PS", "ISO-8.28"],
  "file-upload": ["A04:2021", "CIS-16", "PR.PS", "ISO-8.26"],
  "dependency": ["A06:2021", "V14.2.1", "CIS-2", "CIS-7", "GV.SC", "ISO-8.8"],
  "integrity": ["A08:2021", "CIS-2", "CIS-7", "PR.PS", "ISO-8.8"],
  "file-identity": ["A08:2021", "CIS-10", "DE.CM", "ISO-5.28"],
  "url": ["CIS-9", "PR.AT", "DE.CM"],
  "phishing": ["CIS-9", "PR.AT", "ISO-6.3"],
  "scam": ["CIS-9", "PR.AT", "ISO-6.3"],
};

const PREFIX_CONTROLS: Array<[string, string[]]> = [
  ["HDR-", ["A05:2021", "API8:2023", "V14.4.1", "CIS-4", "PR.PS", "ISO-8.9"]],
  ["API-", ["API8:2023", "A01:2021", "CIS-16", "PR.PS", "ISO-8.26"]],
  ["JWT-", ["API2:2023", "A07:2021", "CIS-6", "PR.AA", "ISO-5.17"]],
  ["GQL-", ["API4:2023", "API8:2023", "CIS-16", "PR.PS"]],
  ["SUP-", ["A06:2021", "A08:2021", "CIS-2", "CIS-15", "GV.SC", "ISO-5.19"]],
  ["CICD-", ["A08:2021", "CIS-16", "GV.SC", "PR.PS", "ISO-8.9"]],
  ["INT-", ["A06:2021", "V14.2.1", "CIS-7", "ID.RA", "ISO-8.8"]],
  ["FOR-", ["CIS-10", "DE.CM", "DE.AE", "ISO-5.28"]],
  ["PWD-", ["A07:2021", "V2.1.1", "CIS-5", "PR.AA", "ISO-5.17"]],
];

const CATEGORY_CWE: Record<string, string> = {
  "sql-injection": "CWE-89", "xss": "CWE-79",
  "command-injection": "CWE-78", "code-injection": "CWE-94",
  "path-traversal": "CWE-22", "ssrf": "CWE-918",
  "hardcoded-secret": "CWE-798", "weak-crypto": "CWE-327",
  "unsafe-deserialization": "CWE-502", "xxe": "CWE-611",
  "file-upload": "CWE-434", "tls-verification": "CWE-295",
  "password": "CWE-521",
};

const CATEGORY_ATTACK: Record<string, string> = {
  "sql-injection": "T1190 Exploit Public-Facing Application",
  "command-injection": "T1059 Command and Scripting Interpreter",
  "hardcoded-secret": "T1552 Unsecured Credentials",
  "cross-file": "T1552 Unsecured Credentials",
  "dependency": "T1195 Supply Chain Compromise",
  "phishing": "T1566 Phishing",
  "password": "T1110 Brute Force",
};

export function controlsForFinding(finding: Finding): string[] {
  const set = new Set<string>(CATEGORY_CONTROLS[finding.category] ?? []);
  for (const [prefix, ids] of PREFIX_CONTROLS) {
    if (finding.findingId.startsWith(prefix)) ids.forEach((id) => set.add(id));
  }
  return [...set].filter((id) => CONTROL_IDS.has(id)).sort();
}

export function cweForFinding(finding: Finding): string | undefined {
  if (finding.cwe && /^CWE-\d+$/.test(finding.cwe)) return finding.cwe;
  return CATEGORY_CWE[finding.category];
}

export function attackForFinding(finding: Finding): string | undefined {
  if (finding.findingId.startsWith("SUP-") || finding.findingId.startsWith("CICD-")) {
    return "T1195 Supply Chain Compromise";
  }
  if (finding.findingId.startsWith("INT-")) {
    return "T1190 Exploit Public-Facing Application";
  }
  return CATEGORY_ATTACK[finding.category];
}

/* ---------------- the store ---------------- */

export interface IngestResult {
  added: number;
  duplicates: number;
  rejected: number;
}

const OPEN_STATUSES: EntryStatus[] = ["open", "in-progress", "pending-verification"];
export function isOpenStatus(s: EntryStatus): boolean {
  return OPEN_STATUSES.includes(s);
}

export class RiskStore {
  assets: Asset[] = [];
  entries: RegisterEntry[] = [];
  tasks: RemediationTask[] = [];
  assessments: ManualAssessment[] = [];
  policies: Policies = structuredClone(DEFAULT_POLICIES);
  snapshots: Snapshot[] = [];
  audit: AuditEvent[] = [];
  createdAt = riskNowIso();
  lastUpdatedAt = this.createdAt;

  private log(actor: Role, action: string, detail: string): void {
    this.audit.push({ at: riskNowIso(), actor, action, detail: clean(detail, 1024) });
    if (this.audit.length > 2000) this.audit = this.audit.slice(-2000);
    this.lastUpdatedAt = riskNowIso();
  }

  assetById(id?: string): Asset | undefined {
    return id ? this.assets.find((a) => a.id === id) : undefined;
  }
  entryById(id: string): RegisterEntry | undefined {
    return this.entries.find((e) => e.id === id);
  }

  /* ----- assets (manual inventory only; no discovery) ----- */
  addAsset(role: Role, input: {
    name: string; type: AssetType; owner?: string; environment?: string;
    importance?: Importance; exposure?: Exposure;
  }): Asset {
    requireRole(role, "manage-assets");
    const name = clean(input.name, 200);
    if (!name) throw new Error("asset-name-required");
    if (this.assets.length >= MAX_ASSETS) throw new Error("asset-limit");
    const asset: Asset = {
      id: newId("asset"),
      name,
      type: input.type,
      owner: clean(input.owner, 200),
      environment: clean(input.environment, 100) || "unspecified",
      importance: input.importance ?? "medium",
      exposure: input.exposure ?? "internal",
      createdAt: riskNowIso(),
    };
    this.assets.push(asset);
    this.log(role, "asset-added", `${asset.name} (${asset.type})`);
    return asset;
  }

  removeAsset(role: Role, assetId: string): void {
    requireRole(role, "manage-assets");
    this.assets = this.assets.filter((a) => a.id !== assetId);
    for (const e of this.entries) if (e.assetId === assetId) delete e.assetId;
    this.log(role, "asset-removed", assetId);
  }

  /* ----- ingest ----- */
  ingest(role: Role, input: unknown, options?: {
    assetId?: string; sourceLabel?: string;
  }): IngestResult {
    requireRole(role, "import");
    const results: unknown[] = Array.isArray(input) ? input
      : (typeof input === "object" && input !== null
        && Array.isArray((input as AnalysisResult).findings)) ? [input] : [];
    const asset = options?.assetId ? this.assetById(options.assetId) : undefined;
    if (options?.assetId && !asset) throw new Error("unknown-asset");
    const sourceLabel = clean(options?.sourceLabel, 100) || "import";
    let added = 0, duplicates = 0, rejected = 0;
    for (const result of results) {
      if (typeof result !== "object" || result === null) continue;
      const findings = (result as AnalysisResult).findings;
      if (!Array.isArray(findings)) continue;
      for (const raw of findings) {
        const finding = validateFinding(raw);
        if (!finding) { rejected++; continue; }
        const fp = fingerprintOf(finding, asset?.id);
        const existing = this.entries.find((e) => e.fingerprint === fp);
        if (existing) {
          duplicates++;
          existing.occurrences++;
          existing.lastSeenAt = riskNowIso();
          if (!existing.scanners.includes(finding.scannerId)) {
            existing.scanners.push(finding.scannerId);
          }
          if (!existing.sources.includes(sourceLabel)) {
            existing.sources.push(sourceLabel);
          }
          /* A resolved/false-positive risk seen again reopens — the
           * evidence says it is back; never silently stay closed. */
          if (existing.status === "resolved" || existing.status === "false-positive") {
            existing.status = "open";
            existing.history.push({
              at: riskNowIso(), actor: role, action: "reopened",
              detail: "finding seen again after closure",
            });
          }
          continue;
        }
        if (this.entries.length >= MAX_ENTRIES) { rejected++; continue; }
        added++;
        this.entries.push({
          id: newId("risk"),
          fingerprint: fp,
          finding,
          ...(asset ? { assetId: asset.id } : {}),
          occurrences: 1,
          scanners: [finding.scannerId],
          sources: [sourceLabel],
          firstSeenAt: riskNowIso(),
          lastSeenAt: riskNowIso(),
          status: "open",
          history: [{ at: riskNowIso(), actor: role, action: "ingested", detail: sourceLabel }],
        });
      }
    }
    if (asset && (added || duplicates)) asset.lastAssessmentAt = riskNowIso();
    this.log(role, "findings-ingested",
      `${sourceLabel}: +${added} new, ${duplicates} duplicate, ${rejected} rejected`);
    return { added, duplicates, rejected };
  }

  /** Import findings JSON text (one AnalysisResult, an array of them,
   * or a bare {findings:[...]}). Invalid JSON throws; malformed
   * findings inside are counted as rejected, never guessed. */
  importJson(role: Role, text: string, options?: {
    assetId?: string; sourceLabel?: string;
  }): IngestResult {
    requireRole(role, "import");
    if (text.length > MAX_IMPORT_BYTES) throw new Error("import-too-large");
    let parsed: unknown;
    try { parsed = JSON.parse(text); } catch { throw new Error("import-invalid-json"); }
    return this.ingest(role, parsed, options);
  }

  /* ----- entry status / remediation ----- */
  setEntryStatus(role: Role, entryId: string, status: EntryStatus,
    reason?: string): RegisterEntry {
    requireRole(role, "remediate");
    const entry = this.entryById(entryId);
    if (!entry) throw new Error("unknown-entry");
    const cleanReason = clean(reason, 1000);
    if (status === "accepted-risk") {
      requireRole(role, "accept-risk");
      if (!cleanReason) throw new Error("risk-acceptance-requires-explanation");
    }
    if (status === "false-positive" && !cleanReason) {
      throw new Error("false-positive-requires-reason");
    }
    entry.status = status;
    entry.statusReason = cleanReason || undefined;
    entry.history.push({
      at: riskNowIso(), actor: role, action: `status:${status}`,
      detail: cleanReason || status,
    });
    this.log(role, "entry-status", `${entry.finding.findingId} -> ${status}`);
    return entry;
  }

  createTask(role: Role, entryId: string, input?: {
    owner?: string; targetDate?: string;
  }): RemediationTask {
    requireRole(role, "remediate");
    const entry = this.entryById(entryId);
    if (!entry) throw new Error("unknown-entry");
    const score = riskScore(entry, this.assetById(entry.assetId)).score;
    const sla = this.policies.slaDays[entry.finding.severity];
    const target = input?.targetDate && /^\d{4}-\d{2}-\d{2}$/.test(input.targetDate)
      ? input.targetDate
      : new Date(Date.now() + sla * 86400000).toISOString().slice(0, 10);
    const task: RemediationTask = {
      id: newId("task"),
      entryId,
      title: `${entry.finding.findingId} — ${entry.finding.reference.value}`,
      owner: clean(input?.owner, 200) || entry.owner || "unassigned",
      priority: score,
      targetDate: target,
      status: entry.status === "open" ? "open" : entry.status,
      createdAt: riskNowIso(),
      history: [{ at: riskNowIso(), actor: role, action: "task-created", detail: `SLA ${sla}d` }],
    };
    this.tasks.push(task);
    this.log(role, "task-created", `${task.title} due ${target}`);
    return task;
  }

  updateTask(role: Role, taskId: string, input: {
    status?: EntryStatus; owner?: string; targetDate?: string; reason?: string;
  }): RemediationTask {
    requireRole(role, "remediate");
    const task = this.tasks.find((t) => t.id === taskId);
    if (!task) throw new Error("unknown-task");
    if (input.owner !== undefined) task.owner = clean(input.owner, 200) || task.owner;
    if (input.targetDate && /^\d{4}-\d{2}-\d{2}$/.test(input.targetDate)) {
      task.targetDate = input.targetDate;
    }
    if (input.status) {
      /* Status rules (incl. accepted-risk explanation + role) are
       * enforced on the entry, then mirrored to the task. */
      this.setEntryStatus(role, task.entryId, input.status, input.reason);
      task.status = input.status;
      task.statusReason = clean(input.reason, 1000) || undefined;
      task.history.push({
        at: riskNowIso(), actor: role, action: `status:${input.status}`,
        detail: clean(input.reason, 1000) || input.status,
      });
    }
    this.log(role, "task-updated", `${task.title} -> ${task.status}`);
    return task;
  }

  overdueTasks(at = new Date()): RemediationTask[] {
    const today = at.toISOString().slice(0, 10);
    return this.tasks.filter((t) => isOpenStatus(t.status) && t.targetDate < today);
  }

  /* ----- compliance ----- */
  assessControl(role: Role, input: {
    controlId: string;
    status: ManualAssessment["status"];
    evidence: string;
    assessor?: string;
    owner?: string;
    reviewDate?: string;
  }): ManualAssessment {
    requireRole(role, "assess-compliance");
    if (!CONTROL_IDS.has(input.controlId)) throw new Error("unknown-control");
    const evidence = clean(input.evidence, 2000);
    if (input.status === "compliant" && !evidence) {
      throw new Error("compliant-requires-evidence");
    }
    if (!evidence) throw new Error("assessment-requires-evidence-note");
    const record: ManualAssessment = {
      controlId: input.controlId,
      status: input.status,
      evidence,
      assessor: clean(input.assessor, 200) || role,
      ...(input.owner ? { owner: clean(input.owner, 200) } : {}),
      ...(input.reviewDate && /^\d{4}-\d{2}-\d{2}$/.test(input.reviewDate)
        ? { reviewDate: input.reviewDate } : {}),
      at: riskNowIso(),
    };
    this.assessments = this.assessments.filter((a) => a.controlId !== input.controlId);
    this.assessments.push(record);
    this.log(role, "control-assessed", `${input.controlId}: ${input.status}`);
    return record;
  }

  /** Status rules: open mapped finding => Non-Compliant (overrides any
   * manual claim); accepted-risk only => Partially; manual compliant
   * with evidence and nothing open => Compliant; manual partial =>
   * Partially; manual N/A => Not Applicable; otherwise Not Assessed.
   * Missing evidence is never Compliant. */
  controlStatus(controlId: string): {
    status: ControlStatus;
    openFindings: number;
    acceptedFindings: number;
    assessment?: ManualAssessment;
  } {
    let open = 0, accepted = 0;
    for (const entry of this.entries) {
      if (!controlsForFinding(entry.finding).includes(controlId)) continue;
      if (isOpenStatus(entry.status)) open++;
      else if (entry.status === "accepted-risk") accepted++;
    }
    const assessment = this.assessments.find((a) => a.controlId === controlId);
    let status: ControlStatus;
    if (open > 0) status = "non-compliant";
    else if (assessment?.status === "not-applicable") status = "not-applicable";
    else if (assessment?.status === "compliant" && accepted === 0) status = "compliant";
    else if (assessment?.status === "partially-compliant" || accepted > 0
      || assessment?.status === "compliant") status = "partially-compliant";
    else status = "not-assessed";
    return { status, openFindings: open, acceptedFindings: accepted, assessment };
  }

  frameworkSummary(frameworkId: string): Record<ControlStatus, number> {
    const framework = FRAMEWORKS.find((f) => f.id === frameworkId);
    const counts: Record<ControlStatus, number> = {
      "compliant": 0, "partially-compliant": 0, "non-compliant": 0,
      "not-assessed": 0, "not-applicable": 0,
    };
    if (!framework) return counts;
    for (const control of framework.controls) {
      counts[this.controlStatus(control.id).status]++;
    }
    return counts;
  }

  /* ----- policies / snapshots / retention ----- */
  updatePolicies(role: Role, input: Partial<Policies>): Policies {
    requireRole(role, "manage-policy");
    if (input.slaDays) {
      for (const sev of RISK_SEVERITIES) {
        const v = input.slaDays[sev];
        if (typeof v === "number" && v >= 1 && v <= 3650) {
          this.policies.slaDays[sev] = Math.floor(v);
        }
      }
    }
    if (typeof input.retentionDays === "number"
      && input.retentionDays >= 1 && input.retentionDays <= 3650) {
      this.policies.retentionDays = Math.floor(input.retentionDays);
    }
    if (typeof input.assessmentScheduleDays === "number"
      && input.assessmentScheduleDays >= 1 && input.assessmentScheduleDays <= 3650) {
      this.policies.assessmentScheduleDays = Math.floor(input.assessmentScheduleDays);
    }
    if (typeof input.riskAcceptancePolicy === "string") {
      this.policies.riskAcceptancePolicy = clean(input.riskAcceptancePolicy, 2000);
    }
    this.log(role, "policies-updated", "SLA/retention/schedule/policy updated");
    return this.policies;
  }

  takeSnapshot(role: Role): Snapshot {
    requireRole(role, "remediate");
    const openBySeverity: Record<Severity, number> = {
      INFO: 0, LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0,
    };
    let resolved = 0, acceptedRisk = 0;
    for (const e of this.entries) {
      if (isOpenStatus(e.status)) openBySeverity[e.finding.severity]++;
      if (e.status === "resolved") resolved++;
      if (e.status === "accepted-risk") acceptedRisk++;
    }
    const snap: Snapshot = {
      at: riskNowIso(),
      totalEntries: this.entries.length,
      openBySeverity,
      resolved,
      acceptedRisk,
      overdueTasks: this.overdueTasks().length,
    };
    this.snapshots.push(snap);
    this.log(role, "snapshot", `${snap.totalEntries} entries`);
    return snap;
  }

  /** Retention prunes old snapshots/audit events only — findings and
   * remediation history are never silently deleted. */
  applyRetention(role: Role): { snapshotsRemoved: number; auditRemoved: number } {
    requireRole(role, "manage-policy");
    const cutoff = Date.now() - this.policies.retentionDays * 86400000;
    const beforeS = this.snapshots.length;
    const beforeA = this.audit.length;
    this.snapshots = this.snapshots.filter((s) => Date.parse(s.at) >= cutoff);
    this.audit = this.audit.filter((a) => Date.parse(a.at) >= cutoff);
    const result = {
      snapshotsRemoved: beforeS - this.snapshots.length,
      auditRemoved: beforeA - this.audit.length,
    };
    this.log(role, "retention-applied", JSON.stringify(result));
    return result;
  }

  /* ----- derived views ----- */
  prioritized(): Array<{ entry: RegisterEntry; risk: RiskScore }> {
    return this.entries
      .map((entry) => ({ entry, risk: riskScore(entry, this.assetById(entry.assetId)) }))
      .sort((a, b) => b.risk.score - a.risk.score
        || b.entry.finding.confidence - a.entry.finding.confidence
        || a.entry.finding.findingId.localeCompare(b.entry.finding.findingId));
  }

  assetPosture(assetId: string): {
    openBySeverity: Record<Severity, number>;
    total: number;
    worstOpen?: Severity;
  } {
    const openBySeverity: Record<Severity, number> = {
      INFO: 0, LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0,
    };
    let total = 0;
    let worstOpen: Severity | undefined;
    for (const e of this.entries) {
      if (e.assetId !== assetId) continue;
      total++;
      if (isOpenStatus(e.status)) {
        openBySeverity[e.finding.severity]++;
        if (!worstOpen || RISK_SEVERITY_BASE[e.finding.severity] > RISK_SEVERITY_BASE[worstOpen]) {
          worstOpen = e.finding.severity;
        }
      }
    }
    return { openBySeverity, total, worstOpen };
  }

  summary(): {
    totalEntries: number;
    openBySeverity: Record<Severity, number>;
    byStatus: Record<EntryStatus, number>;
    assets: number;
    tasks: number;
    overdue: number;
    lastUpdatedAt: string;
  } {
    const openBySeverity: Record<Severity, number> = {
      INFO: 0, LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0,
    };
    const byStatus: Record<EntryStatus, number> = {
      "open": 0, "in-progress": 0, "pending-verification": 0,
      "resolved": 0, "accepted-risk": 0, "false-positive": 0,
    };
    for (const e of this.entries) {
      byStatus[e.status]++;
      if (isOpenStatus(e.status)) openBySeverity[e.finding.severity]++;
    }
    return {
      totalEntries: this.entries.length,
      openBySeverity,
      byStatus,
      assets: this.assets.length,
      tasks: this.tasks.length,
      overdue: this.overdueTasks().length,
      lastUpdatedAt: this.lastUpdatedAt,
    };
  }

  /* ----- persistence (localStorage in UI; session-only fallback) ----- */
  serialize(): string {
    return JSON.stringify({
      version: 1,
      assets: this.assets,
      entries: this.entries,
      tasks: this.tasks,
      assessments: this.assessments,
      policies: this.policies,
      snapshots: this.snapshots,
      audit: this.audit.slice(-500),
      createdAt: this.createdAt,
      lastUpdatedAt: this.lastUpdatedAt,
    });
  }

  static deserialize(text: string): RiskStore {
    const store = new RiskStore();
    let parsed: unknown;
    try { parsed = JSON.parse(text); } catch { return store; }
    if (typeof parsed !== "object" || parsed === null) return store;
    const p = parsed as Record<string, unknown>;
    if (Array.isArray(p.assets)) {
      store.assets = (p.assets as Asset[]).filter((a) =>
        a && typeof a.id === "string" && typeof a.name === "string").slice(0, MAX_ASSETS);
    }
    if (Array.isArray(p.entries)) {
      store.entries = (p.entries as RegisterEntry[]).filter((e) => {
        if (!e || typeof e.id !== "string" || typeof e.fingerprint !== "string") return false;
        const finding = validateFinding(e.finding);
        if (!finding) return false;
        e.finding = finding; /* re-redact on load */
        return true;
      }).slice(0, MAX_ENTRIES);
    }
    if (Array.isArray(p.tasks)) store.tasks = p.tasks as RemediationTask[];
    if (Array.isArray(p.assessments)) {
      store.assessments = (p.assessments as ManualAssessment[])
        .filter((a) => a && CONTROL_IDS.has(a.controlId));
    }
    if (typeof p.policies === "object" && p.policies !== null) {
      const pol = p.policies as Policies;
      store.policies = {
        slaDays: { ...DEFAULT_POLICIES.slaDays, ...(pol.slaDays ?? {}) },
        retentionDays: pol.retentionDays || DEFAULT_POLICIES.retentionDays,
        assessmentScheduleDays: pol.assessmentScheduleDays
          || DEFAULT_POLICIES.assessmentScheduleDays,
        riskAcceptancePolicy: clean(pol.riskAcceptancePolicy, 2000)
          || DEFAULT_POLICIES.riskAcceptancePolicy,
      };
    }
    if (Array.isArray(p.snapshots)) store.snapshots = p.snapshots as Snapshot[];
    if (Array.isArray(p.audit)) store.audit = p.audit as AuditEvent[];
    if (typeof p.createdAt === "string") store.createdAt = p.createdAt;
    if (typeof p.lastUpdatedAt === "string") store.lastUpdatedAt = p.lastUpdatedAt;
    return store;
  }
}

/* ---------------- reports ---------------- */

export type RiskReportKind = "enterprise" | "posture" | "compliance-gap"
  | "remediation" | "asset" | "executive" | "technical";

export const RISK_REPORT_KINDS: RiskReportKind[] = [
  "enterprise", "posture", "compliance-gap", "remediation",
  "asset", "executive", "technical",
];

export const RISK_METHODOLOGY =
  "Risk score 0-99 = severity base (CRITICAL 80, HIGH 60, MEDIUM 40, " +
  "LOW 20, INFO 0) + bonus capped at 19 from confidence (0-9), " +
  "exposure (0/3/5), asset importance (0/1/3/5), exploitation " +
  "evidence from imported intel only (KEV 8, CVSS>=9: 5, >=7: 3, " +
  ">=4: 1) and recurrence (0-5). Bands: P1 >=80, P2 >=60, P3 >=40, " +
  "P4 >=20, P5 <20. This is a triage ordering, not a measured " +
  "probability and not CVSS itself.";

export const RISK_LIMITATIONS =
  "Local single-user register: roles are in-app profiles, not " +
  "server-enforced access control. Compliance mapping is a review " +
  "aid with representative subsets for ASVS, NIST CSF categories " +
  "and ISO/IEC 27001 Annex A; it is not formal compliance, " +
  "certification, or an audit opinion. Controls without evidence " +
  "are Not Assessed, never Compliant. Exploitation status appears " +
  "only when imported intel (e.g. CISA KEV) provided it. Assets " +
  "are manual inventory; no discovery or scanning was performed.";

export function riskReportData(store: RiskStore, kind: RiskReportKind): unknown {
  const summary = store.summary();
  const prioritized = store.prioritized().map(({ entry, risk }) => ({
    id: entry.id,
    findingId: entry.finding.findingId,
    severity: entry.finding.severity,
    confidence: entry.finding.confidence,
    category: entry.finding.category,
    reference: entry.finding.reference,
    evidence: redact(entry.finding.evidence),
    status: entry.status,
    occurrences: entry.occurrences,
    assetId: entry.assetId ?? null,
    riskScore: risk.score,
    band: risk.band,
    factors: risk.factors,
    controls: controlsForFinding(entry.finding),
    cwe: cweForFinding(entry.finding) ?? null,
    attack: attackForFinding(entry.finding) ?? null,
    intel: entry.finding.intel ?? null,
    remediation: entry.finding.remediation,
  }));
  const compliance = FRAMEWORKS.map((f) => ({
    framework: f.id,
    name: f.name,
    subset: f.subset,
    counts: store.frameworkSummary(f.id),
    controls: f.controls.map((c) => ({
      id: c.id, title: c.title, ...store.controlStatus(c.id),
      assessment: store.controlStatus(c.id).assessment ?? null,
    })),
  }));
  return {
    report: kind,
    product: "SafePhone BD",
    developer: "DARK IBRAHIM",
    version: ENGINE_VERSION,
    generatedAt: riskNowIso(),
    dataSource: "local risk register (manual/imported findings only)",
    lastUpdatedAt: summary.lastUpdatedAt,
    methodology: RISK_METHODOLOGY,
    limitations: RISK_LIMITATIONS,
    summary,
    assets: store.assets.map((a) => ({ ...a, posture: store.assetPosture(a.id) })),
    findings: kind === "executive" ? prioritized.slice(0, 10) : prioritized,
    tasks: store.tasks,
    overdueTasks: store.overdueTasks().map((t) => t.id),
    compliance: kind === "asset" || kind === "remediation" ? undefined : compliance,
    policies: store.policies,
    snapshots: store.snapshots,
  };
}

export function riskReportMarkdown(store: RiskStore, kind: RiskReportKind): string {
  const data = riskReportData(store, kind) as {
    generatedAt: string;
    summary: ReturnType<RiskStore["summary"]>;
    findings: Array<Record<string, unknown>>;
    compliance?: Array<{
      name: string; subset: boolean;
      counts: Record<ControlStatus, number>;
      controls: Array<{ id: string; title: string; status: ControlStatus; openFindings: number }>;
    }>;
  };
  const s = data.summary;
  const lines: string[] = [
    `# SafePhone BD — ${kind} report`,
    "",
    `Developer: DARK IBRAHIM · Version: ${ENGINE_VERSION} · Generated: ${data.generatedAt}`,
    `Data source: local risk register (manual/imported findings only) · Last update: ${s.lastUpdatedAt}`,
    "",
    "## Summary (real register data only)",
    "",
    `- Register entries: ${s.totalEntries} · Assets: ${s.assets} · Tasks: ${s.tasks} · Overdue: ${s.overdue}`,
    `- Open by severity: CRITICAL ${s.openBySeverity.CRITICAL}, HIGH ${s.openBySeverity.HIGH}, ` +
      `MEDIUM ${s.openBySeverity.MEDIUM}, LOW ${s.openBySeverity.LOW}, INFO ${s.openBySeverity.INFO}`,
    `- By status: open ${s.byStatus.open}, in-progress ${s.byStatus["in-progress"]}, ` +
      `pending-verification ${s.byStatus["pending-verification"]}, resolved ${s.byStatus.resolved}, ` +
      `accepted-risk ${s.byStatus["accepted-risk"]}, false-positive ${s.byStatus["false-positive"]}`,
    "",
    "## Methodology",
    "",
    RISK_METHODOLOGY,
    "",
  ];
  if (kind !== "compliance-gap") {
    lines.push("## Prioritized findings", "");
    if (!data.findings.length) lines.push("_No findings in the register._", "");
    for (const f of data.findings) {
      const factors = (f.factors as RiskFactor[])
        .map((x) => `${x.factor} ${x.points >= 0 ? "+" : ""}${x.points} (${x.detail})`)
        .join("; ");
      lines.push(
        `- **${String(f.findingId)}** [${String(f.severity)}] score ${String(f.riskScore)} ` +
        `(${String(f.band)}), status ${String(f.status)}, occurrences ${String(f.occurrences)}`,
        `  - Factors: ${factors}`,
        `  - Controls: ${(f.controls as string[]).join(", ") || "none mapped"}` +
        `${f.cwe ? ` · ${String(f.cwe)}` : ""}${f.attack ? ` · ATT&CK ${String(f.attack)}` : ""}`,
        `  - Evidence: ${String(f.evidence)}`,
      );
    }
    lines.push("");
  }
  if (data.compliance && kind !== "remediation" && kind !== "asset") {
    lines.push("## Compliance overview (mapping aid, not certification)", "");
    for (const fw of data.compliance) {
      const c = fw.counts;
      lines.push(
        `### ${fw.name}${fw.subset ? " — representative subset" : ""}`,
        "",
        `Compliant ${c.compliant} · Partially ${c["partially-compliant"]} · ` +
        `Non-Compliant ${c["non-compliant"]} · Not Assessed ${c["not-assessed"]} · ` +
        `Not Applicable ${c["not-applicable"]}`,
        "",
      );
      const gaps = fw.controls.filter((x) => x.status === "non-compliant"
        || x.status === "partially-compliant");
      for (const gap of gaps) {
        lines.push(`- GAP ${gap.id} ${gap.title}: ${gap.status}, ${gap.openFindings} open finding(s)`);
      }
      if (gaps.length) lines.push("");
    }
  }
  if (kind === "remediation" || kind === "enterprise" || kind === "technical") {
    lines.push("## Remediation tasks", "");
    if (!store.tasks.length) lines.push("_No remediation tasks._", "");
    for (const t of store.tasks) {
      lines.push(`- ${t.title} · owner ${t.owner} · priority ${t.priority} · ` +
        `due ${t.targetDate} · status ${t.status}`);
    }
    lines.push("");
  }
  if (kind === "asset" || kind === "enterprise" || kind === "posture") {
    lines.push("## Assets", "");
    if (!store.assets.length) lines.push("_No assets in inventory._", "");
    for (const a of store.assets) {
      const p = store.assetPosture(a.id);
      lines.push(`- ${a.name} (${a.type}, ${a.environment}, importance ${a.importance}, ` +
        `exposure ${a.exposure}) · findings ${p.total} · worst open ${p.worstOpen ?? "none"} · ` +
        `last assessment ${a.lastAssessmentAt ?? "never"}`);
    }
    lines.push("");
  }
  if (store.snapshots.length) {
    lines.push("## Assessment snapshots (trend)", "");
    for (const snap of store.snapshots) {
      lines.push(`- ${snap.at}: entries ${snap.totalEntries}, open CRITICAL ` +
        `${snap.openBySeverity.CRITICAL}/HIGH ${snap.openBySeverity.HIGH}, ` +
        `resolved ${snap.resolved}, overdue ${snap.overdueTasks}`);
    }
    lines.push("");
  }
  lines.push("## Limitations", "", RISK_LIMITATIONS, "");
  return lines.join("\n");
}
