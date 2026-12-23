/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { redact, ENGINE_VERSION } from "./tools.js";
import { isCveId, sha256Hex } from "./intel.js";
import { validateFinding } from "./priority.js";
import type { AnalysisResult, Finding, Severity } from "./types.js";

/** Phase 24 — Security Operations Center & Incident Response.
 *
 * Local-first SOC over data the user actually produced: findings from
 * SafePhone BD modules in this session, JSON the user imports, and
 * events the user enters manually. Every record is labelled with its
 * source. There is NO monitoring, surveillance, scanning, background
 * collection, fake alert or simulated incident in this module: an
 * empty store stays empty until real data is ingested.
 *
 * Safety/honesty rules (enforced in code and tests):
 * - Playbooks are recommendation-only checklists. Nothing here
 *   executes a response action, destructive or otherwise; sensitive
 *   steps additionally require a recorded approval before they can
 *   be marked complete, and completion only records that the human
 *   did it outside this tool.
 * - Evidence is linked by Phase 18 evidence id + SHA-256 hash +
 *   custody reference only, stored as an immutable copy. Evidence
 *   bytes and custody history are never modified here.
 * - Correlation output is labelled "suspicious pattern / needs
 *   review". Weak indicators are never labelled malicious.
 * - Notifications are in-app only and contain ids/severity only —
 *   never evidence, titles with user data, or secrets.
 * - Roles (Administrator / Security Analyst / Investigator /
 *   Read-only Auditor) are local in-app profiles. They gate actions
 *   in this module and UI but are NOT server-enforced enterprise
 *   authentication: anyone with the browser profile can switch role.
 * - All free text is redacted on ingest and on load. */

export const SOC_LIMITS = {
  maxEvents: 10000,
  maxAlerts: 2000,
  maxIncidents: 1000,
  maxCorrelations: 1000,
  maxNotifications: 500,
  maxAudit: 5000,
  maxImportBytes: 5 * 1024 * 1024,
  maxImportEvents: 5000,
  maxTextChars: 2000,
  maxPlaybooks: 100,
  maxPlaybookBytes: 256 * 1024,
} as const;

export type SocRole = "administrator" | "analyst" | "investigator" | "auditor";
export const SOC_ROLES: SocRole[] = [
  "administrator", "analyst", "investigator", "auditor",
];
export type SocAction = "view" | "ingest" | "manage-alerts" | "investigate"
  | "approve" | "manage-policy" | "export";

const SOC_ROLE_PERMISSIONS: Record<SocRole, SocAction[]> = {
  administrator: ["view", "ingest", "manage-alerts", "investigate",
    "approve", "manage-policy", "export"],
  analyst: ["view", "ingest", "manage-alerts", "investigate", "export"],
  investigator: ["view", "ingest", "manage-alerts", "investigate", "export"],
  auditor: ["view", "export"],
};

export function socCan(role: SocRole, action: SocAction): boolean {
  return SOC_ROLE_PERMISSIONS[role]?.includes(action) ?? false;
}
function socRequire(role: SocRole, action: SocAction): void {
  if (!socCan(role, action)) {
    throw new Error(`permission-denied: role "${role}" cannot "${action}"`);
  }
}

export const SOC_SEVERITIES: Severity[] =
  ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
const SOC_SEV_RANK: Record<Severity, number> = {
  INFO: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4,
};

export type SocSourceKind = "session" | "import" | "manual";
export type SocEventStatus = "new" | "processed" | "alerted" | "closed";

export interface SocHistoryEntry {
  at: string; actor: string; action: string; detail: string;
}

export interface SocEvent {
  id: string;
  type: string;
  title: string;
  severity: Severity;
  timestamp: string; // UTC ISO
  sourceModule: string;
  sourceKind: SocSourceKind;
  assetId?: string;
  assetLabel?: string;
  evidenceRef?: string;
  confidence: number; // 0-100
  status: SocEventStatus;
  ruleId?: string;
  ioc?: string;
  cveId?: string;
  detail: string;
  fingerprint: string;
  occurrences: number;
  firstSeenAt: string;
  lastSeenAt: string;
  history: SocHistoryEntry[];
}

export type SocAlertStatus = "open" | "acknowledged" | "suppressed"
  | "escalated" | "closed";

export interface SocAlert {
  id: string;
  groupKey: string;
  category: string;
  severity: Severity;
  confidence: number;
  eventIds: string[];
  occurrences: number;
  status: SocAlertStatus;
  assignee?: string;
  suppression?: { reason: string; until: string; by: SocRole };
  closureReason?: string;
  incidentId?: string;
  createdAt: string;
  updatedAt: string;
  history: SocHistoryEntry[];
}

export interface SocCorrelation {
  id: string;
  label: string; // always suspicious-pattern wording
  eventIds: string[];
  sharedKeys: string[];
  explanation: string;
  confidence: number;
  windowHours: number;
  createdAt: string;
}

export type SocIncidentStatus = "new" | "triage" | "investigation"
  | "containment" | "eradication" | "recovery" | "verification" | "closed";
export const SOC_INCIDENT_FLOW: SocIncidentStatus[] = [
  "new", "triage", "investigation", "containment", "eradication",
  "recovery", "verification", "closed",
];

export interface SocEvidenceLink {
  evidenceId: string;
  caseId?: string;
  sha256: string;
  custodyRef?: string;
  label: string;
  linkedAt: string;
  linkedBy: SocRole;
}

export interface SocIncident {
  id: string;
  scopeId: string;
  title: string;
  description: string;
  severity: Severity;
  status: SocIncidentStatus;
  affectedAssets: string[];
  alertIds: string[];
  correlationId?: string;
  evidenceLinks: SocEvidenceLink[];
  investigator?: string;
  notes: SocHistoryEntry[];
  timeline: SocHistoryEntry[];
  responseActions: SocHistoryEntry[];
  resolution?: string;
  reopenCount: number;
  createdAt: string;
  updatedAt: string;
  closedAt?: string;
}

export interface SocPlaybookStep {
  id: string;
  title: string;
  guidance: string;
  sensitive: boolean;
  requiresEvidence: boolean;
}

export interface SocPlaybook {
  id: string;
  name: string;
  category: string;
  trigger: string;
  requiredEvidence: string[];
  steps: SocPlaybookStep[];
  approvalRequirements: string;
  permittedActions: string[];
  rollback: string;
  completionCriteria: string;
  builtin: boolean;
}

export interface SocApproval {
  stepId: string; approvedBy: SocRole; at: string; note: string;
}

export interface SocPlaybookRun {
  id: string;
  playbookId: string;
  incidentId: string;
  completedSteps: Record<string, { by: SocRole; at: string; note: string }>;
  approvals: SocApproval[];
  startedAt: string;
  startedBy: SocRole;
}

export interface SocNotification {
  id: string;
  dedupKey: string;
  severity: Severity;
  text: string; // ids/severity only, never evidence
  at: string;
  read: boolean;
  suppressedByQuietHours: boolean;
}

export interface SocPolicies {
  alertMinSeverity: Severity;
  alertMinConfidence: number;
  correlationWindowHours: number;
  retentionDays: number;
  notifyMinSeverity: Severity;
  quietStartHour: number | null; // local hour 0-23, null = off
  quietEndHour: number | null;
}

export const SOC_DEFAULT_POLICIES: SocPolicies = {
  alertMinSeverity: "HIGH",
  alertMinConfidence: 50,
  correlationWindowHours: 24,
  retentionDays: 365,
  notifyMinSeverity: "HIGH",
  quietStartHour: null,
  quietEndHour: null,
};

export interface SocAuditEvent {
  at: string; actor: SocRole | "system"; action: string; detail: string;
}

function socNow(nowMs?: number): string {
  return new Date(nowMs ?? Date.now()).toISOString();
}
function socClean(text: unknown, max = 512): string {
  if (typeof text !== "string") return "";
  // Stronger than the shared redactor: SOC records persist, so any
  // key=value credential shape is stripped before storage.
  return redact(text)
    .replace(/((?:token|secret|password|passwd|api[_-]?key|authorization|bearer|cookie|session)\s*[:=]\s*['"]?)[^\s'"]{4,}/gi,
      "$1[redacted]")
    .slice(0, max).trim();
}
function socIsRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function socParseTime(raw: unknown): string | null {
  if (typeof raw !== "string" || !raw.trim()) return null;
  const ms = Date.parse(raw);
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}

export interface SocEventInput {
  type?: unknown; title?: unknown; severity?: unknown;
  timestamp?: unknown; sourceModule?: unknown; assetId?: unknown;
  assetLabel?: unknown; evidenceRef?: unknown; confidence?: unknown;
  ruleId?: unknown; ioc?: unknown; cveId?: unknown; detail?: unknown;
}

export function socValidateEventInput(
  raw: unknown,
): { ok: boolean; errors: string[] } {
  const errors: string[] = [];
  if (!socIsRecord(raw)) return { ok: false, errors: ["event must be an object"] };
  if (!socClean(raw.title, 200)) errors.push("title is required");
  if (!socClean(raw.type, 80)) errors.push("type is required");
  if (!socClean(raw.sourceModule, 80)) errors.push("sourceModule is required");
  if (typeof raw.severity !== "string"
    || !SOC_SEVERITIES.includes(raw.severity as Severity)) {
    errors.push("severity must be INFO/LOW/MEDIUM/HIGH/CRITICAL");
  }
  if (raw.timestamp !== undefined && socParseTime(raw.timestamp) === null) {
    errors.push("timestamp must be a valid date/time");
  }
  if (raw.confidence !== undefined
    && (typeof raw.confidence !== "number" || !Number.isFinite(raw.confidence)
      || raw.confidence < 0 || raw.confidence > 100)) {
    errors.push("confidence must be a number 0-100");
  }
  if (raw.cveId !== undefined && raw.cveId !== ""
    && !isCveId(String(raw.cveId).toUpperCase())) {
    errors.push("cveId must be an official CVE id format");
  }
  return { ok: errors.length === 0, errors };
}

function socFingerprint(parts: string[]): string {
  return sha256Hex(parts.join("|")).slice(0, 32);
}

/** Normalize one raw event. Returns null + errors when invalid. */
export function socNormalizeEvent(
  raw: unknown, sourceKind: SocSourceKind, id: string, nowMs?: number,
): { event: SocEvent | null; errors: string[] } {
  const check = socValidateEventInput(raw);
  if (!check.ok || !socIsRecord(raw)) return { event: null, errors: check.errors };
  const at = socParseTime(raw.timestamp) ?? socNow(nowMs);
  const title = socClean(raw.title, 200);
  const type = socClean(raw.type, 80);
  const sourceModule = socClean(raw.sourceModule, 80);
  const assetLabel = socClean(raw.assetLabel, 200) || undefined;
  const ruleId = socClean(raw.ruleId, 80) || undefined;
  const ioc = socClean(raw.ioc, 200) || undefined;
  const evidenceRef = socClean(raw.evidenceRef, 200) || undefined;
  const detail = socClean(raw.detail, SOC_LIMITS.maxTextChars);
  const event: SocEvent = {
    id,
    type,
    title,
    severity: raw.severity as Severity,
    timestamp: at,
    sourceModule,
    sourceKind,
    assetId: socClean(raw.assetId, 120) || undefined,
    assetLabel,
    evidenceRef,
    confidence: typeof raw.confidence === "number"
      ? Math.round(raw.confidence) : 50,
    status: "new",
    ruleId,
    ioc,
    cveId: raw.cveId ? String(raw.cveId).toUpperCase() : undefined,
    detail,
    fingerprint: socFingerprint([type, sourceModule, ruleId ?? "",
      assetLabel ?? "", ioc ?? "", evidenceRef ?? "", title, detail]),
    occurrences: 1,
    firstSeenAt: at,
    lastSeenAt: at,
    history: [{ at: socNow(nowMs), actor: "system",
      action: "ingested", detail: `source: ${sourceKind}` }],
  };
  return { event, errors: [] };
}

function socEventFromFinding(
  finding: Finding, sourceKind: SocSourceKind, assetLabel?: string,
): SocEventInput {
  return {
    type: finding.category || "finding",
    title: `${finding.findingId}: ${finding.explanation.en}`,
    severity: finding.severity,
    timestamp: finding.lastDetectedAt ?? finding.firstDetectedAt,
    sourceModule: finding.scannerId || "unknown-module",
    assetLabel: assetLabel
      ?? `${finding.reference.kind}:${finding.reference.value}`,
    evidenceRef: finding.evidence
      ? `sha256:${sha256Hex(finding.evidence).slice(0, 16)}` : undefined,
    confidence: finding.confidence,
    ruleId: finding.ruleId ?? finding.findingId,
    cveId: finding.intel?.cveId,
    detail: finding.evidence,
  };
}

function socStep(id: string, title: string, guidance: string,
  sensitive = false, requiresEvidence = false): SocPlaybookStep {
  return { id, title, guidance, sensitive, requiresEvidence };
}

const SOC_RECOMMENDATION_ONLY =
  "Recommendation-only: this tool never executes response actions. " +
  "A human performs any action outside SafePhone BD and records it here.";

/** Eight built-in, recommendation-only playbooks. */
export const SOC_BUILTIN_PLAYBOOKS: SocPlaybook[] = [
  {
    id: "PB-FILE", name: "Suspicious file investigation",
    category: "file", builtin: true,
    trigger: "Forensics finding or alert about an unknown/suspicious file",
    requiredEvidence: ["SHA-256 hash", "file metadata analysis",
      "chain-of-custody reference"],
    steps: [
      socStep("preserve", "Preserve the file unchanged",
        "Do not open or execute it. Record its hash in Forensics.", false, true),
      socStep("analyze", "Run static analysis",
        "Use File & APK forensics (type, entropy, embedded content)."),
      socStep("correlate", "Check hash against imported intel",
        "Correlation uses only the user-imported dataset."),
      socStep("isolate", "Isolate the file (human action)",
        "Move it to quarantine storage yourself; record where.", true),
      socStep("decide", "Decide disposition",
        "Keep quarantined, delete, or hand to a specialist; record the decision.", true),
    ],
    approvalRequirements: "Isolation/deletion steps need Administrator approval record.",
    permittedActions: [SOC_RECOMMENDATION_ONLY],
    rollback: "Restore from quarantine only after a documented decision.",
    completionCriteria: "Hash recorded, analysis attached, disposition decided.",
  },
  {
    id: "PB-DEPENDENCY", name: "Compromised dependency investigation",
    category: "supply-chain", builtin: true,
    trigger: "Supply-chain/intel alert for a dependency",
    requiredEvidence: ["lockfile/SBOM entry", "intel record reference"],
    steps: [
      socStep("confirm", "Confirm affected versions",
        "Check the dependency graph and parent path in Supply Chain.", false, true),
      socStep("pin", "Identify a fixed version",
        "Use intel fixed-version data when present; never guess."),
      socStep("upgrade", "Upgrade or replace (human action)",
        "Change the manifest/lockfile in your project yourself.", true),
      socStep("recheck", "Re-run dependency analysis",
        "Verify the finding is gone in a new snapshot."),
    ],
    approvalRequirements: "Upgrade step needs Administrator approval record.",
    permittedActions: [SOC_RECOMMENDATION_ONLY],
    rollback: "Revert the lockfile change from version control if builds break.",
    completionCriteria: "Re-analysis shows the vulnerable version absent.",
  },
  {
    id: "PB-WEBSITE", name: "Website security incident",
    category: "web", builtin: true,
    trigger: "Header/TLS/DNS alert for an authorized website",
    requiredEvidence: ["pasted response headers", "certificate details"],
    steps: [
      socStep("capture", "Capture current configuration",
        "Paste headers/certificate into the analyzers; attach findings.", false, true),
      socStep("assess", "Assess impact",
        "Which users/data could be affected? Record honestly."),
      socStep("fix", "Fix server configuration (human action)",
        "Apply header/TLS changes on your server yourself.", true),
      socStep("verify", "Re-check configuration",
        "Paste the new headers and confirm findings cleared."),
    ],
    approvalRequirements: "Server change step needs Administrator approval record.",
    permittedActions: [SOC_RECOMMENDATION_ONLY],
    rollback: "Restore previous server configuration from your backup.",
    completionCriteria: "Re-check passes or remaining gaps are accepted with reason.",
  },
  {
    id: "PB-API", name: "API security incident",
    category: "api", builtin: true,
    trigger: "API security alert (auth, BOLA, exposure)",
    requiredEvidence: ["OpenAPI spec or response sample", "affected endpoints"],
    steps: [
      socStep("scope", "Scope affected endpoints",
        "List endpoints and data classes from the API workspace.", false, true),
      socStep("contain", "Restrict access (human action)",
        "Tighten gateway/auth rules yourself if exposure is confirmed.", true),
      socStep("fix", "Fix authorization/validation (human action)",
        "Patch the service; this tool does not modify code.", true),
      socStep("verify", "Re-run passive API analysis",
        "Confirm findings cleared against the updated spec/response."),
    ],
    approvalRequirements: "Containment/fix steps need Administrator approval record.",
    permittedActions: [SOC_RECOMMENDATION_ONLY],
    rollback: "Restore previous gateway rules from your configuration backup.",
    completionCriteria: "Findings cleared or formally accepted with reason.",
  },
  {
    id: "PB-ANDROID", name: "Android application security incident",
    category: "android", builtin: true,
    trigger: "APK/app-audit alert",
    requiredEvidence: ["APK hash", "manifest/permission analysis"],
    steps: [
      socStep("identify", "Identify the app and signer",
        "Record package, version, signing status from APK forensics.", false, true),
      socStep("assess", "Assess permissions and exposure",
        "Review exported components, debuggable/backup flags."),
      socStep("remove", "Uninstall/disable (human action)",
        "Remove the app from devices yourself if warranted.", true),
      socStep("verify", "Confirm removal / fixed version",
        "Re-audit and record the result."),
    ],
    approvalRequirements: "Removal step needs Administrator approval record.",
    permittedActions: [SOC_RECOMMENDATION_ONLY],
    rollback: "Reinstall only a verified fixed version from a trusted source.",
    completionCriteria: "App removed or verified fixed version in place.",
  },
  {
    id: "PB-CREDENTIAL", name: "Credential exposure response",
    category: "credential", builtin: true,
    trigger: "Secret-detector alert or reported credential leak",
    requiredEvidence: ["location of exposure (never the secret itself)"],
    steps: [
      socStep("locate", "Locate every copy",
        "Search repos/logs you control; record locations only.", false, true),
      socStep("rotate", "Rotate/revoke the credential (human action)",
        "Change the password/key at the provider yourself. Never paste it here.", true),
      socStep("purge", "Purge exposed copies (human action)",
        "Remove from history/logs per your provider guidance.", true),
      socStep("verify", "Verify old credential is dead",
        "Confirm revocation with the provider; record confirmation."),
    ],
    approvalRequirements: "Rotation/purge steps need Administrator approval record.",
    permittedActions: [SOC_RECOMMENDATION_ONLY],
    rollback: "No rollback: a rotated credential must stay rotated.",
    completionCriteria: "Credential rotated and old value confirmed invalid.",
  },
  {
    id: "PB-DATA", name: "Suspected data exposure",
    category: "data", builtin: true,
    trigger: "Alert suggesting personal/sensitive data exposure",
    requiredEvidence: ["what data, whose, where (minimized, no raw dump)"],
    steps: [
      socStep("scope", "Scope the exposure",
        "Record data classes and affected people count, minimized.", false, true),
      socStep("contain", "Stop further exposure (human action)",
        "Close the access path yourself.", true),
      socStep("notify", "Decide notifications (human decision)",
        "Follow applicable law/policy; this tool gives no legal advice.", true),
      socStep("verify", "Verify closure",
        "Re-check the access path and record evidence."),
    ],
    approvalRequirements: "Containment/notification steps need Administrator approval record.",
    permittedActions: [SOC_RECOMMENDATION_ONLY],
    rollback: "Re-open access only after a documented review.",
    completionCriteria: "Exposure closed, scope recorded, decisions documented.",
  },
  {
    id: "PB-PLUGIN", name: "Plugin integrity incident",
    category: "plugin", builtin: true,
    trigger: "Plugin hash/signature mismatch or permission concern",
    requiredEvidence: ["plugin id/version", "expected vs actual hash"],
    steps: [
      socStep("disable", "Disable the plugin (human action)",
        "Disable it in the Plugin Marketplace panel.", true),
      socStep("inspect", "Inspect manifest and permissions",
        "Compare requested permissions with what was approved.", false, true),
      socStep("remove", "Remove or roll back (human action)",
        "Remove the package or roll back to the verified version.", true),
      socStep("verify", "Verify integrity of remaining plugins",
        "Re-check hashes/signatures in the marketplace."),
    ],
    approvalRequirements: "Disable/remove steps need Administrator approval record.",
    permittedActions: [SOC_RECOMMENDATION_ONLY],
    rollback: "Re-enable only a hash-verified version after review.",
    completionCriteria: "Untrusted plugin disabled/removed, others verified.",
  },
];

export function socValidatePlaybook(
  raw: unknown,
): { ok: boolean; errors: string[] } {
  const errors: string[] = [];
  if (!socIsRecord(raw)) return { ok: false, errors: ["playbook must be an object"] };
  for (const key of ["id", "name", "category", "trigger",
    "approvalRequirements", "rollback", "completionCriteria"]) {
    if (!socClean(raw[key], 500)) errors.push(`${key} is required`);
  }
  if (!Array.isArray(raw.requiredEvidence)
    || raw.requiredEvidence.some((x) => typeof x !== "string")) {
    errors.push("requiredEvidence must be a string array");
  }
  if (!Array.isArray(raw.permittedActions)
    || raw.permittedActions.some((x) => typeof x !== "string")) {
    errors.push("permittedActions must be a string array");
  }
  if (!Array.isArray(raw.steps) || raw.steps.length === 0
    || raw.steps.length > 50) {
    errors.push("steps must be an array of 1-50 steps");
  } else {
    const seen = new Set<string>();
    for (const step of raw.steps) {
      if (!socIsRecord(step) || !socClean(step.id, 80)
        || !socClean(step.title, 200)) {
        errors.push("each step needs id and title");
        break;
      }
      if (seen.has(String(step.id))) {
        errors.push(`duplicate step id ${String(step.id)}`);
        break;
      }
      seen.add(String(step.id));
    }
  }
  return { ok: errors.length === 0, errors };
}

function socNormalizePlaybook(raw: Record<string, unknown>): SocPlaybook {
  return {
    id: socClean(raw.id, 80),
    name: socClean(raw.name, 200),
    category: socClean(raw.category, 80),
    trigger: socClean(raw.trigger, 500),
    requiredEvidence: (raw.requiredEvidence as string[])
      .slice(0, 20).map((x) => socClean(x, 300)),
    steps: (raw.steps as Record<string, unknown>[]).map((s) => ({
      id: socClean(s.id, 80),
      title: socClean(s.title, 200),
      guidance: socClean(s.guidance, 1000),
      sensitive: s.sensitive === true,
      requiresEvidence: s.requiresEvidence === true,
    })),
    approvalRequirements: socClean(raw.approvalRequirements, 500),
    permittedActions: (raw.permittedActions as string[])
      .slice(0, 20).map((x) => socClean(x, 500)),
    rollback: socClean(raw.rollback, 500),
    completionCriteria: socClean(raw.completionCriteria, 500),
    builtin: false,
  };
}

export interface SocIngestResult {
  added: number; duplicates: number; rejected: number;
  alertsCreated: number; alertsGrouped: number;
}

export class SocStore {
  events: SocEvent[] = [];
  alerts: SocAlert[] = [];
  correlations: SocCorrelation[] = [];
  incidents: SocIncident[] = [];
  playbookRuns: SocPlaybookRun[] = [];
  customPlaybooks: SocPlaybook[] = [];
  notifications: SocNotification[] = [];
  audit: SocAuditEvent[] = [];
  policies: SocPolicies = { ...SOC_DEFAULT_POLICIES };
  private counters: Record<string, number> = {};

  private nextId(prefix: string): string {
    this.counters[prefix] = (this.counters[prefix] ?? 0) + 1;
    return `${prefix}-${String(this.counters[prefix]).padStart(4, "0")}`;
  }

  private log(actor: SocRole | "system", action: string, detail: string,
    nowMs?: number): void {
    this.audit.push({ at: socNow(nowMs), actor, action,
      detail: socClean(detail, 500) });
    if (this.audit.length > SOC_LIMITS.maxAudit) {
      this.audit.splice(0, this.audit.length - SOC_LIMITS.maxAudit);
    }
  }

  playbooks(): SocPlaybook[] {
    return [...SOC_BUILTIN_PLAYBOOKS, ...this.customPlaybooks];
  }
  playbook(id: string): SocPlaybook | null {
    return this.playbooks().find((p) => p.id === id) ?? null;
  }
  event(id: string): SocEvent | null {
    return this.events.find((e) => e.id === id) ?? null;
  }
  alert(id: string): SocAlert | null {
    return this.alerts.find((a) => a.id === id) ?? null;
  }
  incident(id: string): SocIncident | null {
    return this.incidents.find((i) => i.id === id) ?? null;
  }
  listIncidents(scopeId?: string): SocIncident[] {
    return scopeId
      ? this.incidents.filter((i) => i.scopeId === scopeId)
      : [...this.incidents];
  }

  /* ---------- notifications (in-app only, no evidence) ---------- */
  private notify(severity: Severity, dedupKey: string, text: string,
    nowMs?: number): SocNotification | null {
    if (SOC_SEV_RANK[severity]
      < SOC_SEV_RANK[this.policies.notifyMinSeverity]) return null;
    const day = socNow(nowMs).slice(0, 10);
    if (this.notifications.some((n) => n.dedupKey === dedupKey
      && n.at.startsWith(day))) return null;
    const hour = new Date(nowMs ?? Date.now()).getHours();
    const { quietStartHour: qs, quietEndHour: qe } = this.policies;
    let quiet = false;
    if (qs !== null && qe !== null && qs !== qe) {
      quiet = qs < qe ? hour >= qs && hour < qe : hour >= qs || hour < qe;
    }
    const note: SocNotification = {
      id: this.nextId("NTF"), dedupKey, severity,
      text: socClean(text, 200), at: socNow(nowMs),
      read: false, suppressedByQuietHours: quiet,
    };
    this.notifications.push(note);
    if (this.notifications.length > SOC_LIMITS.maxNotifications) {
      this.notifications.splice(0,
        this.notifications.length - SOC_LIMITS.maxNotifications);
    }
    return note;
  }

  markNotificationsRead(role: SocRole): number {
    socRequire(role, "view");
    let n = 0;
    for (const note of this.notifications) {
      if (!note.read) { note.read = true; n++; }
    }
    return n;
  }

  /* ---------- event engine ---------- */
  private addNormalized(event: SocEvent, nowMs?: number): "added" | "duplicate" {
    const existing = this.events.find(
      (e) => e.fingerprint === event.fingerprint);
    if (existing) {
      existing.occurrences++;
      existing.lastSeenAt = event.timestamp > existing.lastSeenAt
        ? event.timestamp : existing.lastSeenAt;
      if (existing.status === "closed") existing.status = "new";
      existing.history.push({ at: socNow(nowMs), actor: "system",
        action: "duplicate-seen",
        detail: `occurrences ${existing.occurrences}` });
      return "duplicate";
    }
    if (this.events.length >= SOC_LIMITS.maxEvents) {
      const idx = this.events.findIndex((e) => e.status === "closed");
      if (idx === -1) throw new Error("event-store-full");
      this.events.splice(idx, 1);
    }
    this.events.push(event);
    return "added";
  }

  private finishIngest(role: SocRole, result: SocIngestResult,
    nowMs?: number): SocIngestResult {
    const alerts = this.evaluateAlertsInternal(nowMs);
    result.alertsCreated = alerts.created;
    result.alertsGrouped = alerts.grouped;
    this.log(role, "ingest",
      `added ${result.added}, duplicates ${result.duplicates}, `
      + `rejected ${result.rejected}, alerts +${alerts.created}`, nowMs);
    return result;
  }

  ingestFindings(role: SocRole, results: AnalysisResult[],
    assetLabel?: string, nowMs?: number): SocIngestResult {
    socRequire(role, "ingest");
    const result: SocIngestResult = { added: 0, duplicates: 0,
      rejected: 0, alertsCreated: 0, alertsGrouped: 0 };
    for (const res of results) {
      for (const finding of res.findings) {
        if (!validateFinding(finding)) { result.rejected++; continue; }
        const { event } = socNormalizeEvent(
          socEventFromFinding(finding, "session", assetLabel),
          "session", this.nextId("EVT"), nowMs);
        if (!event) { result.rejected++; continue; }
        if (this.addNormalized(event, nowMs) === "added") result.added++;
        else result.duplicates++;
      }
    }
    return this.finishIngest(role, result, nowMs);
  }

  importJson(role: SocRole, text: string, nowMs?: number): SocIngestResult {
    socRequire(role, "ingest");
    if (new TextEncoder().encode(text).length > SOC_LIMITS.maxImportBytes) {
      throw new Error("import-too-large");
    }
    let parsed: unknown;
    try { parsed = JSON.parse(text); } catch {
      throw new Error("import-not-json");
    }
    const result: SocIngestResult = { added: 0, duplicates: 0,
      rejected: 0, alertsCreated: 0, alertsGrouped: 0 };
    const rawEvents: unknown[] = [];
    const collect = (value: unknown): void => {
      if (Array.isArray(value)) { rawEvents.push(...value); return; }
      if (!socIsRecord(value)) return;
      if (Array.isArray(value.events)) rawEvents.push(...value.events);
      else if (Array.isArray(value.results)) {
        for (const r of value.results) collect(r);
      } else if (Array.isArray(value.findings)) {
        for (const f of value.findings) {
          if (socIsRecord(f) && validateFinding(f)) {
            rawEvents.push(socEventFromFinding(
              f as unknown as Finding, "import"));
          } else result.rejected++;
        }
      } else rawEvents.push(value);
    };
    collect(parsed);
    for (const raw of rawEvents.slice(0, SOC_LIMITS.maxImportEvents)) {
      const { event } = socNormalizeEvent(raw, "import",
        this.nextId("EVT"), nowMs);
      if (!event) { result.rejected++; continue; }
      if (this.addNormalized(event, nowMs) === "added") result.added++;
      else result.duplicates++;
    }
    if (rawEvents.length > SOC_LIMITS.maxImportEvents) {
      result.rejected += rawEvents.length - SOC_LIMITS.maxImportEvents;
    }
    return this.finishIngest(role, result, nowMs);
  }

  addManualEvent(role: SocRole, input: SocEventInput,
    nowMs?: number): SocEvent {
    socRequire(role, "ingest");
    const { event, errors } = socNormalizeEvent(input, "manual",
      this.nextId("EVT"), nowMs);
    if (!event) throw new Error(`invalid-event: ${errors.join("; ")}`);
    const outcome = this.addNormalized(event, nowMs);
    const stored = outcome === "added" ? event
      : this.events.find((e) => e.fingerprint === event.fingerprint)!;
    this.finishIngest(role, { added: outcome === "added" ? 1 : 0,
      duplicates: outcome === "duplicate" ? 1 : 0, rejected: 0,
      alertsCreated: 0, alertsGrouped: 0 }, nowMs);
    return stored;
  }

  closeEvent(role: SocRole, eventId: string, nowMs?: number): SocEvent {
    socRequire(role, "manage-alerts");
    const event = this.event(eventId);
    if (!event) throw new Error("unknown-event");
    event.status = "closed";
    event.history.push({ at: socNow(nowMs), actor: role,
      action: "closed", detail: "" });
    this.log(role, "event-closed", eventId, nowMs);
    return event;
  }

  /* ---------- alerts ---------- */
  private evaluateAlertsInternal(
    nowMs?: number,
  ): { created: number; grouped: number } {
    let created = 0, grouped = 0;
    for (const event of this.events) {
      if (event.status === "closed") continue;
      if (SOC_SEV_RANK[event.severity]
        < SOC_SEV_RANK[this.policies.alertMinSeverity]) continue;
      if (event.confidence < this.policies.alertMinConfidence) continue;
      const groupKey = [event.ruleId ?? event.type,
        event.assetLabel ?? event.assetId ?? ""].join("|");
      const open = this.alerts.find((a) => a.groupKey === groupKey
        && a.status !== "closed");
      if (open) {
        if (!open.eventIds.includes(event.id)) {
          open.eventIds.push(event.id);
          grouped++;
        }
        open.occurrences = Math.max(open.occurrences, event.occurrences);
        if (SOC_SEV_RANK[event.severity] > SOC_SEV_RANK[open.severity]) {
          open.severity = event.severity;
        }
        open.updatedAt = socNow(nowMs);
      } else {
        if (this.alerts.length >= SOC_LIMITS.maxAlerts) continue;
        const alert: SocAlert = {
          id: this.nextId("ALT"), groupKey,
          category: event.type, severity: event.severity,
          confidence: event.confidence, eventIds: [event.id],
          occurrences: event.occurrences, status: "open",
          createdAt: socNow(nowMs), updatedAt: socNow(nowMs),
          history: [{ at: socNow(nowMs), actor: "system",
            action: "created",
            detail: `threshold ${this.policies.alertMinSeverity}/`
              + `${this.policies.alertMinConfidence}` }],
        };
        this.alerts.push(alert);
        created++;
        this.notify(alert.severity, `alert:${alert.id}`,
          `${alert.severity} alert ${alert.id} needs review`, nowMs);
      }
      if (event.status === "new") event.status = "alerted";
    }
    return { created, grouped };
  }

  evaluateAlerts(role: SocRole, nowMs?: number):
    { created: number; grouped: number } {
    socRequire(role, "manage-alerts");
    const result = this.evaluateAlertsInternal(nowMs);
    this.log(role, "alerts-evaluated",
      `created ${result.created}, grouped ${result.grouped}`, nowMs);
    return result;
  }

  private alertAction(role: SocRole, alertId: string, action: string,
    detail: string, nowMs: number | undefined,
    mutate: (alert: SocAlert) => void): SocAlert {
    socRequire(role, "manage-alerts");
    const alert = this.alert(alertId);
    if (!alert) throw new Error("unknown-alert");
    mutate(alert);
    alert.updatedAt = socNow(nowMs);
    alert.history.push({ at: socNow(nowMs), actor: role, action,
      detail: socClean(detail, 500) });
    this.log(role, `alert-${action}`, `${alertId} ${socClean(detail, 200)}`,
      nowMs);
    return alert;
  }

  assignAlert(role: SocRole, alertId: string, assignee: string,
    nowMs?: number): SocAlert {
    const who = socClean(assignee, 120);
    if (!who) throw new Error("assignee-required");
    return this.alertAction(role, alertId, "assigned", who, nowMs,
      (a) => { a.assignee = who; });
  }
  acknowledgeAlert(role: SocRole, alertId: string,
    nowMs?: number): SocAlert {
    return this.alertAction(role, alertId, "acknowledged", "", nowMs,
      (a) => {
        if (a.status === "closed") throw new Error("alert-closed");
        a.status = "acknowledged";
      });
  }
  suppressAlert(role: SocRole, alertId: string, reason: string,
    untilIso: string, nowMs?: number): SocAlert {
    const cleanReason = socClean(reason, 500);
    const until = socParseTime(untilIso);
    if (!cleanReason) throw new Error("suppression-reason-required");
    if (!until || Date.parse(until) <= (nowMs ?? Date.now())) {
      throw new Error("suppression-expiry-must-be-future");
    }
    return this.alertAction(role, alertId, "suppressed", cleanReason,
      nowMs, (a) => {
        if (a.status === "closed") throw new Error("alert-closed");
        a.status = "suppressed";
        a.suppression = { reason: cleanReason, until, by: role };
      });
  }
  escalateAlert(role: SocRole, alertId: string, reason: string,
    nowMs?: number): SocAlert {
    const cleanReason = socClean(reason, 500);
    if (!cleanReason) throw new Error("escalation-reason-required");
    const alert = this.alertAction(role, alertId, "escalated",
      cleanReason, nowMs, (a) => {
        if (a.status === "closed") throw new Error("alert-closed");
        a.status = "escalated";
        const rank = Math.min(4, SOC_SEV_RANK[a.severity] + 1);
        a.severity = SOC_SEVERITIES[rank];
      });
    this.notify(alert.severity, `escalated:${alert.id}`,
      `${alert.severity} alert ${alert.id} escalated`, nowMs);
    return alert;
  }
  closeAlert(role: SocRole, alertId: string, reason: string,
    nowMs?: number): SocAlert {
    const cleanReason = socClean(reason, 500);
    if (!cleanReason) throw new Error("closure-reason-required");
    return this.alertAction(role, alertId, "closed", cleanReason,
      nowMs, (a) => {
        a.status = "closed";
        a.closureReason = cleanReason;
      });
  }

  /* ---------- correlation ---------- */
  correlate(role: SocRole, windowHours?: number,
    nowMs?: number): SocCorrelation[] {
    socRequire(role, "investigate");
    const window = Math.max(1, Math.min(24 * 30,
      windowHours ?? this.policies.correlationWindowHours));
    const windowMs = window * 3600_000;
    const events = this.events.filter((e) => e.status !== "closed");
    const parent = new Map<string, string>();
    const find = (x: string): string => {
      let root = x;
      while (parent.get(root) !== root) root = parent.get(root)!;
      return root;
    };
    for (const e of events) parent.set(e.id, e.id);
    const edgeKeys = new Map<string, Set<string>>();
    const keysOf = (e: SocEvent): string[] => {
      const keys: string[] = [];
      if (e.assetLabel || e.assetId) {
        keys.push(`asset:${e.assetLabel ?? e.assetId}`);
      }
      if (e.ioc) keys.push(`ioc:${e.ioc.toLowerCase()}`);
      if (e.ruleId) keys.push(`rule:${e.ruleId}`);
      if (e.cveId) keys.push(`cve:${e.cveId}`);
      if (e.evidenceRef) keys.push(`evidence:${e.evidenceRef}`);
      return keys;
    };
    for (let i = 0; i < events.length; i++) {
      for (let j = i + 1; j < events.length; j++) {
        const a = events[i], b = events[j];
        if (Math.abs(Date.parse(a.timestamp) - Date.parse(b.timestamp))
          > windowMs) continue;
        const shared = keysOf(a).filter((k) => keysOf(b).includes(k));
        // A shared rule alone is weak: require asset/ioc/cve/evidence,
        // or rule + same source module.
        const strong = shared.filter((k) => !k.startsWith("rule:"));
        if (!strong.length
          && !(shared.length && a.sourceModule === b.sourceModule)) continue;
        const ra = find(a.id), rb = find(b.id);
        if (ra !== rb) parent.set(ra, rb);
        const root = find(a.id);
        const set = edgeKeys.get(root) ?? new Set<string>();
        for (const k of shared) set.add(k);
        edgeKeys.set(root, set);
      }
    }
    const groups = new Map<string, SocEvent[]>();
    for (const e of events) {
      const root = find(e.id);
      groups.set(root, [...(groups.get(root) ?? []), e]);
    }
    const created: SocCorrelation[] = [];
    for (const [root, group] of groups) {
      if (group.length < 2) continue;
      const sharedKeys = [...(edgeKeys.get(root) ?? new Set<string>())];
      const ids = group.map((e) => e.id).sort();
      if (this.correlations.some((c) =>
        c.eventIds.join(",") === ids.join(","))) continue;
      if (this.correlations.length >= SOC_LIMITS.maxCorrelations) break;
      const maxConf = Math.max(...group.map((e) => e.confidence));
      const confidence = Math.min(95,
        Math.round(maxConf * 0.6 + sharedKeys.length * 10
          + Math.min(20, group.length * 4)));
      const correlation: SocCorrelation = {
        id: this.nextId("COR"),
        label: "Suspicious pattern — needs review",
        eventIds: ids,
        sharedKeys,
        explanation: `${group.length} events within ${window}h share `
          + `${sharedKeys.join(", ") || "related indicators"}. `
          + "This is a correlation for human review, not a verdict "
          + "that anything is malicious.",
        confidence,
        windowHours: window,
        createdAt: socNow(nowMs),
      };
      this.correlations.push(correlation);
      created.push(correlation);
    }
    this.log(role, "correlation-run",
      `${created.length} new correlation group(s), window ${window}h`, nowMs);
    return created;
  }

  /* ---------- incidents ---------- */
  createIncident(role: SocRole, input: {
    title: string; description?: string; severity?: Severity;
    scopeId?: string; alertIds?: string[]; correlationId?: string;
    investigator?: string;
  }, nowMs?: number): SocIncident {
    socRequire(role, "investigate");
    const title = socClean(input.title, 200);
    if (!title) throw new Error("incident-title-required");
    if (this.incidents.length >= SOC_LIMITS.maxIncidents) {
      throw new Error("too-many-incidents");
    }
    const alertIds = [...new Set(input.alertIds ?? [])];
    for (const id of alertIds) {
      if (!this.alert(id)) throw new Error(`unknown-alert ${id}`);
    }
    if (input.correlationId && !this.correlations.some(
      (c) => c.id === input.correlationId)) {
      throw new Error("unknown-correlation");
    }
    const assets = new Set<string>();
    let severity: Severity = input.severity ?? "MEDIUM";
    for (const id of alertIds) {
      const alert = this.alert(id)!;
      if (SOC_SEV_RANK[alert.severity] > SOC_SEV_RANK[severity]) {
        severity = alert.severity;
      }
      for (const eventId of alert.eventIds) {
        const event = this.event(eventId);
        if (event?.assetLabel) assets.add(event.assetLabel);
      }
    }
    const at = socNow(nowMs);
    const incident: SocIncident = {
      id: this.nextId("INC"),
      scopeId: socClean(input.scopeId, 120) || "default",
      title,
      description: socClean(input.description, SOC_LIMITS.maxTextChars),
      severity, status: "new",
      affectedAssets: [...assets], alertIds,
      correlationId: input.correlationId,
      evidenceLinks: [],
      investigator: socClean(input.investigator, 120) || undefined,
      notes: [],
      timeline: [{ at, actor: role, action: "created",
        detail: `${alertIds.length} alert(s) linked` }],
      responseActions: [], reopenCount: 0,
      createdAt: at, updatedAt: at,
    };
    this.incidents.push(incident);
    for (const id of alertIds) this.alert(id)!.incidentId = incident.id;
    this.notify(severity, `incident:${incident.id}`,
      `${severity} incident ${incident.id} opened`, nowMs);
    this.log(role, "incident-created", incident.id, nowMs);
    return incident;
  }

  transitionIncident(role: SocRole, incidentId: string,
    next: SocIncidentStatus, note = "", nowMs?: number): SocIncident {
    socRequire(role, "investigate");
    const incident = this.incident(incidentId);
    if (!incident) throw new Error("unknown-incident");
    const cleanNote = socClean(note, 1000);
    const from = incident.status;
    if (from === "closed") {
      if (next !== "investigation") {
        throw new Error("closed incident can only reopen to investigation");
      }
      if (!cleanNote) throw new Error("reopen-reason-required");
      incident.reopenCount++;
      incident.closedAt = undefined;
      incident.resolution = undefined;
    } else {
      const fromIdx = SOC_INCIDENT_FLOW.indexOf(from);
      const nextIdx = SOC_INCIDENT_FLOW.indexOf(next);
      if (nextIdx !== fromIdx + 1) {
        throw new Error(
          `invalid transition ${from} -> ${next}; lifecycle is sequential`);
      }
      if (next === "closed" && !cleanNote && !incident.resolution) {
        throw new Error("resolution-required-to-close");
      }
    }
    incident.status = next;
    if (next === "closed") {
      incident.closedAt = socNow(nowMs);
      incident.resolution = cleanNote || incident.resolution;
    }
    incident.updatedAt = socNow(nowMs);
    incident.timeline.push({ at: socNow(nowMs), actor: role,
      action: from === "closed" ? "reopened" : `status:${next}`,
      detail: cleanNote });
    this.log(role, "incident-transition",
      `${incidentId} ${from} -> ${next}`, nowMs);
    return incident;
  }

  addIncidentNote(role: SocRole, incidentId: string, text: string,
    nowMs?: number): SocIncident {
    socRequire(role, "investigate");
    const incident = this.incident(incidentId);
    if (!incident) throw new Error("unknown-incident");
    const clean = socClean(text, SOC_LIMITS.maxTextChars);
    if (!clean) throw new Error("note-required");
    const entry = { at: socNow(nowMs), actor: role,
      action: "note", detail: clean };
    incident.notes.push(entry);
    incident.timeline.push(entry);
    incident.updatedAt = socNow(nowMs);
    this.log(role, "incident-note", incidentId, nowMs);
    return incident;
  }

  addResponseAction(role: SocRole, incidentId: string, text: string,
    nowMs?: number): SocIncident {
    socRequire(role, "investigate");
    const incident = this.incident(incidentId);
    if (!incident) throw new Error("unknown-incident");
    const clean = socClean(text, SOC_LIMITS.maxTextChars);
    if (!clean) throw new Error("action-required");
    const entry = { at: socNow(nowMs), actor: role,
      action: "response-action-recorded", detail: clean };
    incident.responseActions.push(entry);
    incident.timeline.push(entry);
    incident.updatedAt = socNow(nowMs);
    this.log(role, "response-action-recorded", incidentId, nowMs);
    return incident;
  }

  /** Link Phase 18 evidence by id + hash + custody reference. The
   * stored link is an immutable copy; evidence itself is untouched. */
  linkEvidence(role: SocRole, incidentId: string, link: {
    evidenceId: string; caseId?: string; sha256: string;
    custodyRef?: string; label?: string;
  }, nowMs?: number): SocEvidenceLink {
    socRequire(role, "investigate");
    const incident = this.incident(incidentId);
    if (!incident) throw new Error("unknown-incident");
    const evidenceId = socClean(link.evidenceId, 120);
    const sha256 = socClean(link.sha256, 128).toLowerCase();
    if (!evidenceId) throw new Error("evidence-id-required");
    if (!/^[0-9a-f]{64}$/.test(sha256)) {
      throw new Error("evidence-sha256-must-be-64-hex");
    }
    if (incident.evidenceLinks.some((l) => l.evidenceId === evidenceId
      && l.sha256 === sha256)) {
      throw new Error("evidence-already-linked");
    }
    const stored: SocEvidenceLink = Object.freeze({
      evidenceId,
      caseId: socClean(link.caseId, 120) || undefined,
      sha256,
      custodyRef: socClean(link.custodyRef, 200) || undefined,
      label: socClean(link.label, 200) || evidenceId,
      linkedAt: socNow(nowMs),
      linkedBy: role,
    });
    incident.evidenceLinks.push(stored);
    incident.timeline.push({ at: socNow(nowMs), actor: role,
      action: "evidence-linked",
      detail: `${evidenceId} sha256:${sha256.slice(0, 16)}…` });
    incident.updatedAt = socNow(nowMs);
    this.log(role, "evidence-linked", `${incidentId} ${evidenceId}`, nowMs);
    return stored;
  }

  incidentTimeline(incidentId: string): SocHistoryEntry[] {
    const incident = this.incident(incidentId);
    if (!incident) throw new Error("unknown-incident");
    const entries: SocHistoryEntry[] = [...incident.timeline];
    for (const alertId of incident.alertIds) {
      const alert = this.alert(alertId);
      if (!alert) continue;
      entries.push({ at: alert.createdAt, actor: "system",
        action: "alert-created", detail: alertId });
      for (const eventId of alert.eventIds) {
        const event = this.event(eventId);
        if (event) {
          entries.push({ at: event.timestamp, actor: event.sourceModule,
            action: "event", detail: `${event.id} ${event.ruleId ?? event.type}` });
        }
      }
    }
    return entries.sort((a, b) => a.at.localeCompare(b.at));
  }

  /* ---------- playbooks ---------- */
  importPlaybook(role: SocRole, text: string,
    nowMs?: number): SocPlaybook {
    socRequire(role, "manage-policy");
    if (new TextEncoder().encode(text).length
      > SOC_LIMITS.maxPlaybookBytes) throw new Error("playbook-too-large");
    let parsed: unknown;
    try { parsed = JSON.parse(text); } catch {
      throw new Error("playbook-not-json");
    }
    const check = socValidatePlaybook(parsed);
    if (!check.ok || !socIsRecord(parsed)) {
      throw new Error(`invalid-playbook: ${check.errors.join("; ")}`);
    }
    const playbook = socNormalizePlaybook(parsed);
    if (this.playbook(playbook.id)) {
      throw new Error(`playbook-id-exists ${playbook.id}`);
    }
    if (this.customPlaybooks.length >= SOC_LIMITS.maxPlaybooks) {
      throw new Error("too-many-playbooks");
    }
    this.customPlaybooks.push(playbook);
    this.log(role, "playbook-imported", playbook.id, nowMs);
    return playbook;
  }

  exportPlaybook(playbookId: string): string {
    const playbook = this.playbook(playbookId);
    if (!playbook) throw new Error("unknown-playbook");
    return JSON.stringify(playbook, null, 2);
  }

  startPlaybook(role: SocRole, incidentId: string, playbookId: string,
    nowMs?: number): SocPlaybookRun {
    socRequire(role, "investigate");
    const incident = this.incident(incidentId);
    if (!incident) throw new Error("unknown-incident");
    if (!this.playbook(playbookId)) throw new Error("unknown-playbook");
    const run: SocPlaybookRun = {
      id: this.nextId("RUN"), playbookId, incidentId,
      completedSteps: {}, approvals: [],
      startedAt: socNow(nowMs), startedBy: role,
    };
    this.playbookRuns.push(run);
    incident.timeline.push({ at: socNow(nowMs), actor: role,
      action: "playbook-started", detail: playbookId });
    this.log(role, "playbook-started", `${incidentId} ${playbookId}`, nowMs);
    return run;
  }

  approvePlaybookStep(role: SocRole, runId: string, stepId: string,
    note: string, nowMs?: number): SocPlaybookRun {
    socRequire(role, "approve");
    const run = this.playbookRuns.find((r) => r.id === runId);
    if (!run) throw new Error("unknown-playbook-run");
    const playbook = this.playbook(run.playbookId)!;
    if (!playbook.steps.some((s) => s.id === stepId)) {
      throw new Error("unknown-step");
    }
    const cleanNote = socClean(note, 500);
    if (!cleanNote) throw new Error("approval-note-required");
    run.approvals.push({ stepId, approvedBy: role,
      at: socNow(nowMs), note: cleanNote });
    this.log(role, "playbook-step-approved", `${runId} ${stepId}`, nowMs);
    return run;
  }

  completePlaybookStep(role: SocRole, runId: string, stepId: string,
    note = "", nowMs?: number): SocPlaybookRun {
    socRequire(role, "investigate");
    const run = this.playbookRuns.find((r) => r.id === runId);
    if (!run) throw new Error("unknown-playbook-run");
    const playbook = this.playbook(run.playbookId)!;
    const step = playbook.steps.find((s) => s.id === stepId);
    if (!step) throw new Error("unknown-step");
    if (step.sensitive
      && !run.approvals.some((a) => a.stepId === stepId)) {
      throw new Error(
        "approval-required: sensitive step needs an approval record first");
    }
    const incident = this.incident(run.incidentId);
    if (step.requiresEvidence && incident
      && incident.evidenceLinks.length === 0) {
      throw new Error(
        "evidence-required: link evidence before completing this step");
    }
    run.completedSteps[stepId] = { by: role, at: socNow(nowMs),
      note: socClean(note, 500) };
    incident?.timeline.push({ at: socNow(nowMs), actor: role,
      action: "playbook-step-completed",
      detail: `${run.playbookId}/${stepId}` });
    this.log(role, "playbook-step-completed", `${runId} ${stepId}`, nowMs);
    return run;
  }

  playbookProgress(runId: string): { done: number; total: number } {
    const run = this.playbookRuns.find((r) => r.id === runId);
    if (!run) throw new Error("unknown-playbook-run");
    const playbook = this.playbook(run.playbookId)!;
    return { done: Object.keys(run.completedSteps).length,
      total: playbook.steps.length };
  }

  /* ---------- policies, retention, summary ---------- */
  updatePolicies(role: SocRole, patch: Partial<SocPolicies>,
    nowMs?: number): SocPolicies {
    socRequire(role, "manage-policy");
    const next = { ...this.policies, ...patch };
    if (!SOC_SEVERITIES.includes(next.alertMinSeverity)
      || !SOC_SEVERITIES.includes(next.notifyMinSeverity)) {
      throw new Error("invalid-severity-policy");
    }
    if (!(next.alertMinConfidence >= 0 && next.alertMinConfidence <= 100)) {
      throw new Error("invalid-confidence-policy");
    }
    if (!(next.correlationWindowHours >= 1
      && next.correlationWindowHours <= 24 * 30)) {
      throw new Error("invalid-correlation-window");
    }
    if (!(next.retentionDays >= 1 && next.retentionDays <= 3650)) {
      throw new Error("invalid-retention");
    }
    for (const hour of [next.quietStartHour, next.quietEndHour]) {
      if (hour !== null && !(Number.isInteger(hour) && hour >= 0
        && hour <= 23)) throw new Error("invalid-quiet-hour");
    }
    this.policies = next;
    this.log(role, "policies-updated", JSON.stringify(next), nowMs);
    return this.policies;
  }

  /** Prune only closed/old operational records. Open incidents,
   * evidence links and audit history within retention are kept. */
  pruneRetention(role: SocRole, nowMs?: number):
    { events: number; alerts: number; notifications: number } {
    socRequire(role, "manage-policy");
    const cutoff = (nowMs ?? Date.now())
      - this.policies.retentionDays * 86400_000;
    const before = { events: this.events.length,
      alerts: this.alerts.length,
      notifications: this.notifications.length };
    this.events = this.events.filter((e) => e.status !== "closed"
      || Date.parse(e.lastSeenAt) >= cutoff);
    this.alerts = this.alerts.filter((a) => a.status !== "closed"
      || Date.parse(a.updatedAt) >= cutoff);
    this.notifications = this.notifications.filter(
      (n) => Date.parse(n.at) >= cutoff);
    const removed = {
      events: before.events - this.events.length,
      alerts: before.alerts - this.alerts.length,
      notifications: before.notifications - this.notifications.length,
    };
    this.log(role, "retention-pruned", JSON.stringify(removed), nowMs);
    return removed;
  }

  summary(): {
    events: number; alerts: number; activeAlerts: number;
    criticalEvents: number; incidents: number; openIncidents: number;
    correlations: number; unreadNotifications: number;
    bySeverity: Record<Severity, number>;
    bySource: Record<string, number>;
    lastEventAt: string | null;
  } {
    const bySeverity = { INFO: 0, LOW: 0, MEDIUM: 0, HIGH: 0,
      CRITICAL: 0 } as Record<Severity, number>;
    const bySource: Record<string, number> = {};
    for (const e of this.events) {
      bySeverity[e.severity]++;
      bySource[e.sourceModule] = (bySource[e.sourceModule] ?? 0) + 1;
    }
    return {
      events: this.events.length,
      alerts: this.alerts.length,
      activeAlerts: this.alerts.filter((a) => a.status !== "closed").length,
      criticalEvents: this.events.filter(
        (e) => e.severity === "CRITICAL" && e.status !== "closed").length,
      incidents: this.incidents.length,
      openIncidents: this.incidents.filter(
        (i) => i.status !== "closed").length,
      correlations: this.correlations.length,
      unreadNotifications: this.notifications.filter(
        (n) => !n.read && !n.suppressedByQuietHours).length,
      bySeverity, bySource,
      lastEventAt: this.events.length
        ? this.events.map((e) => e.timestamp).sort().at(-1)! : null,
    };
  }

  serialize(): string {
    return JSON.stringify({
      version: 1, engineVersion: ENGINE_VERSION,
      events: this.events, alerts: this.alerts,
      correlations: this.correlations, incidents: this.incidents,
      playbookRuns: this.playbookRuns,
      customPlaybooks: this.customPlaybooks,
      notifications: this.notifications, audit: this.audit,
      policies: this.policies, counters: this.counters,
    });
  }

  static deserialize(text: string): SocStore {
    const store = new SocStore();
    try {
      const parsed = JSON.parse(text) as Record<string, unknown>;
      const arr = <T,>(v: unknown, max: number): T[] =>
        Array.isArray(v) ? (v as T[]).slice(0, max) : [];
      store.events = arr<SocEvent>(parsed.events, SOC_LIMITS.maxEvents)
        .filter((e) => socIsRecord(e) && typeof e.id === "string")
        .map((e) => ({ ...e, title: socClean(e.title, 200),
          detail: socClean(e.detail, SOC_LIMITS.maxTextChars) }));
      store.alerts = arr<SocAlert>(parsed.alerts, SOC_LIMITS.maxAlerts)
        .filter((a) => socIsRecord(a) && typeof a.id === "string");
      store.correlations = arr<SocCorrelation>(
        parsed.correlations, SOC_LIMITS.maxCorrelations)
        .filter((c) => socIsRecord(c) && typeof c.id === "string");
      store.incidents = arr<SocIncident>(
        parsed.incidents, SOC_LIMITS.maxIncidents)
        .filter((i) => socIsRecord(i) && typeof i.id === "string")
        .map((i) => ({ ...i, title: socClean(i.title, 200),
          description: socClean(i.description,
            SOC_LIMITS.maxTextChars),
          evidenceLinks: (i.evidenceLinks ?? []).map(
            (l) => Object.freeze({ ...l })) }));
      store.playbookRuns = arr<SocPlaybookRun>(parsed.playbookRuns, 1000)
        .filter((r) => socIsRecord(r) && typeof r.id === "string");
      store.customPlaybooks = arr<unknown>(
        parsed.customPlaybooks, SOC_LIMITS.maxPlaybooks)
        .filter((p) => socValidatePlaybook(p).ok)
        .map((p) => socNormalizePlaybook(p as Record<string, unknown>));
      store.notifications = arr<SocNotification>(
        parsed.notifications, SOC_LIMITS.maxNotifications)
        .filter((n) => socIsRecord(n) && typeof n.id === "string");
      store.audit = arr<SocAuditEvent>(parsed.audit, SOC_LIMITS.maxAudit)
        .filter((a) => socIsRecord(a));
      if (socIsRecord(parsed.policies)) {
        store.policies = { ...SOC_DEFAULT_POLICIES,
          ...(parsed.policies as Partial<SocPolicies>) };
      }
      if (socIsRecord(parsed.counters)) {
        for (const [k, v] of Object.entries(parsed.counters)) {
          if (typeof v === "number" && v >= 0) store.counters[k] = v;
        }
      }
    } catch { /* corrupt state degrades to empty store */ }
    return store;
  }
}

export type SocReportKind = "daily" | "alerts" | "incident" | "timeline"
  | "correlation" | "response" | "posture";
export const SOC_REPORT_KINDS: SocReportKind[] = [
  "daily", "alerts", "incident", "timeline", "correlation",
  "response", "posture",
];

export const SOC_LIMITATIONS =
  "Local-first SOC over user-supplied data only: no monitoring, "
  + "surveillance, scanning or background collection; events come "
  + "from session findings, user imports and manual entry, each "
  + "labelled by source. Playbooks are recommendation-only; no "
  + "response action is executed by this tool. Evidence is linked "
  + "by id/hash/custody reference and never modified. Local roles "
  + "are in-app profiles, not server-enforced authentication. "
  + "Correlation is a review aid, not a malicious verdict. "
  + "PDF reports are not implemented (Markdown/JSON only).";

export function socReportData(store: SocStore, kind: SocReportKind,
  options: { date?: string; incidentId?: string } = {}): unknown {
  const generatedAt = new Date().toISOString();
  const base = { kind, generatedAt, engineVersion: ENGINE_VERSION,
    limitations: SOC_LIMITATIONS, summary: store.summary() };
  if (kind === "daily") {
    const date = options.date ?? generatedAt.slice(0, 10);
    return { ...base, date,
      events: store.events.filter((e) => e.timestamp.startsWith(date)),
      alerts: store.alerts.filter((a) => a.createdAt.startsWith(date)),
      incidents: store.incidents.filter(
        (i) => i.createdAt.startsWith(date)) };
  }
  if (kind === "alerts") return { ...base, alerts: store.alerts };
  if (kind === "correlation") {
    return { ...base, correlations: store.correlations };
  }
  if (kind === "response") {
    return { ...base,
      incidents: store.incidents.map((i) => ({ id: i.id, title: i.title,
        status: i.status, responseActions: i.responseActions })),
      playbookRuns: store.playbookRuns, audit: store.audit };
  }
  if (kind === "posture") {
    return { ...base, policies: store.policies,
      activeAlerts: store.alerts.filter((a) => a.status !== "closed"),
      openIncidents: store.incidents.filter((i) => i.status !== "closed") };
  }
  // incident / timeline
  const incident = options.incidentId
    ? store.incident(options.incidentId)
    : store.incidents.at(-1) ?? null;
  if (!incident) return { ...base, incident: null, timeline: [] };
  return { ...base, incident,
    timeline: store.incidentTimeline(incident.id),
    alerts: store.alerts.filter((a) => incident.alertIds.includes(a.id)),
    playbookRuns: store.playbookRuns.filter(
      (r) => r.incidentId === incident.id) };
}

export function socReportMarkdown(store: SocStore, kind: SocReportKind,
  options: { date?: string; incidentId?: string } = {}): string {
  const data = socReportData(store, kind, options) as
    Record<string, unknown>;
  const s = store.summary();
  const lines: string[] = [
    `# SafePhone BD SOC Report — ${kind}`,
    "",
    `Generated: ${String(data.generatedAt)} · Engine ${ENGINE_VERSION}`,
    "",
    `Events: ${s.events} · Active alerts: ${s.activeAlerts} · `
      + `Open incidents: ${s.openIncidents} · `
      + `Correlations: ${s.correlations}`,
    "",
  ];
  if (kind === "daily") {
    lines.push(`## Date ${String(data.date)}`, "");
    for (const e of data.events as SocEvent[]) {
      lines.push(`- ${e.timestamp} [${e.severity}] ${e.id} `
        + `${e.ruleId ?? e.type} (${e.sourceKind}/${e.sourceModule})`);
    }
    if (!(data.events as SocEvent[]).length) {
      lines.push("- No events recorded on this date.");
    }
  } else if (kind === "alerts" || kind === "posture") {
    lines.push("## Alerts", "");
    const alerts = (data.alerts ?? data.activeAlerts) as SocAlert[];
    for (const a of alerts) {
      lines.push(`- ${a.id} [${a.severity}] ${a.category} `
        + `status=${a.status} events=${a.eventIds.length} `
        + `occurrences=${a.occurrences}`);
    }
    if (!alerts.length) lines.push("- No alerts recorded.");
  } else if (kind === "correlation") {
    lines.push("## Correlations (suspicious patterns, needs review)", "");
    for (const c of data.correlations as SocCorrelation[]) {
      lines.push(`- ${c.id} confidence=${c.confidence} `
        + `events=${c.eventIds.join(", ")} — ${c.explanation}`);
    }
    if (!(data.correlations as SocCorrelation[]).length) {
      lines.push("- No correlations recorded.");
    }
  } else if (kind === "response") {
    lines.push("## Response activity", "");
    for (const entry of store.audit.slice(-100)) {
      lines.push(`- ${entry.at} ${entry.actor} ${entry.action} `
        + `${entry.detail}`);
    }
    if (!store.audit.length) lines.push("- No activity recorded.");
  } else {
    const incident = data.incident as SocIncident | null;
    if (!incident) {
      lines.push("## Incident", "", "- No incident recorded.");
    } else {
      lines.push(`## ${incident.id} — ${incident.title}`, "",
        `Status: ${incident.status} · Severity: ${incident.severity} · `
          + `Scope: ${incident.scopeId}`, "",
        incident.description || "(no description)", "",
        "### Evidence links (immutable references)", "");
      for (const link of incident.evidenceLinks) {
        lines.push(`- ${link.evidenceId} sha256:${link.sha256} `
          + `custody=${link.custodyRef ?? "-"}`);
      }
      if (!incident.evidenceLinks.length) lines.push("- None linked.");
      lines.push("", "### Timeline", "");
      for (const entry of data.timeline as SocHistoryEntry[]) {
        lines.push(`- ${entry.at} ${entry.actor} ${entry.action} `
          + `${entry.detail}`);
      }
      if (incident.resolution) {
        lines.push("", `Resolution: ${incident.resolution}`);
      }
    }
  }
  lines.push("", "## Limitations", "", SOC_LIMITATIONS, "");
  return lines.join("\n");
}
