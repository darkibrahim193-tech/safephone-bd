/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { sha256Hex, type IntelStore } from "./intel.js";
import { redact } from "./tools.js";
import { sha256Bytes, sha512Bytes } from "./forensics.js";
import { analyzeMalwareFile, malFindingsToResult } from "./malware.js";
import {
  analyzeDnsZone, analyzeTlsCertificates, checkTargetSafety,
  netFindingsToResult, parseDnsRecords, type NetworkStore,
} from "./network.js";
import { analyzeSupplyChain, generateSupplySbom } from "./supply.js";
import { analyzeCloudText } from "./cloud.js";
import { analyzeApiSpec, parseApiSpec } from "./api.js";
import { analyzeSource, detectLanguage, type SourceLanguage } from "./source.js";
import { identityRoleCan, type IdentityAction, type IdentityRole }
  from "./identity.js";
import type { RiskStore } from "./risk.js";
import type { SocRole, SocStore } from "./soc.js";
import type { SecurityIntelligenceStore, SiRole } from "./secintel.js";
import type { LabCategory, LabRole, LabStore } from "./lab.js";
import type { AnalysisResult, Severity } from "./types.js";

/** Phase 30 — Security Automation, Orchestration & Unified
 * Security Operations Engine (local-first, deterministic).
 *
 * Honest scope: this orchestrates the existing offline engines in
 * the browser. Built-in actions are read-only analysis or local
 * record-keeping (SOC/risk/event/notification records in this app).
 * No built-in action contacts a remote target, modifies external
 * resources, deletes data, or sends anything anywhere; approval
 * gates are policy records that pause a workflow for a recorded
 * human decision before later steps run. Scheduled and
 * event-triggered execution happen only while the app is open.
 * Identity roles are the Phase 25 local profiles — application
 * layer enforcement, not server-enforced. Workflow inputs (which
 * may contain file contents) are kept in memory only and never
 * persisted; persisted runs carry redacted step outputs, so an
 * interrupted run can only resume in the same session. */

let automationNonceCounter = 0;
/** Nonce for idempotency keys: WebCrypto when available, else a
 * monotonic counter (uniqueness only — never a secret). Phase 59
 * removed the previous Math.random() use. */
function automationNonce(): string {
  const c = (globalThis as { crypto?: Crypto }).crypto;
  if (c?.getRandomValues) {
    const bytes = new Uint8Array(8);
    c.getRandomValues(bytes);
    return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
  }
  automationNonceCounter += 1;
  return `ctr${automationNonceCounter}`;
}

export const AUTOMATION_LIMITS = {
  maxWorkflows: 200, maxStepsPerWorkflow: 64, maxRuns: 500,
  maxEvents: 5000, maxQueue: 500, maxApprovals: 1000,
  maxAudit: 5000, maxNotifications: 1000, maxPolicyLog: 2000,
  maxInputBytes: 8 * 1024 * 1024, maxOutputChars: 200_000,
  defaultStepTimeoutMs: 60_000, maxStepTimeoutMs: 600_000,
  maxRetries: 5, maxConcurrency: 8,
} as const;

export const AUTOMATION_LIMITATIONS: string[] = [
  "Local-first orchestration of the existing offline engines; no built-in action contacts remote targets, modifies external resources, deletes data, or sends messages.",
  "Scheduled and event-triggered runs are evaluated only while the app is open; there is no background service.",
  "Workflow inputs are memory-only and never persisted; a run interrupted by closing the app is marked interrupted and cannot resume after reload.",
  "Roles are Phase 25 local identity profiles enforced in the application layer, not server-enforced authorization.",
  "Step timeouts stop waiting for a step; an underlying synchronous analysis already running cannot be force-killed in the browser.",
  "Plugin actions run only through the Phase 20 sandbox contract supplied by the host; without a host executor they fail closed.",
  "Notifications are in-app records only; delivery means the record exists in this app, nothing was sent externally.",
];

export interface AutomationActor { id: string; role: IdentityRole }

export interface ActionDef {
  id: string;
  name: string;
  module: string;
  description: string;
  permission: IdentityAction;
  allowedRoles?: IdentityRole[];
  readOnly: boolean;
  idempotent: boolean;
  inputSchema: Record<string, string>;
  outputSchema: Record<string, string>;
}

export interface StepCondition {
  ref: string;
  op: "eq" | "ne" | "gt" | "gte" | "lt" | "lte" | "in" | "exists" | "truthy";
  value?: unknown;
}

export interface WorkflowStep {
  id: string;
  action: string;
  input?: Record<string, unknown>;
  dependsOn?: string[];
  condition?: StepCondition;
  timeoutMs?: number;
  retries?: number;
  continueOnError?: boolean;
  requiresApproval?: boolean;
  approverRoles?: IdentityRole[];
}

export interface WorkflowTrigger {
  type: "manual" | "schedule" | "event";
  eventType?: string;
  intervalMinutes?: number;
  nextRunAt?: string;
  actorRole?: IdentityRole;
}

export interface Workflow {
  id: string;
  name: string;
  version: number;
  description: string;
  steps: WorkflowStep[];
  trigger: WorkflowTrigger;
  enabled: boolean;
  builtin?: boolean;
}

export type StepStatus = "pending" | "running" | "completed" | "failed"
  | "skipped" | "cancelled" | "waiting-approval";
export type RunStatus = "queued" | "running" | "waiting-approval"
  | "completed" | "failed" | "partial" | "cancelled" | "interrupted";

export interface StepRun {
  stepId: string;
  action: string;
  status: StepStatus;
  attempts: number;
  startedAt?: string;
  finishedAt?: string;
  output?: unknown;
  error?: string;
  skipReason?: string;
}

export interface WorkflowRun {
  id: string;
  workflowId: string;
  workflowVersion: number;
  status: RunStatus;
  idempotencyKey: string;
  actor: AutomationActor;
  trigger: string;
  correlationId: string;
  startedAt: string;
  finishedAt?: string;
  steps: StepRun[];
  error?: string;
}

export interface Approval {
  id: string;
  runId: string;
  stepId: string;
  message: string;
  approverRoles: IdentityRole[];
  requestedAt: string;
  requestedBy: string;
  status: "pending" | "approved" | "rejected";
  decidedBy?: string;
  decidedAt?: string;
  reason?: string;
}

export interface AutomationEvent {
  id: string;
  type: string;
  source: string;
  assetId?: string;
  severity: Severity;
  timestamp: string;
  evidenceRef?: string;
  correlationId: string;
  context: Record<string, string>;
  status: "new" | "processed";
  fingerprint: string;
  occurrences: number;
}

export interface QueueItem {
  id: string;
  workflowId: string;
  priority: number;
  enqueuedAt: string;
  status: "queued" | "running" | "completed" | "failed"
    | "dead-letter" | "cancelled";
  attempts: number;
  maxAttempts: number;
  idempotencyKey: string;
  runId?: string;
  error?: string;
}

export interface AutomationNotification {
  id: string;
  at: string;
  severity: Severity;
  title: string;
  read: boolean;
  runId?: string;
  delivery: "in-app";
}

export interface AuditEntry {
  seq: number;
  at: string;
  actor: string;
  action: string;
  detail: string;
  prevHash: string;
  hash: string;
}

export interface PolicyDecisionRecord {
  at: string;
  actor: string;
  role: IdentityRole;
  subject: string;
  decision: "allow" | "deny";
  reason: string;
}

export interface PluginActionInfo {
  permissions: string[];
  signatureStatus: "unsigned" | "verified" | "invalid" | "unsupported";
  version?: string;
}

export interface AutomationContext {
  intelStore?: IntelStore | null;
  socStore?: SocStore | null;
  riskStore?: RiskStore | null;
  networkStore?: NetworkStore | null;
  /** Phase 31 security intelligence store. Without it the intel.*
   * actions fail closed. */
  secIntelStore?: SecurityIntelligenceStore | null;
  /** Phase 32 security testing laboratory. Without it the lab.*
   * actions fail closed. Lab actions are safe-local only; active
   * testing is never triggered from automation. */
  labStore?: LabStore | null;
  /** Host-supplied Phase 20 sandbox executor. Without it the
   * plugin.run action fails closed. */
  pluginExecutor?: (req: {
    pluginId: string; input: unknown; actor: AutomationActor;
  }) => Promise<unknown>;
  pluginInfo?: (pluginId: string) => PluginActionInfo | null;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}

const ANALYSIS_ROLES: IdentityRole[] = [
  "administrator", "analyst", "investigator", "developer",
];
const RECORD_ROLES: IdentityRole[] = [
  "administrator", "analyst", "investigator",
];

export const ACTION_CATALOG: ActionDef[] = [
  { id: "file.hash", name: "Hash file", module: "forensics",
    description: "SHA-256/SHA-512 of supplied file content.",
    permission: "api.access", allowedRoles: ANALYSIS_ROLES,
    readOnly: true, idempotent: true,
    inputSchema: { name: "string", dataBase64: "string?", text: "string?" },
    outputSchema: { sha256: "string", sha512: "string", size: "number" } },
  { id: "malware.analyze", name: "Malware static analysis",
    module: "malware",
    description: "Phase 28 static analysis; file is never executed.",
    permission: "api.access", allowedRoles: ANALYSIS_ROLES,
    readOnly: true, idempotent: true,
    inputSchema: { name: "string", dataBase64: "string?", text: "string?" },
    outputSchema: { classification: "string", score: "number",
      sha256: "string", findings: "array", intelStatus: "string" } },
  { id: "intel.hash-lookup", name: "Threat intel hash lookup",
    module: "intel",
    description: "Look up a hash in imported intel only; unknown is not clean.",
    permission: "api.access", allowedRoles: ANALYSIS_ROLES,
    readOnly: true, idempotent: true,
    inputSchema: { sha256: "string" },
    outputSchema: { status: "matched|unknown-hash|no-intel-imported" } },
  { id: "network.target-check", name: "Target authorization check",
    module: "network",
    description: "SSRF safety + allowlist/authorization record check. No contact.",
    permission: "api.access", allowedRoles: ANALYSIS_ROLES,
    readOnly: true, idempotent: true,
    inputSchema: { target: "string" },
    outputSchema: { allowed: "boolean", reasons: "string[]" } },
  { id: "network.dns-analyze", name: "DNS configuration analysis",
    module: "network",
    description: "Offline analysis of supplied DNS records.",
    permission: "api.access", allowedRoles: ANALYSIS_ROLES,
    readOnly: true, idempotent: true,
    inputSchema: { text: "string", domain: "string?" },
    outputSchema: { findings: "array", findingCount: "number" } },
  { id: "network.tls-analyze", name: "TLS certificate analysis",
    module: "network",
    description: "Offline analysis of a supplied PEM chain.",
    permission: "api.access", allowedRoles: ANALYSIS_ROLES,
    readOnly: true, idempotent: true,
    inputSchema: { pem: "string", hostname: "string?" },
    outputSchema: { findings: "array", findingCount: "number" } },
  { id: "dependency.assess", name: "Dependency risk assessment",
    module: "supply-chain",
    description: "Manifest/lockfile inventory, SBOM summary, intel matching.",
    permission: "api.access", allowedRoles: ANALYSIS_ROLES,
    readOnly: true, idempotent: true,
    inputSchema: { files: "array of {name,text}" },
    outputSchema: { components: "number", matches: "number",
      findingCount: "number" } },
  { id: "cloud.audit", name: "Cloud/container config audit",
    module: "cloud",
    description: "Phase 29 offline configuration analysis.",
    permission: "api.access", allowedRoles: ANALYSIS_ROLES,
    readOnly: true, idempotent: true,
    inputSchema: { name: "string", text: "string" },
    outputSchema: { format: "string", findings: "array",
      riskCounts: "object" } },
  { id: "api.analyze", name: "API specification analysis",
    module: "api",
    description: "Static OpenAPI/Swagger analysis; no requests are sent.",
    permission: "api.access", allowedRoles: ANALYSIS_ROLES,
    readOnly: true, idempotent: true,
    inputSchema: { spec: "string" },
    outputSchema: { endpoints: "number", findingCount: "number" } },
  { id: "source.scan", name: "Source code scan", module: "source",
    description: "Phase 10 static source analysis; code never executes.",
    permission: "api.access", allowedRoles: ANALYSIS_ROLES,
    readOnly: true, idempotent: true,
    inputSchema: { code: "string", language: "string?", filename: "string?" },
    outputSchema: { findingCount: "number", findings: "array" } },
  { id: "risk.ingest", name: "Ingest findings into risk register",
    module: "risk",
    description: "Local register record-keeping (deduplicated).",
    permission: "data.export", allowedRoles: RECORD_ROLES,
    readOnly: false, idempotent: true,
    inputSchema: { result: "AnalysisResult" },
    outputSchema: { added: "number", duplicates: "number" } },
  { id: "soc.emit", name: "Emit findings to SOC", module: "soc",
    description: "Local SOC event ingestion (deduplicated).",
    permission: "data.export", allowedRoles: RECORD_ROLES,
    readOnly: false, idempotent: true,
    inputSchema: { result: "AnalysisResult", assetLabel: "string?" },
    outputSchema: { added: "number", duplicates: "number",
      alertsCreated: "number" } },
  { id: "soc.incident-create", name: "Create SOC incident",
    module: "soc",
    description: "Opens a local incident record. Not idempotent.",
    permission: "evidence.access", allowedRoles: RECORD_ROLES,
    readOnly: false, idempotent: false,
    inputSchema: { title: "string", severity: "string?",
      description: "string?" },
    outputSchema: { incidentId: "string", status: "string" } },
  { id: "intel.risk-recalculate", name: "Recalculate intelligence risk",
    module: "security-intelligence",
    description: "Phase 31 explainable risk recalculation over stored records; decisions are appended, history preserved.",
    permission: "data.export", allowedRoles: RECORD_ROLES,
    readOnly: false, idempotent: true,
    inputSchema: {},
    outputSchema: { scored: "number", topScore: "number",
      modelVersion: "string" } },
  { id: "intel.correlate", name: "Correlate intelligence records",
    module: "security-intelligence",
    description: "Phase 31 deterministic correlation over verified shared keys only.",
    permission: "data.export", allowedRoles: RECORD_ROLES,
    readOnly: false, idempotent: true,
    inputSchema: {},
    outputSchema: { correlations: "number", records: "number" } },
  { id: "intel.threshold-alert", name: "Intelligence risk threshold alert",
    module: "security-intelligence",
    description: "Creates local alert records for open records at or above a calculated-risk threshold. Nothing is sent.",
    permission: "data.export", allowedRoles: RECORD_ROLES,
    readOnly: false, idempotent: true,
    inputSchema: { threshold: "number" },
    outputSchema: { created: "number", threshold: "number" } },
  { id: "intel.case-create", name: "Create investigation case",
    module: "security-intelligence",
    description: "Opens a local Phase 31 investigation case over stored record ids. Not idempotent.",
    permission: "evidence.access", allowedRoles: RECORD_ROLES,
    readOnly: false, idempotent: false,
    inputSchema: { title: "string", recordIds: "string[]?" },
    outputSchema: { caseId: "string", records: "number" } },
  { id: "lab.regression-run", name: "Lab regression run",
    module: "security-lab",
    description: "Phase 32 safe-local regression revalidation of lab baselines from supplied inputs. No active testing.",
    permission: "data.export", allowedRoles: RECORD_ROLES,
    readOnly: false, idempotent: true,
    inputSchema: { workspaceId: "string", inputs: "object category->text" },
    outputSchema: { checked: "number", outcomes: "array" } },
  { id: "lab.revalidate", name: "Lab finding revalidation",
    module: "security-lab",
    description: "Phase 32 safe-local validation of one finding against supplied evidence.",
    permission: "data.export", allowedRoles: RECORD_ROLES,
    readOnly: false, idempotent: true,
    inputSchema: { workspaceId: "string", category: "string",
      text: "string", findingRef: "string?" },
    outputSchema: { status: "string", validationId: "string" } },
  { id: "lab.aggregate", name: "Lab result aggregation",
    module: "security-lab",
    description: "Phase 32 laboratory dashboard counts from persisted records only.",
    permission: "api.access", allowedRoles: ANALYSIS_ROLES,
    readOnly: true, idempotent: true,
    inputSchema: {},
    outputSchema: { workspaces: "number", executions: "number",
      verifiedFindings: "number", regressions: "number" } },
  { id: "event.emit", name: "Emit automation event", module: "event-bus",
    description: "Standardized local event with deduplication.",
    permission: "case.access",
    readOnly: false, idempotent: true,
    inputSchema: { type: "string", severity: "string?",
      assetId: "string?", evidenceRef: "string?" },
    outputSchema: { eventId: "string", duplicate: "boolean" } },
  { id: "approval.gate", name: "Manual approval gate", module: "policy",
    description: "Pauses the workflow for a recorded human decision.",
    permission: "case.access",
    readOnly: true, idempotent: true,
    inputSchema: { message: "string?" },
    outputSchema: { approved: "boolean", decidedBy: "string" } },
  { id: "notify.inapp", name: "In-app notification", module: "soc",
    description: "Redacted in-app notification record only; nothing is sent.",
    permission: "case.access",
    readOnly: false, idempotent: false,
    inputSchema: { title: "string", severity: "string?" },
    outputSchema: { notificationId: "string", delivery: "in-app" } },
  { id: "plugin.run", name: "Run plugin action", module: "plugins",
    description: "Phase 20 sandboxed plugin via host executor; fails closed without one.",
    permission: "plugin.manage",
    allowedRoles: ["administrator", "developer"],
    readOnly: true, idempotent: false,
    inputSchema: { pluginId: "string", input: "unknown" },
    outputSchema: { result: "unknown" } },
  { id: "report.generate", name: "Generate report", module: "reporting",
    description: "Markdown + JSON report from supplied step data.",
    permission: "audit.view",
    allowedRoles: ["administrator", "analyst", "investigator",
      "developer", "auditor"],
    readOnly: true, idempotent: true,
    inputSchema: { title: "string", data: "unknown" },
    outputSchema: { markdown: "string", json: "string" } },
  { id: "util.wait", name: "Wait (pacing)", module: "orchestration",
    description: "Bounded pacing delay, cancellable.",
    permission: "case.access",
    readOnly: true, idempotent: true,
    inputSchema: { ms: "number" },
    outputSchema: { waitedMs: "number" } },
];

export function actionDef(id: string): ActionDef | null {
  return ACTION_CATALOG.find((a) => a.id === id) ?? null;
}

export function actorCanRunAction(
  actor: AutomationActor, def: ActionDef,
): boolean {
  if (def.allowedRoles) return def.allowedRoles.includes(actor.role);
  return identityRoleCan(actor.role, def.permission);
}

const AU_SEVERITIES: Severity[] = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
function asSeverity(v: unknown, fallback: Severity = "MEDIUM"): Severity {
  return AU_SEVERITIES.includes(v as Severity) ? (v as Severity) : fallback;
}
function auClean(v: unknown, max = 500): string {
  return redact(typeof v === "string" ? v : "").slice(0, max);
}
function auIsRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function decodeInputBytes(input: Record<string, unknown>): Uint8Array {
  if (typeof input.dataBase64 === "string" && input.dataBase64) {
    const bin = atob(input.dataBase64.replace(/\s+/g, ""));
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }
  if (typeof input.text === "string") {
    return new TextEncoder().encode(input.text);
  }
  throw new Error("input-requires-dataBase64-or-text");
}

function findingSummaries(result: AnalysisResult): Array<{
  id: string; severity: Severity; evidence: string;
}> {
  return result.findings.slice(0, 200).map((f) => ({
    id: f.ruleId ?? f.findingId, severity: f.severity,
    evidence: auClean(f.evidence, 300),
  }));
}

/* ---------------- workflow validation ---------------- */

export function validateWorkflow(wf: unknown): {
  ok: boolean; errors: string[]; workflow?: Workflow;
} {
  const errors: string[] = [];
  if (!auIsRecord(wf)) return { ok: false, errors: ["not-an-object"] };
  const id = typeof wf.id === "string" ? wf.id.trim() : "";
  if (!/^[a-z0-9][a-z0-9-]{1,63}$/.test(id)) errors.push("invalid-id");
  const name = typeof wf.name === "string" ? wf.name.trim() : "";
  if (!name || name.length > 200) errors.push("invalid-name");
  const version = typeof wf.version === "number" ? wf.version : 0;
  if (!Number.isInteger(version) || version < 1) errors.push("invalid-version");
  const rawSteps = Array.isArray(wf.steps) ? wf.steps : [];
  if (!rawSteps.length) errors.push("no-steps");
  if (rawSteps.length > AUTOMATION_LIMITS.maxStepsPerWorkflow) {
    errors.push("too-many-steps");
  }
  const steps: WorkflowStep[] = [];
  const ids = new Set<string>();
  for (const raw of rawSteps) {
    if (!auIsRecord(raw)) { errors.push("step-not-object"); continue; }
    const stepId = typeof raw.id === "string" ? raw.id.trim() : "";
    if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(stepId)) {
      errors.push(`invalid-step-id:${stepId}`);
      continue;
    }
    if (ids.has(stepId)) { errors.push(`duplicate-step:${stepId}`); continue; }
    ids.add(stepId);
    const action = typeof raw.action === "string" ? raw.action : "";
    const def = actionDef(action);
    if (!def) { errors.push(`unknown-action:${action}`); continue; }
    const retries = typeof raw.retries === "number" ? raw.retries : 0;
    if (!Number.isInteger(retries) || retries < 0
      || retries > AUTOMATION_LIMITS.maxRetries) {
      errors.push(`invalid-retries:${stepId}`);
    }
    if (retries > 0 && !def.idempotent) {
      errors.push(`retry-non-idempotent:${stepId}:${action}`);
    }
    const timeoutMs = typeof raw.timeoutMs === "number"
      ? raw.timeoutMs : undefined;
    if (timeoutMs !== undefined && (timeoutMs < 1
      || timeoutMs > AUTOMATION_LIMITS.maxStepTimeoutMs)) {
      errors.push(`invalid-timeout:${stepId}`);
    }
    const dependsOn = Array.isArray(raw.dependsOn)
      ? raw.dependsOn.filter((d): d is string => typeof d === "string")
      : undefined;
    let condition: StepCondition | undefined;
    if (auIsRecord(raw.condition)) {
      const ops = ["eq", "ne", "gt", "gte", "lt", "lte", "in",
        "exists", "truthy"];
      if (typeof raw.condition.ref === "string"
        && ops.includes(String(raw.condition.op))) {
        condition = {
          ref: raw.condition.ref,
          op: raw.condition.op as StepCondition["op"],
          value: raw.condition.value,
        };
      } else errors.push(`invalid-condition:${stepId}`);
    }
    steps.push({
      id: stepId, action,
      input: auIsRecord(raw.input) ? raw.input : undefined,
      dependsOn, condition, timeoutMs,
      retries: retries || undefined,
      continueOnError: raw.continueOnError === true || undefined,
      requiresApproval: raw.requiresApproval === true || undefined,
      approverRoles: Array.isArray(raw.approverRoles)
        ? raw.approverRoles.filter((r): r is IdentityRole =>
          typeof r === "string") : undefined,
    });
  }
  for (const step of steps) {
    for (const dep of step.dependsOn ?? []) {
      if (!ids.has(dep)) errors.push(`unknown-dependency:${step.id}:${dep}`);
      if (dep === step.id) errors.push(`self-dependency:${step.id}`);
    }
    const refs = JSON.stringify(step.input ?? {})
      .match(/"steps\.([a-z0-9-]+)/g) ?? [];
    for (const ref of refs) {
      const refId = ref.slice(7);
      if (!ids.has(refId)) errors.push(`unknown-input-ref:${step.id}:${refId}`);
    }
  }
  // Cycle detection (DFS).
  const byId = new Map(steps.map((s) => [s.id, s]));
  const state = new Map<string, number>();
  const visit = (sid: string): boolean => {
    const st = state.get(sid) ?? 0;
    if (st === 1) return true;
    if (st === 2) return false;
    state.set(sid, 1);
    for (const dep of byId.get(sid)?.dependsOn ?? []) {
      if (byId.has(dep) && visit(dep)) return true;
    }
    state.set(sid, 2);
    return false;
  };
  for (const step of steps) {
    if (visit(step.id)) { errors.push("dependency-cycle"); break; }
  }
  const triggerRaw = auIsRecord(wf.trigger) ? wf.trigger : {};
  const triggerType = ["manual", "schedule", "event"]
    .includes(String(triggerRaw.type))
    ? triggerRaw.type as WorkflowTrigger["type"] : "manual";
  const trigger: WorkflowTrigger = {
    type: triggerType,
    eventType: typeof triggerRaw.eventType === "string"
      ? triggerRaw.eventType.slice(0, 120) : undefined,
    intervalMinutes: typeof triggerRaw.intervalMinutes === "number"
      && triggerRaw.intervalMinutes >= 1
      ? Math.min(triggerRaw.intervalMinutes, 10080) : undefined,
    nextRunAt: typeof triggerRaw.nextRunAt === "string"
      ? triggerRaw.nextRunAt : undefined,
    actorRole: typeof triggerRaw.actorRole === "string"
      ? triggerRaw.actorRole as IdentityRole : undefined,
  };
  if (triggerType === "event" && !trigger.eventType) {
    errors.push("event-trigger-requires-eventType");
  }
  if (triggerType === "schedule" && !trigger.intervalMinutes) {
    errors.push("schedule-trigger-requires-intervalMinutes");
  }
  if (errors.length) return { ok: false, errors };
  return {
    ok: true, errors,
    workflow: {
      id, name, version,
      description: auClean(wf.description, 1000),
      steps, trigger,
      enabled: wf.enabled !== false,
      builtin: wf.builtin === true || undefined,
    },
  };
}

export function exportWorkflow(wf: Workflow): string {
  const body = JSON.stringify(wf);
  return JSON.stringify({
    kind: "safephone-workflow", version: 1,
    sha256: sha256Hex(body), workflow: wf,
  }, null, 2);
}

export function importWorkflow(text: string): Workflow {
  if (text.length > AUTOMATION_LIMITS.maxInputBytes) {
    throw new Error("workflow-too-large");
  }
  let parsed: unknown;
  try { parsed = JSON.parse(text); } catch {
    throw new Error("workflow-not-json");
  }
  let candidate: unknown = parsed;
  if (auIsRecord(parsed) && parsed.kind === "safephone-workflow") {
    const body = JSON.stringify(parsed.workflow);
    if (parsed.sha256 !== sha256Hex(body)) {
      throw new Error("workflow-integrity-mismatch");
    }
    candidate = parsed.workflow;
  }
  const verdict = validateWorkflow(candidate);
  if (!verdict.ok || !verdict.workflow) {
    throw new Error(`workflow-invalid:${verdict.errors.join(",")}`);
  }
  return { ...verdict.workflow, builtin: undefined };
}

/* ---------------- built-in playbooks A–E ---------------- */

export const BUILTIN_WORKFLOWS: Workflow[] = [
  {
    id: "playbook-suspicious-file", version: 1, builtin: true,
    name: "Playbook A — Suspicious File Investigation",
    description: "Hash, static analysis, intel correlation, event and report. The file is never executed.",
    trigger: { type: "manual" }, enabled: true,
    steps: [
      { id: "hash", action: "file.hash",
        input: { name: { $ref: "input.name" },
          dataBase64: { $ref: "input.dataBase64" },
          text: { $ref: "input.text" } } },
      { id: "analyze", action: "malware.analyze", dependsOn: ["hash"],
        input: { name: { $ref: "input.name" },
          dataBase64: { $ref: "input.dataBase64" },
          text: { $ref: "input.text" } } },
      { id: "intel", action: "intel.hash-lookup", dependsOn: ["hash"],
        input: { sha256: { $ref: "steps.hash.sha256" } } },
      { id: "event", action: "event.emit",
        dependsOn: ["analyze", "intel"],
        condition: { ref: "steps.analyze.classification",
          op: "ne", value: "CLEAN" },
        input: { type: "malware.suspicious-file", severity: "HIGH",
          assetId: { $ref: "input.name" },
          evidenceRef: { $ref: "steps.hash.sha256" } } },
      { id: "report", action: "report.generate",
        dependsOn: ["analyze", "intel"],
        input: { title: "Suspicious file investigation",
          data: { hash: { $ref: "steps.hash" },
            analysis: { $ref: "steps.analyze" },
            intel: { $ref: "steps.intel" } } } },
    ],
  },
  {
    id: "playbook-network-assessment", version: 1, builtin: true,
    name: "Playbook B — Network Security Assessment (offline)",
    description: "Authorization/allowlist check, then offline DNS/TLS configuration analysis. No target is contacted.",
    trigger: { type: "manual" }, enabled: true,
    steps: [
      { id: "authorize", action: "network.target-check",
        input: { target: { $ref: "input.target" } } },
      { id: "dns", action: "network.dns-analyze",
        dependsOn: ["authorize"],
        condition: { ref: "steps.authorize.allowed", op: "eq", value: true },
        input: { text: { $ref: "input.dnsText" },
          domain: { $ref: "input.domain" } } },
      { id: "tls", action: "network.tls-analyze",
        dependsOn: ["authorize"],
        condition: { ref: "steps.authorize.allowed", op: "eq", value: true },
        input: { pem: { $ref: "input.tlsPem" },
          hostname: { $ref: "input.hostname" } } },
      { id: "report", action: "report.generate",
        dependsOn: ["dns", "tls"],
        input: { title: "Network security assessment",
          data: { authorization: { $ref: "steps.authorize" },
            dns: { $ref: "steps.dns" }, tls: { $ref: "steps.tls" } } } },
    ],
  },
  {
    id: "playbook-dependency-risk", version: 1, builtin: true,
    name: "Playbook C — Dependency Risk Assessment",
    description: "Manifest inventory, SBOM summary and imported-intel matching.",
    trigger: { type: "manual" }, enabled: true,
    steps: [
      { id: "assess", action: "dependency.assess",
        input: { files: { $ref: "input.files" } } },
      { id: "event", action: "event.emit", dependsOn: ["assess"],
        condition: { ref: "steps.assess.matches", op: "gt", value: 0 },
        input: { type: "dependency.vulnerable", severity: "HIGH" } },
      { id: "report", action: "report.generate", dependsOn: ["assess"],
        input: { title: "Dependency risk assessment",
          data: { assessment: { $ref: "steps.assess" } } } },
    ],
  },
  {
    id: "playbook-cloud-audit", version: 1, builtin: true,
    name: "Playbook D — Cloud & Container Audit",
    description: "Offline configuration analysis with compliance mapping in findings.",
    trigger: { type: "manual" }, enabled: true,
    steps: [
      { id: "audit", action: "cloud.audit",
        input: { name: { $ref: "input.name" },
          text: { $ref: "input.text" } } },
      { id: "report", action: "report.generate", dependsOn: ["audit"],
        input: { title: "Cloud & container audit",
          data: { audit: { $ref: "steps.audit" } } } },
    ],
  },
  {
    id: "playbook-incident-investigation", version: 1, builtin: true,
    name: "Playbook E — Incident Investigation",
    description: "Opens a local incident, emits an event, notifies in-app and reports.",
    trigger: { type: "manual" }, enabled: true,
    steps: [
      { id: "incident", action: "soc.incident-create",
        input: { title: { $ref: "input.title" },
          severity: { $ref: "input.severity" },
          description: { $ref: "input.description" } } },
      { id: "event", action: "event.emit", dependsOn: ["incident"],
        input: { type: "incident.opened",
          severity: { $ref: "input.severity" },
          evidenceRef: { $ref: "steps.incident.incidentId" } } },
      { id: "notify", action: "notify.inapp", dependsOn: ["incident"],
        input: { title: { $ref: "input.title" },
          severity: { $ref: "input.severity" } } },
      { id: "report", action: "report.generate",
        dependsOn: ["incident", "event"],
        input: { title: "Incident investigation",
          data: { incident: { $ref: "steps.incident" } } } },
    ],
  },
];

/* ---------------- reference resolution & conditions ---------------- */

function auResolveRef(
  ref: string, input: unknown,
  outputs: Map<string, unknown>,
): unknown {
  const parts = ref.split(".");
  let cur: unknown;
  if (parts[0] === "input") cur = input;
  else if (parts[0] === "steps" && parts[1]) {
    cur = outputs.get(parts[1]);
    parts.splice(0, 2);
    for (const p of parts) {
      if (!auIsRecord(cur) && !Array.isArray(cur)) return undefined;
      cur = (cur as Record<string, unknown>)[p];
    }
    return cur;
  } else return undefined;
  for (const p of parts.slice(1)) {
    if (!auIsRecord(cur) && !Array.isArray(cur)) return undefined;
    cur = (cur as Record<string, unknown>)[p];
  }
  return cur;
}

function resolveValue(
  value: unknown, input: unknown, outputs: Map<string, unknown>,
): unknown {
  if (Array.isArray(value)) {
    return value.map((v) => resolveValue(v, input, outputs));
  }
  if (auIsRecord(value)) {
    if (typeof value.$ref === "string"
      && Object.keys(value).length === 1) {
      return auResolveRef(value.$ref, input, outputs);
    }
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      const resolved = resolveValue(v, input, outputs);
      if (resolved !== undefined) out[k] = resolved;
    }
    return out;
  }
  return value;
}

export function evaluateCondition(
  condition: StepCondition, input: unknown,
  outputs: Map<string, unknown>,
): boolean {
  const actual = auResolveRef(condition.ref, input, outputs);
  const expected = condition.value;
  // Unknown (missing/skipped step output) never satisfies a
  // condition — a conditional step must not run on absent evidence.
  if (actual === undefined) return false;
  switch (condition.op) {
    case "exists": return actual !== undefined && actual !== null;
    case "truthy": return Boolean(actual);
    case "eq": return actual === expected;
    case "ne": return actual !== expected;
    case "gt": return Number(actual) > Number(expected);
    case "gte": return Number(actual) >= Number(expected);
    case "lt": return Number(actual) < Number(expected);
    case "lte": return Number(actual) <= Number(expected);
    case "in": return Array.isArray(expected)
      && expected.includes(actual);
    default: return false;
  }
}

function boundedOutput(value: unknown): unknown {
  let text: string;
  try { text = JSON.stringify(value) ?? "null"; } catch {
    return { truncated: true, note: "output not serializable" };
  }
  if (text.length > AUTOMATION_LIMITS.maxOutputChars) {
    return { truncated: true,
      preview: redact(text.slice(0, 2000)),
      originalChars: text.length };
  }
  // Redact secret-shaped strings anywhere in persisted output.
  // Phase 58: delegate to the shared redactor (typed-declaration
  // and Bearer forms included) without its evidence length cap.
  const scrubText = (v: string): string =>
    redact(v, Number.MAX_SAFE_INTEGER);
  const scrub = (v: unknown): unknown => {
    if (typeof v === "string") return scrubText(v);
    if (Array.isArray(v)) return v.map(scrub);
    if (auIsRecord(v)) {
      return Object.fromEntries(
        Object.entries(v).map(([k, val]) => [k, scrub(val)]));
    }
    return v;
  };
  return scrub(JSON.parse(text) as unknown);
}

/* ---------------- store & engine ---------------- */

interface RunControl {
  cancelled: boolean;
  input: unknown;
  workflow: Workflow;
  queueItemId?: string;
}

export class AutomationStore {
  workflows: Workflow[] = BUILTIN_WORKFLOWS.map((w) =>
    JSON.parse(JSON.stringify(w)) as Workflow);
  runs: WorkflowRun[] = [];
  approvals: Approval[] = [];
  events: AutomationEvent[] = [];
  queue: QueueItem[] = [];
  notifications: AutomationNotification[] = [];
  audit: AuditEntry[] = [];
  policyLog: PolicyDecisionRecord[] = [];
  private counters: Record<string, number> = {};
  private controls = new Map<string, RunControl>();
  private queueInputs = new Map<string, unknown>();
  private queueActors = new Map<string, AutomationActor>();

  private ctx: AutomationContext;
  constructor(ctx: AutomationContext = {}) { this.ctx = ctx; }

  private nowMs(): number { return this.ctx.now?.() ?? Date.now(); }
  private nowIso(): string { return new Date(this.nowMs()).toISOString(); }
  private nextId(prefix: string): string {
    this.counters[prefix] = (this.counters[prefix] ?? 0) + 1;
    return `${prefix}-${this.counters[prefix]}`;
  }

  workflow(id: string): Workflow | null {
    return this.workflows.find((w) => w.id === id) ?? null;
  }
  run(id: string): WorkflowRun | null {
    return this.runs.find((r) => r.id === id) ?? null;
  }

  private logAudit(actor: string, action: string, detail: string): void {
    const prevHash = this.audit.at(-1)?.hash ?? "genesis";
    const entry: AuditEntry = {
      seq: (this.audit.at(-1)?.seq ?? 0) + 1,
      at: this.nowIso(), actor: auClean(actor, 120), action,
      detail: auClean(detail, 500), prevHash, hash: "",
    };
    entry.hash = sha256Hex(prevHash + JSON.stringify({
      seq: entry.seq, at: entry.at, actor: entry.actor,
      action: entry.action, detail: entry.detail,
    }));
    this.audit.push(entry);
    if (this.audit.length > AUTOMATION_LIMITS.maxAudit) {
      this.audit.splice(0, this.audit.length - AUTOMATION_LIMITS.maxAudit);
    }
  }

  verifyAudit(): { ok: boolean; brokenAt?: number } {
    let prev = this.audit[0]?.prevHash ?? "genesis";
    for (const entry of this.audit) {
      if (entry.prevHash !== prev) return { ok: false, brokenAt: entry.seq };
      const hash = sha256Hex(entry.prevHash + JSON.stringify({
        seq: entry.seq, at: entry.at, actor: entry.actor,
        action: entry.action, detail: entry.detail,
      }));
      if (hash !== entry.hash) return { ok: false, brokenAt: entry.seq };
      prev = entry.hash;
    }
    return { ok: true };
  }

  private logPolicy(
    actor: AutomationActor, subject: string,
    decision: "allow" | "deny", reason: string,
  ): void {
    this.policyLog.push({
      at: this.nowIso(), actor: actor.id, role: actor.role,
      subject, decision, reason: auClean(reason, 300),
    });
    if (this.policyLog.length > AUTOMATION_LIMITS.maxPolicyLog) {
      this.policyLog.splice(0,
        this.policyLog.length - AUTOMATION_LIMITS.maxPolicyLog);
    }
  }

  /* ---------- workflow registry (internal API) ---------- */

  registerWorkflow(actor: AutomationActor, raw: unknown): Workflow {
    if (!identityRoleCan(actor.role, "config.manage")
      && actor.role !== "analyst" && actor.role !== "investigator") {
      this.logPolicy(actor, "workflow.register", "deny",
        `role ${actor.role} cannot register workflows`);
      throw new Error("permission-denied: cannot register workflows");
    }
    const verdict = validateWorkflow(raw);
    if (!verdict.ok || !verdict.workflow) {
      throw new Error(`workflow-invalid:${verdict.errors.join(",")}`);
    }
    const wf = verdict.workflow;
    const existing = this.workflow(wf.id);
    if (existing?.builtin) {
      throw new Error("builtin-workflow-immutable");
    }
    if (!existing
      && this.workflows.length >= AUTOMATION_LIMITS.maxWorkflows) {
      throw new Error("workflow-limit");
    }
    if (existing && wf.version <= existing.version) {
      throw new Error("workflow-version-must-increase");
    }
    if (existing) {
      this.workflows[this.workflows.indexOf(existing)] = wf;
    } else this.workflows.push(wf);
    this.logPolicy(actor, `workflow.register:${wf.id}`, "allow",
      `version ${wf.version}`);
    this.logAudit(actor.id, "workflow-registered",
      `${wf.id} v${wf.version} (${wf.steps.length} steps)`);
    return wf;
  }

  /* ---------- event bus ---------- */

  ingestEvent(
    actor: AutomationActor,
    input: {
      type: string; source?: string; assetId?: string;
      severity?: Severity; evidenceRef?: string;
      correlationId?: string; context?: Record<string, string>;
      timestamp?: string;
    },
  ): { event: AutomationEvent; duplicate: boolean; triggered: string[] } {
    const type = auClean(input.type, 120);
    if (!type) throw new Error("event-type-required");
    const severity = asSeverity(input.severity, "INFO");
    const source = auClean(input.source ?? "automation", 80);
    const assetId = auClean(input.assetId ?? "", 200) || undefined;
    const evidenceRef = auClean(input.evidenceRef ?? "", 300) || undefined;
    const fingerprint = sha256Hex(JSON.stringify({
      type, source, assetId, evidenceRef, severity,
    }));
    const existing = this.events.find((e) => e.fingerprint === fingerprint);
    if (existing) {
      existing.occurrences++;
      existing.timestamp = this.nowIso();
      return { event: existing, duplicate: true, triggered: [] };
    }
    const event: AutomationEvent = {
      id: this.nextId("EVT"), type, source, assetId, severity,
      timestamp: input.timestamp ?? this.nowIso(),
      evidenceRef,
      correlationId: auClean(input.correlationId ?? "", 120)
        || this.nextId("COR"),
      context: Object.fromEntries(Object.entries(input.context ?? {})
        .slice(0, 20).map(([k, v]) => [k.slice(0, 60), auClean(v, 300)])),
      status: "new", fingerprint, occurrences: 1,
    };
    this.events.push(event);
    if (this.events.length > AUTOMATION_LIMITS.maxEvents) {
      this.events.splice(0, this.events.length - AUTOMATION_LIMITS.maxEvents);
    }
    this.logAudit(actor.id, "event-ingested",
      `${event.id} ${type} ${severity}`);
    const triggered: string[] = [];
    for (const wf of this.workflows) {
      if (wf.enabled && wf.trigger.type === "event"
        && wf.trigger.eventType === type) {
        const item = this.enqueue(
          { id: "event-trigger", role: wf.trigger.actorRole ?? "analyst" },
          wf.id, { eventId: event.id, eventType: type },
          { priority: 5 });
        triggered.push(item.id);
      }
    }
    return { event, duplicate: false, triggered };
  }

  eventsByCorrelation(correlationId: string): AutomationEvent[] {
    return this.events.filter((e) => e.correlationId === correlationId);
  }

  /* ---------- queue ---------- */

  enqueue(
    actor: AutomationActor, workflowId: string, input: unknown,
    opts: { priority?: number; idempotencyKey?: string;
      maxAttempts?: number } = {},
  ): QueueItem {
    const wf = this.workflow(workflowId);
    if (!wf) throw new Error(`unknown-workflow:${workflowId}`);
    if (!wf.enabled) throw new Error("workflow-disabled");
    const key = opts.idempotencyKey
      ?? `${workflowId}:${sha256Hex(JSON.stringify(input ?? null)
        + this.nowMs() + automationNonce()).slice(0, 16)}`;
    const existing = this.queue.find((q) => q.idempotencyKey === key
      && q.status !== "cancelled");
    if (existing) {
      if (existing.workflowId !== workflowId) {
        throw new Error("idempotency-key-conflict");
      }
      return existing;
    }
    if (this.queue.filter((q) => q.status === "queued").length
      >= AUTOMATION_LIMITS.maxQueue) throw new Error("queue-full");
    const item: QueueItem = {
      id: this.nextId("QUE"), workflowId,
      priority: Math.max(0, Math.min(10, opts.priority ?? 5)),
      enqueuedAt: this.nowIso(), status: "queued", attempts: 0,
      maxAttempts: Math.max(1, Math.min(5, opts.maxAttempts ?? 1)),
      idempotencyKey: key,
    };
    this.queue.push(item);
    this.queueInputs.set(item.id, input);
    this.queueActors.set(item.id, actor);
    this.logAudit(actor.id, "workflow-queued",
      `${item.id} ${workflowId} priority ${item.priority}`);
    return item;
  }

  cancelQueueItem(actor: AutomationActor, itemId: string): QueueItem {
    const item = this.queue.find((q) => q.id === itemId);
    if (!item) throw new Error("unknown-queue-item");
    if (item.status === "queued") {
      item.status = "cancelled";
      this.queueInputs.delete(itemId);
      this.logAudit(actor.id, "queue-cancelled", itemId);
    } else if (item.status === "running" && item.runId) {
      this.cancelRun(actor, item.runId);
    }
    return item;
  }

  async processQueue(concurrency = 2): Promise<QueueItem[]> {
    const limit = Math.max(1,
      Math.min(AUTOMATION_LIMITS.maxConcurrency, concurrency));
    const done: QueueItem[] = [];
    const pending = () => this.queue
      .filter((q) => q.status === "queued")
      .sort((a, b) => b.priority - a.priority
        || a.enqueuedAt.localeCompare(b.enqueuedAt));
    const workers: Array<Promise<void>> = [];
    const work = async (): Promise<void> => {
      for (;;) {
        const item = pending()[0];
        if (!item) return;
        item.status = "running";
        item.attempts++;
        const actor = this.queueActors.get(item.id)
          ?? { id: "queue", role: "analyst" as IdentityRole };
        const input = this.queueInputs.get(item.id);
        try {
          const run = await this.runWorkflow(actor, item.workflowId,
            input, { idempotencyKey:
              `${item.idempotencyKey}:attempt${item.attempts}`,
              trigger: "queue" });
          item.runId = run.id;
          if (run.status === "completed" || run.status === "partial"
            || run.status === "waiting-approval") {
            item.status = "completed";
            this.queueInputs.delete(item.id);
          } else if (item.attempts < item.maxAttempts
            && this.workflowIsIdempotent(item.workflowId)) {
            item.status = "queued";
            item.error = run.error ?? run.status;
          } else {
            item.status = "dead-letter";
            item.error = run.error ?? `run ${run.status}`;
            this.queueInputs.delete(item.id);
            this.logAudit(actor.id, "queue-dead-letter",
              `${item.id} ${item.workflowId}: ${item.error}`);
          }
        } catch (err) {
          item.error = err instanceof Error ? err.message : "error";
          if (item.attempts < item.maxAttempts
            && this.workflowIsIdempotent(item.workflowId)) {
            item.status = "queued";
          } else {
            item.status = "dead-letter";
            this.queueInputs.delete(item.id);
          }
        }
        done.push(item);
      }
    };
    for (let i = 0; i < limit; i++) workers.push(work());
    await Promise.all(workers);
    return done;
  }

  workflowIsIdempotent(workflowId: string): boolean {
    const wf = this.workflow(workflowId);
    return Boolean(wf) && wf!.steps.every(
      (s) => actionDef(s.action)?.idempotent);
  }

  /* ---------- execution ---------- */

  async runWorkflow(
    actor: AutomationActor, workflowId: string, input: unknown,
    opts: { idempotencyKey?: string; trigger?: string;
      concurrency?: number } = {},
  ): Promise<WorkflowRun> {
    const wf = this.workflow(workflowId);
    if (!wf) throw new Error(`unknown-workflow:${workflowId}`);
    if (!wf.enabled) throw new Error("workflow-disabled");
    const inputText = JSON.stringify(input ?? null);
    if (inputText.length > AUTOMATION_LIMITS.maxInputBytes) {
      throw new Error("input-too-large");
    }
    const key = opts.idempotencyKey
      ?? `${workflowId}:${sha256Hex(inputText).slice(0, 24)}`;
    const existing = this.runs.find((r) => r.idempotencyKey === key);
    if (existing) {
      if (existing.workflowId !== workflowId) {
        throw new Error("idempotency-key-conflict");
      }
      return existing;
    }
    const run: WorkflowRun = {
      id: this.nextId("RUN"), workflowId, workflowVersion: wf.version,
      status: "running", idempotencyKey: key, actor,
      trigger: opts.trigger ?? "manual",
      correlationId: this.nextId("COR"),
      startedAt: this.nowIso(),
      steps: wf.steps.map((s) => ({
        stepId: s.id, action: s.action, status: "pending" as StepStatus,
        attempts: 0,
      })),
    };
    this.runs.push(run);
    if (this.runs.length > AUTOMATION_LIMITS.maxRuns) {
      this.runs.splice(0, this.runs.length - AUTOMATION_LIMITS.maxRuns);
    }
    this.controls.set(run.id, { cancelled: false, input, workflow: wf });
    this.logAudit(actor.id, "workflow-started",
      `${run.id} ${workflowId} v${wf.version} via ${run.trigger}`);
    await this.executeRun(run, opts.concurrency ?? 4);
    return run;
  }

  cancelRun(actor: AutomationActor, runId: string): WorkflowRun {
    const run = this.run(runId);
    if (!run) throw new Error("unknown-run");
    const control = this.controls.get(runId);
    if (control) control.cancelled = true;
    if (run.status === "waiting-approval") {
      run.status = "cancelled";
      run.finishedAt = this.nowIso();
      for (const s of run.steps) {
        if (s.status === "pending" || s.status === "waiting-approval") {
          s.status = "cancelled";
        }
      }
      for (const a of this.approvals) {
        if (a.runId === runId && a.status === "pending") {
          a.status = "rejected";
          a.reason = "run cancelled";
          a.decidedBy = actor.id;
          a.decidedAt = this.nowIso();
        }
      }
    }
    this.logAudit(actor.id, "workflow-cancel-requested", runId);
    return run;
  }

  async decideApproval(
    actor: AutomationActor, approvalId: string,
    decision: "approved" | "rejected", reason = "",
  ): Promise<WorkflowRun> {
    const approval = this.approvals.find((a) => a.id === approvalId);
    if (!approval) throw new Error("unknown-approval");
    if (approval.status !== "pending") {
      throw new Error("approval-already-decided");
    }
    if (!approval.approverRoles.includes(actor.role)) {
      this.logPolicy(actor, `approval:${approvalId}`, "deny",
        `role ${actor.role} is not an approver`);
      throw new Error(
        `permission-denied: role ${actor.role} cannot approve`);
    }
    const run = this.run(approval.runId);
    if (!run) throw new Error("unknown-run");
    approval.status = decision;
    approval.decidedBy = actor.id;
    approval.decidedAt = this.nowIso();
    approval.reason = auClean(reason, 300) || undefined;
    this.logPolicy(actor, `approval:${approvalId}`, "allow",
      `${decision} for run ${run.id} step ${approval.stepId}`);
    this.logAudit(actor.id, `approval-${decision}`,
      `${approvalId} run ${run.id} step ${approval.stepId}`);
    const stepRun = run.steps.find((s) => s.stepId === approval.stepId);
    if (decision === "rejected") {
      if (stepRun) {
        stepRun.status = "failed";
        stepRun.error = "approval-rejected";
        stepRun.finishedAt = this.nowIso();
      }
      run.status = "failed";
      run.error = "approval-rejected";
      run.finishedAt = this.nowIso();
      for (const s of run.steps) {
        if (s.status === "pending") s.status = "skipped";
      }
      this.controls.delete(run.id);
      return run;
    }
    if (stepRun) {
      stepRun.status = "completed";
      stepRun.finishedAt = this.nowIso();
      stepRun.output = { approved: true, decidedBy: actor.id,
        approvalId };
    }
    const control = this.controls.get(run.id);
    if (!control) {
      run.status = "interrupted";
      run.error = "run input no longer in memory; cannot resume";
      run.finishedAt = this.nowIso();
      return run;
    }
    run.status = "running";
    await this.executeRun(run, 4);
    return run;
  }

  private async executeRun(
    run: WorkflowRun, concurrency: number,
  ): Promise<void> {
    const control = this.controls.get(run.id);
    if (!control) return;
    const wf = control.workflow;
    const outputs = new Map<string, unknown>();
    for (const s of run.steps) {
      if (s.status === "completed") outputs.set(s.stepId, s.output);
    }
    const stepById = new Map(wf.steps.map((s) => [s.id, s]));
    const limit = Math.max(1,
      Math.min(AUTOMATION_LIMITS.maxConcurrency, concurrency));
    let active = 0;
    const waiters: Array<() => void> = [];
    const acquire = async (): Promise<void> => {
      if (active < limit) { active++; return; }
      await new Promise<void>((resolve) => waiters.push(resolve));
      active++;
    };
    const release = (): void => {
      active--;
      waiters.shift()?.();
    };
    const inFlight = new Map<string, Promise<void>>();

    const runStep = async (step: WorkflowStep): Promise<void> => {
      const stepRun = run.steps.find((s) => s.stepId === step.id)!;
      if (stepRun.status === "completed"
        || stepRun.status === "skipped") return;
      // Wait for dependencies.
      for (const dep of step.dependsOn ?? []) {
        const depPromise = inFlight.get(dep);
        if (depPromise) await depPromise;
      }
      const depFailed = (step.dependsOn ?? []).some((dep) => {
        const d = run.steps.find((s) => s.stepId === dep);
        return d && (d.status === "failed" || d.status === "cancelled");
      });
      if (control.cancelled) {
        stepRun.status = "cancelled";
        return;
      }
      if (depFailed && !step.continueOnError) {
        stepRun.status = "skipped";
        stepRun.skipReason = "dependency-failed";
        return;
      }
      if (step.condition
        && !evaluateCondition(step.condition, control.input, outputs)) {
        stepRun.status = "skipped";
        stepRun.skipReason = "condition-false";
        return;
      }
      const def = actionDef(step.action)!;
      if (!actorCanRunAction(run.actor, def)) {
        stepRun.status = "failed";
        stepRun.error =
          `permission-denied: role ${run.actor.role} cannot run ${step.action}`;
        stepRun.finishedAt = this.nowIso();
        this.logPolicy(run.actor, `action:${step.action}`, "deny",
          stepRun.error);
        return;
      }
      if (step.action === "approval.gate" || step.requiresApproval) {
        const already = this.approvals.find((a) =>
          a.runId === run.id && a.stepId === step.id
          && a.status === "approved");
        if (!already) {
          const input = resolveValue(step.input ?? {},
            control.input, outputs) as Record<string, unknown>;
          const approval: Approval = {
            id: this.nextId("APR"), runId: run.id, stepId: step.id,
            message: auClean(input.message
              ?? `Approval required for step ${step.id}`, 500),
            approverRoles: step.approverRoles?.length
              ? step.approverRoles : ["administrator"],
            requestedAt: this.nowIso(), requestedBy: run.actor.id,
            status: "pending",
          };
          this.approvals.push(approval);
          if (this.approvals.length > AUTOMATION_LIMITS.maxApprovals) {
            this.approvals.splice(0,
              this.approvals.length - AUTOMATION_LIMITS.maxApprovals);
          }
          stepRun.status = "waiting-approval";
          run.status = "waiting-approval";
          this.logAudit(run.actor.id, "approval-requested",
            `${approval.id} run ${run.id} step ${step.id}`);
          return;
        }
        if (step.action === "approval.gate") {
          stepRun.status = "completed";
          stepRun.output = { approved: true,
            decidedBy: already.decidedBy, approvalId: already.id };
          outputs.set(step.id, stepRun.output);
          return;
        }
      }
      await acquire();
      try {
        const input = resolveValue(step.input ?? {},
          control.input, outputs) as Record<string, unknown>;
        const maxAttempts = 1 + (step.retries ?? 0);
        stepRun.status = "running";
        stepRun.startedAt = this.nowIso();
        let lastError = "";
        for (let attempt = 1; attempt <= maxAttempts; attempt++) {
          if (control.cancelled) {
            stepRun.status = "cancelled";
            return;
          }
          stepRun.attempts = attempt;
          try {
            const output = await this.withTimeout(
              this.executeAction(step.action, input, run, attempt),
              step.timeoutMs ?? AUTOMATION_LIMITS.defaultStepTimeoutMs,
              step.id);
            stepRun.output = boundedOutput(output);
            outputs.set(step.id, stepRun.output);
            stepRun.status = "completed";
            stepRun.finishedAt = this.nowIso();
            this.logAudit(run.actor.id, "step-completed",
              `${run.id}/${step.id} ${step.action} attempt ${attempt}`);
            return;
          } catch (err) {
            lastError = err instanceof Error ? err.message : "error";
            if (attempt < maxAttempts) {
              const backoff = Math.min(2000, 100 * 2 ** (attempt - 1));
              await (this.ctx.sleep?.(backoff)
                ?? new Promise((r) => setTimeout(r, backoff)));
            }
          }
        }
        stepRun.status = "failed";
        stepRun.error = auClean(lastError, 500);
        stepRun.finishedAt = this.nowIso();
        this.logAudit(run.actor.id, "step-failed",
          `${run.id}/${step.id} ${step.action}: ${stepRun.error}`);
      } finally {
        release();
      }
    };

    for (const step of wf.steps) {
      const p = runStep(step);
      inFlight.set(step.id, p);
    }
    await Promise.all([...inFlight.values()]);

    if (run.status === "waiting-approval"
      && run.steps.some((s) => s.status === "waiting-approval")) {
      return; // paused; decideApproval resumes
    }
    const failed = run.steps.filter((s) => s.status === "failed");
    const completed = run.steps.filter((s) => s.status === "completed");
    if (control.cancelled) {
      run.status = "cancelled";
      for (const s of run.steps) {
        if (s.status === "pending" || s.status === "running") {
          s.status = "cancelled";
        }
      }
    } else if (failed.length && completed.length) {
      run.status = "partial";
      run.error = `${failed.length} step(s) failed: `
        + failed.map((s) => s.stepId).join(", ");
    } else if (failed.length) {
      run.status = "failed";
      run.error = `${failed.length} step(s) failed: `
        + failed.map((s) => s.stepId).join(", ");
    } else {
      run.status = "completed";
    }
    run.finishedAt = this.nowIso();
    this.controls.delete(run.id);
    this.logAudit(run.actor.id, "workflow-finished",
      `${run.id} ${run.workflowId} -> ${run.status}`);
    // Emit a real completion event for chaining.
    this.ingestEvent(run.actor, {
      type: `workflow.${run.status}`, source: "orchestration",
      severity: run.status === "failed" ? "HIGH"
        : run.status === "partial" ? "MEDIUM" : "INFO",
      evidenceRef: run.id, correlationId: run.correlationId,
      context: { workflowId: run.workflowId },
    });
  }

  private async withTimeout<T>(
    promise: Promise<T>, timeoutMs: number, stepId: string,
  ): Promise<T> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(
        () => reject(new Error(`step-timeout:${stepId}:${timeoutMs}ms`)),
        timeoutMs);
    });
    try {
      return await Promise.race([promise, timeout]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  /* ---------- action implementations (real engines) ---------- */

  private async executeAction(
    action: string, input: Record<string, unknown>,
    run: WorkflowRun, attempt: number,
  ): Promise<unknown> {
    const ctx = this.ctx;
    switch (action) {
      case "file.hash": {
        const data = decodeInputBytes(input);
        return { name: auClean(input.name ?? "file", 200),
          size: data.length, sha256: sha256Bytes(data),
          sha512: sha512Bytes(data) };
      }
      case "malware.analyze": {
        const data = decodeInputBytes(input);
        const analysis = await analyzeMalwareFile(
          auClean(input.name ?? "file", 200) || "file", data,
          { intelStore: ctx.intelStore ?? null });
        return {
          classification: analysis.classification.classification,
          score: analysis.classification.score,
          reasons: analysis.classification.reasons,
          format: analysis.format.format, size: analysis.size,
          sha256: analysis.sha256,
          intelStatus: analysis.intel.status,
          findingCount: analysis.findings.length,
          findings: analysis.findings.slice(0, 200).map((f) => ({
            id: f.id, severity: f.severity,
            evidence: auClean(f.evidence, 300),
          })),
          result: malFindingsToResult(analysis),
        };
      }
      case "intel.hash-lookup": {
        const hash = auClean(input.sha256 ?? "", 128).toLowerCase();
        if (!/^[a-f0-9]{64}$/.test(hash)) {
          throw new Error("invalid-sha256");
        }
        if (!ctx.intelStore || ctx.intelStore.size === 0) {
          return { status: "no-intel-imported", sha256: hash,
            note: "no dataset imported; unknown is not clean" };
        }
        const hit = ctx.intelStore.lookupHash(hash);
        return hit
          ? { status: "matched", sha256: hash,
              source: auClean(hit.source ?? "", 200),
              confidence: hit.confidence }
          : { status: "unknown-hash", sha256: hash,
              note: "not in imported intel; unknown is not clean" };
      }
      case "network.target-check": {
        const target = auClean(input.target ?? "", 500);
        if (!target) throw new Error("target-required");
        const safety = checkTargetSafety(target);
        const reasons = [...safety.reasons];
        let authorized = false;
        if (ctx.networkStore) {
          const host = target.replace(/^https?:\/\//i, "")
            .split("/")[0].split(":")[0].toLowerCase();
          authorized = ctx.networkStore.authorizations.some((a) =>
            a.target.toLowerCase() === host
            && (!a.expiresAt || a.expiresAt > this.nowIso()))
            || ctx.networkStore.assets.some((a) => a.host === host);
          if (!authorized) {
            reasons.push(
              "target is not in the authorized asset/allowlist records");
          }
        } else {
          reasons.push(
            "no network asset store configured; authorization not verified");
        }
        return { target, safe: safety.allowed, authorized,
          allowed: safety.allowed && authorized, reasons };
      }
      case "network.dns-analyze": {
        const text = typeof input.text === "string" ? input.text : "";
        if (!text.trim()) {
          return { findingCount: 0, findings: [],
            note: "no DNS records supplied; NOT_ASSESSED" };
        }
        const parsed = parseDnsRecords(text);
        const { findings, details } = analyzeDnsZone(
          parsed.records, auClean(input.domain ?? "", 255));
        return { findingCount: findings.length,
          malformed: parsed.malformed, details,
          findings: findings.map((f) => ({ id: f.id,
            severity: f.severity, evidence: auClean(f.evidence, 300) })),
          result: netFindingsToResult("automation-dns",
            auClean(input.domain ?? "dns", 255) || "dns", findings) };
      }
      case "network.tls-analyze": {
        const pem = typeof input.pem === "string" ? input.pem : "";
        if (!pem.trim()) {
          return { findingCount: 0, findings: [],
            note: "no certificate supplied; NOT_ASSESSED" };
        }
        const { findings, details } = analyzeTlsCertificates(
          pem, auClean(input.hostname ?? "", 255));
        return { findingCount: findings.length, details,
          findings: findings.map((f) => ({ id: f.id,
            severity: f.severity, evidence: auClean(f.evidence, 300) })),
          result: netFindingsToResult("automation-tls",
            auClean(input.hostname ?? "tls", 255) || "tls", findings) };
      }
      case "dependency.assess": {
        const files = Array.isArray(input.files) ? input.files
          .filter(auIsRecord)
          .map((f) => ({ name: auClean(f.name ?? "manifest", 200),
            text: typeof f.text === "string" ? f.text : "" }))
          .slice(0, 100) : [];
        if (!files.length) throw new Error("files-required");
        const analysis = analyzeSupplyChain(files, ctx.intelStore ?? null);
        const sbom = generateSupplySbom(
          analysis.inventory.components, analysis.matches);
        return {
          components: analysis.inventory.components.length,
          matches: analysis.matches.length,
          findingCount: analysis.result.findings.length,
          findings: findingSummaries(analysis.result),
          sbomComponents: Array.isArray(sbom.cyclonedx.components)
            ? sbom.cyclonedx.components.length
            : analysis.inventory.components.length,
          result: analysis.result,
        };
      }
      case "cloud.audit": {
        const text = typeof input.text === "string" ? input.text : "";
        if (!text.trim()) throw new Error("text-required");
        const assessment = analyzeCloudText(
          auClean(input.name ?? "configuration", 200) || "configuration",
          text, ctx.intelStore ?? undefined);
        return { format: assessment.format,
          findingCount: assessment.findings.length,
          riskCounts: assessment.riskCounts,
          notAssessed: assessment.notAssessed,
          findings: assessment.findings.slice(0, 200).map((f) => ({
            id: f.id, severity: f.severity,
            evidence: auClean(f.evidence, 300) })) };
      }
      case "api.analyze": {
        const spec = typeof input.spec === "string" ? input.spec : "";
        if (!spec.trim()) throw new Error("spec-required");
        const inventory = parseApiSpec(spec);
        const result = analyzeApiSpec(inventory);
        return { endpoints: inventory.endpoints.length,
          findingCount: result.findings.length,
          findings: findingSummaries(result), result };
      }
      case "source.scan": {
        const code = typeof input.code === "string" ? input.code : "";
        if (!code.trim()) throw new Error("code-required");
        const filename = auClean(input.filename ?? "pasted-code", 200);
        const language = (typeof input.language === "string"
          && input.language
          ? input.language
          : detectLanguage(code, filename)) as SourceLanguage;
        const result = analyzeSource(code, language, filename);
        return { language, findingCount: result.findings.length,
          findings: findingSummaries(result), result };
      }
      case "risk.ingest": {
        if (!ctx.riskStore) throw new Error("risk-store-unavailable");
        if (!auIsRecord(input.result)) throw new Error("result-required");
        const role = run.actor.role === "administrator"
          ? "admin" as const : "analyst" as const;
        const res = ctx.riskStore.ingest(role, input.result,
          { sourceLabel: `automation:${run.id}` });
        return { added: res.added, duplicates: res.duplicates,
          rejected: res.rejected };
      }
      case "soc.emit": {
        if (!ctx.socStore) throw new Error("soc-store-unavailable");
        if (!auIsRecord(input.result)) throw new Error("result-required");
        const role: SocRole = run.actor.role === "administrator"
          ? "administrator" : run.actor.role === "investigator"
            ? "investigator" : "analyst";
        const res = ctx.socStore.ingestFindings(role,
          [input.result as unknown as AnalysisResult],
          auClean(input.assetLabel ?? "", 200) || undefined);
        return { added: res.added, duplicates: res.duplicates,
          alertsCreated: res.alertsCreated };
      }
      case "soc.incident-create": {
        if (!ctx.socStore) throw new Error("soc-store-unavailable");
        const role: SocRole = run.actor.role === "administrator"
          ? "administrator" : run.actor.role === "investigator"
            ? "investigator" : "analyst";
        const incident = ctx.socStore.createIncident(role, {
          title: auClean(input.title ?? "", 200),
          description: auClean(input.description ?? "", 2000),
          severity: asSeverity(input.severity),
          investigator: run.actor.id,
        });
        return { incidentId: incident.id, status: incident.status,
          severity: incident.severity };
      }
      case "intel.risk-recalculate": {
        if (!ctx.secIntelStore) throw new Error("secintel-store-unavailable");
        const role: SiRole = run.actor.role === "administrator"
          ? "administrator" : "analyst";
        return ctx.secIntelStore.recalculate(role);
      }
      case "intel.correlate": {
        if (!ctx.secIntelStore) throw new Error("secintel-store-unavailable");
        const role: SiRole = run.actor.role === "administrator"
          ? "administrator" : "analyst";
        const correlations = ctx.secIntelStore.correlate(role);
        return { correlations: correlations.length,
          records: ctx.secIntelStore.records.length };
      }
      case "intel.threshold-alert": {
        if (!ctx.secIntelStore) throw new Error("secintel-store-unavailable");
        const role: SiRole = run.actor.role === "administrator"
          ? "administrator" : "analyst";
        const threshold = Number(input.threshold ?? 70);
        const created = ctx.secIntelStore.thresholdAlerts(role, threshold);
        return { created: created.length, threshold,
          alerts: created.map((a) => ({ id: a.id,
            recordId: a.recordId, score: a.score })) };
      }
      case "intel.case-create": {
        if (!ctx.secIntelStore) throw new Error("secintel-store-unavailable");
        const role: SiRole = run.actor.role === "administrator"
          ? "administrator" : "analyst";
        const recordIds = Array.isArray(input.recordIds)
          ? input.recordIds.map((v) => auClean(v, 100)) : [];
        const item = ctx.secIntelStore.createCase(
          role, auClean(input.title ?? "", 300), recordIds);
        return { caseId: item.id, records: item.recordIds.length,
          status: item.status };
      }
      case "lab.regression-run": {
        if (!ctx.labStore) throw new Error("lab-store-unavailable");
        const role: LabRole = run.actor.role === "administrator"
          ? "administrator" : "researcher";
        const inputs = (typeof input.inputs === "object"
          && input.inputs !== null ? input.inputs : {}) as
          Partial<Record<LabCategory, string>>;
        const outcomes = ctx.labStore.runRegression(
          role, auClean(input.workspaceId ?? "", 100), inputs);
        return { checked: outcomes.length, outcomes };
      }
      case "lab.revalidate": {
        if (!ctx.labStore) throw new Error("lab-store-unavailable");
        const role: LabRole = run.actor.role === "administrator"
          ? "administrator" : "researcher";
        const validation = ctx.labStore.validate(
          role, auClean(input.workspaceId ?? "", 100), {
            category: auClean(input.category ?? "headers", 64) as LabCategory,
            text: auClean(input.text ?? "", 200000),
            findingRef: auClean(input.findingRef ?? "", 128)
              || undefined,
          });
        return { status: validation.status,
          validationId: validation.id,
          findingCount: validation.findingCount };
      }
      case "lab.aggregate": {
        if (!ctx.labStore) throw new Error("lab-store-unavailable");
        const summary = ctx.labStore.summary();
        return { workspaces: summary.workspaces,
          executions: summary.executions,
          verifiedFindings: summary.verifiedFindings,
          regressions: summary.regressions,
          pendingApprovals: summary.pendingApprovals };
      }
      case "event.emit": {
        const { event, duplicate } = this.ingestEvent(run.actor, {
          type: auClean(input.type ?? "", 120),
          source: `workflow:${run.workflowId}`,
          severity: asSeverity(input.severity, "INFO"),
          assetId: auClean(input.assetId ?? "", 200) || undefined,
          evidenceRef: auClean(input.evidenceRef ?? "", 300) || undefined,
          correlationId: run.correlationId,
        });
        return { eventId: event.id, duplicate,
          occurrences: event.occurrences };
      }
      case "notify.inapp": {
        const notification: AutomationNotification = {
          id: this.nextId("NTF"), at: this.nowIso(),
          severity: asSeverity(input.severity, "INFO"),
          title: auClean(input.title ?? "Automation notification", 300),
          read: false, runId: run.id, delivery: "in-app",
        };
        this.notifications.push(notification);
        if (this.notifications.length
          > AUTOMATION_LIMITS.maxNotifications) {
          this.notifications.splice(0, this.notifications.length
            - AUTOMATION_LIMITS.maxNotifications);
        }
        return { notificationId: notification.id, delivery: "in-app" };
      }
      case "plugin.run": {
        const pluginId = auClean(input.pluginId ?? "", 200);
        if (!pluginId) throw new Error("pluginId-required");
        const info = ctx.pluginInfo?.(pluginId) ?? null;
        if (info) {
          if (info.signatureStatus === "invalid") {
            throw new Error("plugin-signature-invalid");
          }
          const allowed = ["read-input-text", "read-input-file",
            "report-findings", "storage-own", "log"];
          const excess = info.permissions.filter(
            (p) => !allowed.includes(p));
          if (excess.length) {
            throw new Error(
              `plugin-permission-not-allowed:${excess.join(",")}`);
          }
        }
        if (!ctx.pluginExecutor) {
          throw new Error("plugin-executor-unavailable");
        }
        const result = await ctx.pluginExecutor({
          pluginId, input: input.input, actor: run.actor,
        });
        return { pluginId, attempt, result: boundedOutput(result) };
      }
      case "report.generate": {
        const title = auClean(input.title ?? "Automation report", 200);
        const data = boundedOutput(input.data ?? {});
        const json = JSON.stringify(
          { title, generatedAt: this.nowIso(), runId: run.id, data },
          null, 2);
        const markdown = `# ${title}\n\nGenerated: ${this.nowIso()}\n`
          + `Run: ${run.id} (${run.workflowId} v${run.workflowVersion})\n\n`
          + "```json\n" + JSON.stringify(data, null, 2) + "\n```\n\n"
          + AUTOMATION_LIMITATIONS.map((l) => `- ${l}`).join("\n")
          + "\n";
        return { title, markdown: markdown.slice(0, 100_000),
          json: json.slice(0, 100_000) };
      }
      case "util.wait": {
        const ms = Math.max(0, Math.min(5000,
          Number(input.ms ?? 0) || 0));
        const control = this.controls.get(run.id);
        const stepMs = 25;
        let waited = 0;
        while (waited < ms) {
          if (control?.cancelled) throw new Error("cancelled");
          const slice = Math.min(stepMs, ms - waited);
          await (ctx.sleep?.(slice)
            ?? new Promise((r) => setTimeout(r, slice)));
          waited += slice;
        }
        return { waitedMs: ms };
      }
      case "approval.gate":
        // Handled by the executor before dispatch.
        return { approved: true };
      default:
        throw new Error(`unknown-action:${action}`);
    }
  }

  /* ---------- scheduling (app-open only) ---------- */

  evaluateSchedules(actor: AutomationActor): QueueItem[] {
    const now = this.nowMs();
    const queued: QueueItem[] = [];
    for (const wf of this.workflows) {
      if (!wf.enabled || wf.trigger.type !== "schedule"
        || !wf.trigger.intervalMinutes) continue;
      const next = wf.trigger.nextRunAt
        ? Date.parse(wf.trigger.nextRunAt) : 0;
      if (next <= now) {
        queued.push(this.enqueue(
          { id: "schedule", role: wf.trigger.actorRole ?? "analyst" },
          wf.id, {}, { priority: 5,
            idempotencyKey: `schedule:${wf.id}:${Math.floor(now / 60000)}` }));
        wf.trigger.nextRunAt = new Date(
          now + wf.trigger.intervalMinutes * 60000).toISOString();
        this.logAudit(actor.id, "schedule-queued",
          `${wf.id} next ${wf.trigger.nextRunAt}`);
      }
    }
    return queued;
  }

  /* ---------- dashboard / reports / persistence ---------- */

  summary(): {
    workflows: number; runs: number; activeRuns: number;
    queuedTasks: number; deadLetter: number;
    pendingApprovals: number; events: number;
    completedRuns: number; failedRuns: number; partialRuns: number;
    unreadNotifications: number;
    moduleHealth: Array<{ module: string; actions: number;
      lastStatus: string }>;
  } {
    const modules = new Map<string, { actions: number;
      lastStatus: string; lastAt: string }>();
    for (const def of ACTION_CATALOG) {
      const m = modules.get(def.module)
        ?? { actions: 0, lastStatus: "never-run", lastAt: "" };
      m.actions++;
      modules.set(def.module, m);
    }
    for (const run of this.runs) {
      for (const s of run.steps) {
        const def = actionDef(s.action);
        if (!def) continue;
        const m = modules.get(def.module)!;
        const at = s.finishedAt ?? run.startedAt;
        if (at >= m.lastAt && s.status !== "pending") {
          m.lastAt = at;
          m.lastStatus = s.status;
        }
      }
    }
    return {
      workflows: this.workflows.length,
      runs: this.runs.length,
      activeRuns: this.runs.filter((r) =>
        r.status === "running" || r.status === "waiting-approval").length,
      queuedTasks: this.queue.filter((q) => q.status === "queued").length,
      deadLetter: this.queue.filter((q) => q.status === "dead-letter").length,
      pendingApprovals: this.approvals.filter(
        (a) => a.status === "pending").length,
      events: this.events.length,
      completedRuns: this.runs.filter(
        (r) => r.status === "completed").length,
      failedRuns: this.runs.filter((r) => r.status === "failed").length,
      partialRuns: this.runs.filter((r) => r.status === "partial").length,
      unreadNotifications: this.notifications.filter((n) => !n.read).length,
      moduleHealth: [...modules.entries()].map(([module, m]) => ({
        module, actions: m.actions, lastStatus: m.lastStatus,
      })),
    };
  }

  serialize(): string {
    return JSON.stringify({
      version: 1,
      workflows: this.workflows.filter((w) => !w.builtin),
      runs: this.runs, approvals: this.approvals,
      events: this.events,
      queue: this.queue.filter((q) =>
        q.status !== "queued" && q.status !== "running"),
      notifications: this.notifications,
      audit: this.audit, policyLog: this.policyLog,
      counters: this.counters,
    });
  }

  static deserialize(
    text: string, ctx: AutomationContext = {},
  ): AutomationStore {
    const store = new AutomationStore(ctx);
    try {
      const parsed = JSON.parse(text) as Record<string, unknown>;
      const arr = <T,>(v: unknown, max: number): T[] =>
        Array.isArray(v) ? (v as T[]).slice(-max) : [];
      for (const raw of arr<unknown>(parsed.workflows,
        AUTOMATION_LIMITS.maxWorkflows)) {
        const verdict = validateWorkflow(raw);
        if (verdict.ok && verdict.workflow
          && !store.workflow(verdict.workflow.id)) {
          store.workflows.push(verdict.workflow);
        }
      }
      store.runs = arr<WorkflowRun>(parsed.runs, AUTOMATION_LIMITS.maxRuns)
        .filter((r) => auIsRecord(r) && typeof r.id === "string");
      // Recovery: inputs are memory-only, so anything that was
      // mid-flight when the app closed is honestly interrupted.
      for (const run of store.runs) {
        if (run.status === "running" || run.status === "queued"
          || run.status === "waiting-approval") {
          run.status = "interrupted";
          run.error = "interrupted: app closed before completion; "
            + "inputs are memory-only and were not persisted";
          run.finishedAt = run.finishedAt ?? new Date().toISOString();
          for (const s of run.steps ?? []) {
            if (s.status === "running" || s.status === "pending"
              || s.status === "waiting-approval") {
              s.status = "cancelled";
              s.skipReason = "interrupted";
            }
          }
        }
      }
      store.approvals = arr<Approval>(parsed.approvals,
        AUTOMATION_LIMITS.maxApprovals)
        .filter((a) => auIsRecord(a) && typeof a.id === "string")
        .map((a) => a.status === "pending"
          ? { ...a, status: "rejected" as const,
              reason: "interrupted: app closed" } : a);
      store.events = arr<AutomationEvent>(parsed.events,
        AUTOMATION_LIMITS.maxEvents)
        .filter((e) => auIsRecord(e) && typeof e.id === "string");
      store.queue = arr<QueueItem>(parsed.queue,
        AUTOMATION_LIMITS.maxQueue)
        .filter((q) => auIsRecord(q) && typeof q.id === "string");
      store.notifications = arr<AutomationNotification>(
        parsed.notifications, AUTOMATION_LIMITS.maxNotifications)
        .filter((n) => auIsRecord(n) && typeof n.id === "string");
      store.audit = arr<AuditEntry>(parsed.audit,
        AUTOMATION_LIMITS.maxAudit)
        .filter((a) => auIsRecord(a) && typeof a.hash === "string");
      store.policyLog = arr<PolicyDecisionRecord>(parsed.policyLog,
        AUTOMATION_LIMITS.maxPolicyLog)
        .filter((p) => auIsRecord(p));
      if (auIsRecord(parsed.counters)) {
        for (const [k, v] of Object.entries(parsed.counters)) {
          if (typeof v === "number") store.counters[k] = v;
        }
      }
    } catch { /* corrupted storage: start clean, builtins only */ }
    return store;
  }
}

/* ---------------- internal API surface ---------------- */

export interface AutomationApi {
  listActions(): ActionDef[];
  listWorkflows(): Workflow[];
  registerWorkflow(actor: AutomationActor, raw: unknown): Workflow;
  runWorkflow(actor: AutomationActor, workflowId: string,
    input: unknown, opts?: { idempotencyKey?: string }): Promise<WorkflowRun>;
  cancelRun(actor: AutomationActor, runId: string): WorkflowRun;
  runStatus(runId: string): WorkflowRun | null;
  history(): WorkflowRun[];
  ingestEvent(actor: AutomationActor,
    input: Parameters<AutomationStore["ingestEvent"]>[1]):
    ReturnType<AutomationStore["ingestEvent"]>;
  listEvents(): AutomationEvent[];
  listPlaybooks(): Workflow[];
  pendingApprovals(): Approval[];
  decideApproval(actor: AutomationActor, approvalId: string,
    decision: "approved" | "rejected", reason?: string):
    Promise<WorkflowRun>;
  enqueue(actor: AutomationActor, workflowId: string, input: unknown,
    opts?: { priority?: number; idempotencyKey?: string;
      maxAttempts?: number }): QueueItem;
  processQueue(concurrency?: number): Promise<QueueItem[]>;
  summary(): ReturnType<AutomationStore["summary"]>;
  verifyAudit(): { ok: boolean; brokenAt?: number };
}

export function createAutomationApi(store: AutomationStore): AutomationApi {
  return {
    listActions: () => ACTION_CATALOG,
    listWorkflows: () => store.workflows,
    registerWorkflow: (actor, raw) => store.registerWorkflow(actor, raw),
    runWorkflow: (actor, id, input, opts) =>
      store.runWorkflow(actor, id, input, opts),
    cancelRun: (actor, id) => store.cancelRun(actor, id),
    runStatus: (id) => store.run(id),
    history: () => [...store.runs].reverse(),
    ingestEvent: (actor, input) => store.ingestEvent(actor, input),
    listEvents: () => [...store.events].reverse(),
    listPlaybooks: () => store.workflows.filter((w) => w.builtin),
    pendingApprovals: () => store.approvals.filter(
      (a) => a.status === "pending"),
    decideApproval: (actor, id, decision, reason) =>
      store.decideApproval(actor, id, decision, reason),
    enqueue: (actor, id, input, opts) =>
      store.enqueue(actor, id, input, opts),
    processQueue: (concurrency) => store.processQueue(concurrency),
    summary: () => store.summary(),
    verifyAudit: () => store.verifyAudit(),
  };
}

export function automationReportData(store: AutomationStore): unknown {
  return {
    generatedAt: new Date().toISOString(),
    summary: store.summary(),
    workflows: store.workflows.map((w) => ({
      id: w.id, name: w.name, version: w.version,
      steps: w.steps.length, trigger: w.trigger.type,
      enabled: w.enabled, builtin: Boolean(w.builtin),
    })),
    runs: store.runs.slice(-100).map((r) => ({
      id: r.id, workflowId: r.workflowId, status: r.status,
      actor: r.actor.id, role: r.actor.role, trigger: r.trigger,
      startedAt: r.startedAt, finishedAt: r.finishedAt,
      steps: r.steps.map((s) => ({ stepId: s.stepId,
        action: s.action, status: s.status, attempts: s.attempts,
        error: s.error })),
      error: r.error,
    })),
    approvals: store.approvals.slice(-100),
    events: store.events.slice(-200),
    queue: store.queue.slice(-100),
    auditValid: store.verifyAudit(),
    limitations: AUTOMATION_LIMITATIONS,
  };
}

export function automationReportMarkdown(store: AutomationStore): string {
  const sum = store.summary();
  const lines = [
    "# Security Automation & Orchestration Report",
    "",
    `Generated: ${new Date().toISOString()}`,
    "",
    `- Workflows: ${sum.workflows}`,
    `- Runs: ${sum.runs} (completed ${sum.completedRuns}, `
      + `partial ${sum.partialRuns}, failed ${sum.failedRuns}, `
      + `active ${sum.activeRuns})`,
    `- Queued tasks: ${sum.queuedTasks}, dead-letter: ${sum.deadLetter}`,
    `- Pending approvals: ${sum.pendingApprovals}`,
    `- Events: ${sum.events}`,
    `- Audit chain valid: ${store.verifyAudit().ok}`,
    "",
    "## Recent runs",
    "",
    ...store.runs.slice(-30).reverse().map((r) =>
      `- ${r.id} ${r.workflowId} v${r.workflowVersion} -> ${r.status}`
      + (r.error ? ` (${r.error})` : "")),
    "",
    "## Limitations",
    "",
    ...AUTOMATION_LIMITATIONS.map((l) => `- ${l}`),
    "",
  ];
  return lines.join("\n");
}
