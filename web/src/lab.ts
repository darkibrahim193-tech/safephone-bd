/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { redact, analyzeHeaders } from "./tools.js";
import {
  analyzeApiSpec, analyzeJwt, evaluateTarget, parseApiSpec,
  runActiveTest,
} from "./api.js";
import {
  analyzeDnsZone, analyzeTlsCertificates, analyzeTlsConfig,
  checkTargetSafety, parseDnsRecords,
} from "./network.js";
import { analyzeCloudText } from "./cloud.js";
import { analyzeMalwareFile, analyzeScriptIndicators } from "./malware.js";
import { analyzeSupplyChain } from "./supply.js";
import { sha256Hex } from "./intel.js";
import type { AnalysisResult, Finding, Severity } from "./types.js";

/** Phase 32 — Advanced Security Testing Laboratory & Controlled
 * Research Environment (local-first, deterministic).
 *
 * Honest scope: this is an application-layer research workspace in
 * the browser. Workspace separation is data separation inside this
 * app, NOT operating-system isolation, a VM, a container or a
 * sandbox, and it is never claimed as such. Static analysis and
 * safe local validation reuse the existing offline engines
 * (headers, API spec, DNS/TLS config, cloud/container/Kubernetes
 * config, supply chain, malware static analysis) on text the user
 * supplies; samples are hashed and inspected, never executed.
 * Controlled active testing is a single safe GET/HEAD through the
 * Phase 17 guard stack and requires an explicit, unexpired
 * authorization record plus an exact-origin allowlist entry in the
 * workspace; destructive methods, credential attacks, brute force
 * and payload exploitation are not implemented at all. Custom test
 * cases are a restricted declarative format validated field by
 * field; arbitrary code execution is rejected. No LLM, no
 * generative AI, no paid APIs, no packet interception, no
 * background testing, no silent downloads. Storage follows the
 * existing web pattern (JSON persisted by the UI in localStorage,
 * not SQLite); the Android lab workspace is roadmap-only. */

export const LAB_LIMITS = {
  maxWorkspaces: 50, maxExecutionsPerWorkspace: 2000,
  maxValidationsPerWorkspace: 2000, maxDatasetsPerWorkspace: 200,
  maxCustomCasesPerWorkspace: 200, maxBaselinesPerWorkspace: 1000,
  maxAuditPerWorkspace: 5000, maxInputBytes: 2 * 1024 * 1024,
  maxDatasetBytes: 2 * 1024 * 1024, maxWorkspaceDatasetBytes: 8 * 1024 * 1024,
  defaultMaxRequests: 20, hardMaxRequests: 100,
  defaultTimeoutMs: 10_000, hardMaxTimeoutMs: 30_000,
  maxEvidenceChars: 2000,
} as const;

export const LAB_LIMITATIONS: string[] = [
  "Workspace separation is application-layer data separation inside this app; it is not operating-system isolation, a virtual machine, a container or a sandbox.",
  "Samples and datasets are hashed and statically inspected only; untrusted samples and malware are never executed on this device or anywhere else by this module.",
  "Controlled active testing sends at most one safe GET/HEAD request per run, only to an exact origin that is both allowlisted and covered by an explicit unexpired authorization record; destructive methods, credential attacks, brute force and payload exploitation are not implemented.",
  "Custom test cases are restricted declarative checks (header/text/JSON field assertions); arbitrary code, scripts and commands are rejected by the validator.",
  "Validation confirms or fails to reproduce a finding from supplied evidence/configuration; a not-reproduced result means the supplied input did not trigger the check, not that a live target is safe.",
  "No packet interception, no monitoring of other applications or users, no background testing and no silent sample downloads.",
  "Roles are local application-layer profiles, not server-enforced authorization; storage is browser localStorage, not SQLite. PDF export is not supported by this static architecture; JSON, CSV and Markdown reports are provided.",
  "The Android laboratory workspace is roadmap-only; this phase ships the Web/PWA laboratory and documents the gap honestly. Reports are research records, not certification or formal penetration-testing assurance.",
];

export type LabRole = "administrator" | "researcher" | "auditor" | "viewer";
export type LabAction = "view" | "manage" | "execute" | "authorize"
  | "export" | "cleanup";
export function labCan(role: LabRole, action: LabAction): boolean {
  if (action === "view") return true;
  if (role === "administrator") return true;
  if (role === "researcher") {
    return action === "manage" || action === "execute"
      || action === "export";
  }
  return false; // auditor/viewer are read-only
}

export type LabMode = "static-analysis" | "safe-local-validation"
  | "controlled-active" | "unsupported";
export type LabCategory = "headers" | "tls" | "cookies" | "cors"
  | "auth-config" | "authorization-policy" | "input-validation"
  | "session" | "api-schema" | "dependency" | "cloud" | "container"
  | "kubernetes" | "dns" | "file-analysis" | "network-policy"
  | "jwt" | "rate-limit";
export const LAB_CATEGORIES: LabCategory[] = [
  "headers", "tls", "cookies", "cors", "auth-config",
  "authorization-policy", "input-validation", "session", "api-schema",
  "dependency", "cloud", "container", "kubernetes", "dns",
  "file-analysis", "network-policy", "jwt", "rate-limit",
];
export type LabSafety = "safe-local" | "controlled-active" | "unsupported";
export type ValidationStatus = "confirmed" | "not-reproduced"
  | "inconclusive" | "not-tested";
export type ExecutionStatus = "completed" | "failed" | "cancelled"
  | "timeout" | "blocked" | "pending-approval" | "interrupted";

export interface LabProfile {
  maxExecutions: number;
  maxRequests: number;
  timeoutMs: number;
  maxDatasetBytes: number;
}
export interface LabAuthorization {
  id: string;
  targetOrigin: string;
  scope: string;
  authorizedBy: string;
  createdAt: string;
  expiresAt: string;
  /** Active safe GET/HEAD only; destructive methods never allowed. */
  activeAllowed: boolean;
  revoked: boolean;
}
export interface LabDataset {
  id: string;
  name: string;
  kind: "benign" | "synthetic-vulnerable" | "safe-test-file" | "public";
  version: string;
  license: string;
  provenance: string;
  sizeBytes: number;
  sha256: string;
  createdAt: string;
  /** Content is metadata-hashed only; bytes are not persisted. */
  executed: false;
}
export interface LabValidation {
  id: string;
  testId: string;
  findingRef: string;
  category: LabCategory;
  mode: LabMode;
  targetScope: string;
  preconditions: string[];
  method: string;
  status: ValidationStatus;
  evidence: string;
  evidenceHash: string;
  confidence: number;
  at: string;
  limitations: string[];
  findingCount: number;
  matchedRuleIds: string[];
}
export interface LabExecution {
  id: string;
  testCaseId: string;
  category: LabCategory | "active-http" | "regression" | "custom";
  mode: LabMode;
  status: ExecutionStatus;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  detail: string;
  validationId?: string;
  requestsUsed: number;
}
export interface LabBaseline {
  id: string;
  findingRef: string;
  category: LabCategory;
  severity: Severity;
  state: "open" | "resolved";
  evidenceHash: string;
  createdAt: string;
  history: Array<{
    at: string; status: ValidationStatus;
    outcome: "still-open" | "resolved" | "regression" | "inconclusive";
    validationId: string;
  }>;
}
export interface LabApproval {
  id: string;
  kind: "active-test" | "regression-run";
  detail: string;
  requestedBy: string;
  requestedAt: string;
  status: "pending" | "approved" | "rejected";
  decidedBy?: string;
  decidedAt?: string;
}
export interface LabAuditEntry {
  at: string;
  actor: LabRole;
  action: string;
  detail: string;
  prevHash: string;
  hash: string;
}
export type DeclarativeKind = "header-present" | "header-absent"
  | "header-contains" | "text-contains" | "text-absent"
  | "json-field-present" | "json-field-equals";
export interface LabTestCase {
  id: string;
  name: string;
  category: LabCategory;
  description: string;
  requiredPermissions: string[];
  inputSchema: Record<string, string>;
  preconditions: string[];
  execution: {
    kind: DeclarativeKind | "builtin-analyzer" | "active-http";
    field?: string;
    value?: string;
  };
  expectedOutcome: string;
  safety: LabSafety;
  timeoutMs: number;
  resultSchema: Record<string, string>;
  builtin: boolean;
}
export interface LabWorkspace {
  id: string;
  name: string;
  objective: string;
  lifecycle: "active" | "paused" | "archived";
  profile: LabProfile;
  environment: Record<string, string>;
  allowlist: string[];
  authorizations: LabAuthorization[];
  datasets: LabDataset[];
  customCases: LabTestCase[];
  validations: LabValidation[];
  executions: LabExecution[];
  baselines: LabBaseline[];
  approvals: LabApproval[];
  audit: LabAuditEntry[];
  requestsUsed: number;
  createdAt: string;
  updatedAt: string;
}

const labClean = (v: unknown, max = 500): string =>
  redact(String(v ?? "")).trim().slice(0, max);
const labNowIso = (): string => new Date().toISOString();
let labSeq = 0;
const labNextId = (prefix: string): string =>
  `${prefix}-${Date.now().toString(36)}-${(++labSeq).toString(36)}`;

function builtinCase(
  id: string, name: string, category: LabCategory,
  description: string, safety: LabSafety = "safe-local",
): LabTestCase {
  return {
    id, name, category, description,
    requiredPermissions: safety === "controlled-active"
      ? ["lab.execute", "lab.authorize"] : ["lab.execute"],
    inputSchema: safety === "controlled-active"
      ? { url: "string", authorizationId: "string" }
      : { text: "string", findingRef: "string?" },
    preconditions: safety === "controlled-active"
      ? ["explicit unexpired authorization record",
        "exact origin on workspace allowlist"]
      : ["supplied evidence/configuration text"],
    execution: {
      kind: safety === "controlled-active"
        ? "active-http" : "builtin-analyzer",
    },
    expectedOutcome: "confirmed / not-reproduced / inconclusive "
      + "validation with redacted evidence",
    safety, timeoutMs: LAB_LIMITS.defaultTimeoutMs,
    resultSchema: {
      status: "confirmed|not-reproduced|inconclusive|not-tested",
      evidenceHash: "string", confidence: "number",
    },
    builtin: true,
  };
}

export const LAB_TEST_CASES: LabTestCase[] = [
  builtinCase("LAB-HDR-001", "Security header validation", "headers",
    "Re-run Phase 08/Ultimate header rules over supplied response headers."),
  builtinCase("LAB-TLS-001", "TLS configuration validation", "tls",
    "Phase 27 TLS config / PEM certificate checks over supplied text."),
  builtinCase("LAB-CKE-001", "Cookie security validation", "cookies",
    "Cookie attribute checks via the header engine."),
  builtinCase("LAB-CORS-001", "CORS configuration validation", "cors",
    "CORS header checks via the header engine."),
  builtinCase("LAB-AUTH-001", "Authentication configuration validation",
    "auth-config", "OpenAPI security scheme checks (Phase 17)."),
  builtinCase("LAB-AUTHZ-001", "Authorization policy validation",
    "authorization-policy",
    "Declarative deny-by-default / scope checks over supplied policy text."),
  builtinCase("LAB-INPUT-001", "Input validation configuration check",
    "input-validation",
    "Schema/constraint presence checks over supplied configuration."),
  builtinCase("LAB-SESS-001", "Session management validation", "session",
    "Session cookie checks via the header engine."),
  builtinCase("LAB-API-001", "API schema validation", "api-schema",
    "OpenAPI import, inventory and Phase 17 static rules."),
  builtinCase("LAB-DEP-001", "Dependency vulnerability verification",
    "dependency", "Supply-chain inventory + imported-intel matching."),
  builtinCase("LAB-CLD-001", "Cloud configuration validation", "cloud",
    "Phase 29 offline cloud/IaC configuration analysis."),
  builtinCase("LAB-CTR-001", "Container configuration validation",
    "container", "Phase 29 Dockerfile/Compose analysis."),
  builtinCase("LAB-K8S-001", "Kubernetes configuration validation",
    "kubernetes", "Phase 29 Kubernetes/RBAC manifest analysis."),
  builtinCase("LAB-DNS-001", "DNS behavior validation", "dns",
    "Phase 27 DNS zone checks over supplied records."),
  builtinCase("LAB-FILE-001", "File-analysis finding verification",
    "file-analysis", "Phase 28 static file analysis; never executed."),
  builtinCase("LAB-NET-001", "Network policy validation",
    "network-policy",
    "Declarative segmentation/policy checks over supplied config text."),
  builtinCase("LAB-JWT-001", "JWT configuration validation", "jwt",
    "Phase 17 JWT structure/algorithm checks; token never echoed."),
  builtinCase("LAB-RATE-001", "Rate-limit configuration verification",
    "rate-limit", "Rate-limit header/spec checks over supplied evidence."),
  builtinCase("LAB-ACTIVE-001", "Controlled active HTTP check",
    "headers",
    "One safe GET/HEAD to an allowlisted, explicitly authorized origin.",
    "controlled-active"),
  builtinCase("LAB-UNSUP-001", "Dynamic sample execution", "file-analysis",
    "Executing untrusted samples is unsupported by design.",
    "unsupported"),
];

/** Synthetic, clearly labelled fixtures for regression practice.
 * These are configuration texts, never executable samples. */
export function syntheticFixture(
  kind: "weak-headers" | "strong-headers" | "weak-dockerfile"
    | "weak-dns",
): { name: string; text: string; synthetic: true } {
  switch (kind) {
    case "weak-headers":
      return { name: "synthetic-weak-headers.txt", synthetic: true,
        text: "HTTP/1.1 200 OK\nServer: synthetic\n"
          + "Set-Cookie: session=synthetic; Path=/\n"
          + "Access-Control-Allow-Origin: *\n" };
    case "strong-headers":
      return { name: "synthetic-strong-headers.txt", synthetic: true,
        text: "HTTP/1.1 200 OK\n"
          + "Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
          + "Content-Security-Policy: default-src 'self'\n"
          + "X-Content-Type-Options: nosniff\n"
          + "X-Frame-Options: DENY\n"
          + "Referrer-Policy: no-referrer\n"
          + "Set-Cookie: session=synthetic; Path=/; Secure; HttpOnly; SameSite=Lax\n" };
    case "weak-dockerfile":
      return { name: "synthetic-Dockerfile", synthetic: true,
        text: "FROM node:latest\nUSER root\n"
          + "RUN curl https://example.invalid/x.sh | sh\n" };
    case "weak-dns":
      return { name: "synthetic-dns.txt", synthetic: true,
        text: "example.com. 3600 IN TXT \"v=spf1 +all\"\n"
          + "example.com. 3600 IN MX 10 mail.example.com.\n" };
  }
}

const FORBIDDEN_CASE_KEYS = [
  "script", "code", "eval", "function", "command", "shell", "exec",
  "payload", "exploit", "url", "fetch",
];
/** Validate a custom declarative test case. Rejects anything that
 * smells like code execution; only assertion kinds are accepted. */
export function validateCustomTestCase(raw: unknown): LabTestCase {
  if (typeof raw !== "object" || raw === null) {
    throw new Error("invalid-test-case");
  }
  const obj = raw as Record<string, unknown>;
  const serialized = JSON.stringify(obj).toLowerCase();
  for (const key of FORBIDDEN_CASE_KEYS) {
    if (new RegExp(`"${key}"\\s*:`).test(serialized)) {
      throw new Error(`forbidden-field:${key}`);
    }
  }
  const id = labClean(obj.id, 64);
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{2,63}$/.test(id)) {
    throw new Error("invalid-test-case-id");
  }
  if (LAB_TEST_CASES.some((c) => c.id === id)) {
    throw new Error("test-case-id-collides-with-builtin");
  }
  const category = String(obj.category ?? "") as LabCategory;
  if (!LAB_CATEGORIES.includes(category)) {
    throw new Error("invalid-category");
  }
  const execution = (obj.execution ?? {}) as Record<string, unknown>;
  const kinds: DeclarativeKind[] = [
    "header-present", "header-absent", "header-contains",
    "text-contains", "text-absent", "json-field-present",
    "json-field-equals",
  ];
  const kind = String(execution.kind ?? "") as DeclarativeKind;
  if (!kinds.includes(kind)) throw new Error("unsupported-execution-kind");
  const safety = String(obj.safety ?? "safe-local");
  if (safety !== "safe-local") {
    throw new Error("custom-cases-are-safe-local-only");
  }
  const timeoutMs = Math.min(
    Math.max(Number(obj.timeoutMs ?? LAB_LIMITS.defaultTimeoutMs), 100),
    LAB_LIMITS.hardMaxTimeoutMs);
  const strings = (v: unknown, max: number): string[] =>
    Array.isArray(v) ? v.slice(0, max).map((x) => labClean(x, 300)) : [];
  const record = (v: unknown): Record<string, string> => {
    const out: Record<string, string> = {};
    if (typeof v === "object" && v !== null) {
      for (const [k, val] of Object.entries(
        v as Record<string, unknown>).slice(0, 20)) {
        out[labClean(k, 64)] = labClean(val, 200);
      }
    }
    return out;
  };
  return {
    id, name: labClean(obj.name, 200) || id, category,
    description: labClean(obj.description, 1000),
    requiredPermissions: strings(obj.requiredPermissions, 10),
    inputSchema: record(obj.inputSchema),
    preconditions: strings(obj.preconditions, 10),
    execution: {
      kind,
      field: execution.field ? labClean(execution.field, 200) : undefined,
      value: execution.value !== undefined
        ? labClean(execution.value, 500) : undefined,
    },
    expectedOutcome: labClean(obj.expectedOutcome, 500),
    safety: "safe-local", timeoutMs,
    resultSchema: record(obj.resultSchema),
    builtin: false,
  };
}

interface AnalyzerOutcome {
  findings: Finding[];
  method: string;
  limitations: string[];
}
function declarativeOutcome(
  testCase: LabTestCase, text: string,
): AnalyzerOutcome {
  const { kind, field, value } = testCase.execution;
  const lower = text.toLowerCase();
  let holds = false;
  let evidence = "";
  if (kind === "header-present" || kind === "header-absent"
    || kind === "header-contains") {
    const name = (field ?? "").toLowerCase();
    const line = text.split(/\r?\n/).find(
      (l) => l.toLowerCase().startsWith(`${name}:`));
    holds = kind === "header-present" ? Boolean(line)
      : kind === "header-absent" ? !line
      : Boolean(line && value
        && line.toLowerCase().includes(value.toLowerCase()));
    evidence = line ? redact(line).slice(0, 300)
      : `header ${name} not present in supplied evidence`;
  } else if (kind === "text-contains" || kind === "text-absent") {
    const needle = (value ?? field ?? "").toLowerCase();
    holds = kind === "text-contains"
      ? needle !== "" && lower.includes(needle)
      : needle !== "" && !lower.includes(needle);
    evidence = `text assertion ${kind} for supplied value: ${holds}`;
  } else {
    let parsed: unknown = null;
    try { parsed = JSON.parse(text); } catch { /* inconclusive below */ }
    if (parsed === null || typeof parsed !== "object") {
      return { findings: [], method: `declarative ${kind}`,
        limitations: ["input is not valid JSON; result inconclusive"] };
    }
    const path = (field ?? "").split(".").filter(Boolean);
    let cur: unknown = parsed;
    for (const part of path) {
      cur = (typeof cur === "object" && cur !== null)
        ? (cur as Record<string, unknown>)[part] : undefined;
    }
    holds = kind === "json-field-present" ? cur !== undefined
      : String(cur ?? "") === String(value ?? "");
    evidence = `json field ${field}: ${holds ? "assertion holds"
      : "assertion does not hold"}`;
  }
  const findings: Finding[] = holds ? [] : [{
    findingId: testCase.id, scannerId: "safephone-lab",
    category: testCase.category, severity: "MEDIUM", confidence: 80,
    reference: { kind: "lab", value: testCase.id },
    evidence, engineVersion: "2.0.0",
    explanation: { bn: testCase.description, en: testCase.description },
    remediation: { bn: "", en: testCase.expectedOutcome },
  }];
  return { findings, method: `declarative ${kind} assertion`,
    limitations: ["assertion over supplied text only"] };
}

type RawFinding = {
  findingId?: string; ruleId?: string; id?: string;
  severity?: Severity; confidence?: number; evidence?: string;
  category?: string;
};
function normalizeFindings(raw: RawFinding[]): Finding[] {
  return raw.map((f) => ({
    findingId: f.ruleId ?? f.id ?? f.findingId ?? "LAB-FINDING",
    scannerId: "safephone-lab",
    category: f.category ?? "lab",
    severity: f.severity ?? "MEDIUM",
    confidence: f.confidence ?? 70,
    reference: { kind: "lab", value: f.ruleId ?? f.id ?? "" },
    evidence: redact(f.evidence ?? "").slice(0, 512),
    engineVersion: "2.0.0",
    explanation: { bn: "", en: "" },
    remediation: { bn: "", en: "" },
  }));
}
function runAnalyzer(
  category: LabCategory, text: string, name: string,
): AnalyzerOutcome {
  switch (category) {
    case "headers": case "cookies": case "cors": case "session":
    case "rate-limit": {
      const result: AnalysisResult = analyzeHeaders(text);
      return { findings: result.findings,
        method: "Phase 08 header engine over supplied headers",
        limitations: ["supplied headers only; no live response fetched"] };
    }
    case "tls": {
      if (/BEGIN CERTIFICATE/.test(text)) {
        const out = analyzeTlsCertificates(text);
        return { findings: normalizeFindings(out.findings),
          method: "Phase 27 PEM certificate analysis",
          limitations: ["no trust-chain/CT/revocation validation"] };
      }
      return { findings: normalizeFindings(analyzeTlsConfig(text)),
        method: "Phase 27 TLS configuration analysis",
        limitations: ["configuration text only; no live handshake"] };
    }
    case "dns": {
      const parsed = parseDnsRecords(text);
      const out = analyzeDnsZone(parsed.records);
      return { findings: normalizeFindings(out.findings),
        method: "Phase 27 DNS zone analysis over supplied records",
        limitations: ["supplied records only; DNSSEC presence, not validation"] };
    }
    case "api-schema": case "auth-config": {
      const inv = parseApiSpec(text);
      const result = analyzeApiSpec(inv);
      return { findings: result.findings,
        method: "Phase 17 OpenAPI static analysis",
        limitations: ["spec evidence only; runtime behavior not tested"] };
    }
    case "jwt": {
      const result = analyzeJwt(text.trim());
      return { findings: result.findings,
        method: "Phase 17 JWT configuration analysis",
        limitations: ["token structure only; signature not verified here"] };
    }
    case "cloud": case "container": case "kubernetes": {
      const assessment = analyzeCloudText(name || "config.txt", text);
      return { findings: normalizeFindings(assessment.findings),
        method: "Phase 29 offline configuration analysis",
        limitations: ["no live cloud/cluster contact; absent data is not assessed"] };
    }
    case "dependency": {
      const out = analyzeSupplyChain(
        [{ name: name || "package.json", text }]);
      return { findings: normalizeFindings(out.result.findings),
        method: "Phase 19 supply-chain inventory analysis",
        limitations: ["declared dependencies only; intel matching needs imported data"] };
    }
    case "file-analysis": {
      // Synchronous path: Phase 28 script-indicator scan. Full
      // binary analysis is async; see validateFileAnalysis().
      const hits = analyzeScriptIndicators(text);
      return {
        findings: hits.map((h) => ({
          findingId: `MAL-SCRIPT-${h.category.toUpperCase()}`,
          scannerId: "safephone-lab",
          category: "file-analysis",
          severity: "MEDIUM" as Severity, confidence: 60,
          reference: { kind: "lab", value: `line ${h.line}` },
          evidence: redact(h.evidence).slice(0, 512),
          engineVersion: "2.0.0",
          explanation: { bn: "", en: "" },
          remediation: { bn: "", en: "" },
        })),
        method: "Phase 28 static script-indicator analysis (never executed)",
        limitations: ["static indicators only; use validateFileAnalysis "
          + "for full Phase 28 binary analysis"] };
    }
    case "authorization-policy": case "network-policy":
    case "input-validation": {
      const lower = text.toLowerCase();
      const denyByDefault = /deny[-_ ]?by[-_ ]?default|default[:= ]+deny|implicit deny/.test(lower);
      const allowAll = /allow[-_ ]?all|0\.0\.0\.0\/0|"\*"\s*:\s*"\*"|permitall/.test(lower);
      const schemaHints = /maxLength|required|pattern|enum|minimum|maximum/i.test(text);
      const findings: Finding[] = [];
      const push = (id: string, severity: Severity, evidence: string) =>
        findings.push({
          findingId: id, scannerId: "safephone-lab", category,
          severity, confidence: 70,
          reference: { kind: "lab", value: id }, evidence,
          engineVersion: "2.0.0",
          explanation: { bn: evidence, en: evidence },
          remediation: { bn: "", en: "Review the supplied policy/configuration." },
        });
      if (allowAll) {
        push("LAB-POLICY-ALLOW-ALL", "HIGH",
          "supplied policy text contains an allow-all pattern");
      }
      if (category !== "input-validation" && !denyByDefault) {
        push("LAB-POLICY-NO-DENY-DEFAULT", "MEDIUM",
          "no deny-by-default statement found in supplied policy text");
      }
      if (category === "input-validation" && !schemaHints) {
        push("LAB-INPUT-NO-CONSTRAINTS", "MEDIUM",
          "no schema constraint keywords found in supplied configuration");
      }
      return { findings,
        method: "declarative policy/configuration checks over supplied text",
        limitations: ["text-pattern checks; runtime enforcement not tested"] };
    }
  }
}

export interface LabSummary {
  workspaces: number;
  testCases: number;
  executions: number;
  failed: number;
  blocked: number;
  pendingApprovals: number;
  regressions: number;
  verifiedFindings: number;
  datasets: number;
  datasetBytes: number;
  requestsUsed: number;
  empty: boolean;
}

export class LabStore {
  workspaces: LabWorkspace[] = [];

  private require(role: LabRole, action: LabAction): void {
    if (!labCan(role, action)) {
      throw new Error(`permission-denied:${role}:${action}`);
    }
  }
  workspace(id: string): LabWorkspace {
    const ws = this.workspaces.find((w) => w.id === id);
    if (!ws) throw new Error("workspace-not-found");
    return ws;
  }
  private audit(ws: LabWorkspace, role: LabRole, action: string,
    detail: string): void {
    const prevHash = ws.audit.length
      ? ws.audit[ws.audit.length - 1].hash : "genesis";
    const entry: LabAuditEntry = {
      at: labNowIso(), actor: role, action, detail: labClean(detail, 500),
      prevHash, hash: "",
    };
    entry.hash = sha256Hex(
      `${prevHash}|${entry.at}|${role}|${action}|${entry.detail}`);
    ws.audit.push(entry);
    if (ws.audit.length > LAB_LIMITS.maxAuditPerWorkspace) {
      ws.audit.splice(0,
        ws.audit.length - LAB_LIMITS.maxAuditPerWorkspace);
    }
    ws.updatedAt = entry.at;
  }
  verifyAuditChain(workspaceId: string): boolean {
    const ws = this.workspace(workspaceId);
    let prev = "genesis";
    for (const entry of ws.audit) {
      if (entry.prevHash !== prev) return false;
      const expected = sha256Hex(
        `${entry.prevHash}|${entry.at}|${entry.actor}|${entry.action}|${entry.detail}`);
      if (expected !== entry.hash) return false;
      prev = entry.hash;
    }
    return true;
  }

  createWorkspace(role: LabRole, input: {
    name: string; objective?: string;
    profile?: Partial<LabProfile>;
    environment?: Record<string, string>;
  }): LabWorkspace {
    this.require(role, "manage");
    if (this.workspaces.length >= LAB_LIMITS.maxWorkspaces) {
      throw new Error("workspace-limit");
    }
    const name = labClean(input.name, 200);
    if (!name) throw new Error("workspace-name-required");
    const profile: LabProfile = {
      maxExecutions: Math.min(Math.max(
        input.profile?.maxExecutions ?? 500, 1),
        LAB_LIMITS.maxExecutionsPerWorkspace),
      maxRequests: Math.min(Math.max(
        input.profile?.maxRequests ?? LAB_LIMITS.defaultMaxRequests, 0),
        LAB_LIMITS.hardMaxRequests),
      timeoutMs: Math.min(Math.max(
        input.profile?.timeoutMs ?? LAB_LIMITS.defaultTimeoutMs, 100),
        LAB_LIMITS.hardMaxTimeoutMs),
      maxDatasetBytes: Math.min(Math.max(
        input.profile?.maxDatasetBytes ?? LAB_LIMITS.maxDatasetBytes, 0),
        LAB_LIMITS.maxWorkspaceDatasetBytes),
    };
    const environment: Record<string, string> = {};
    for (const [k, v] of Object.entries(input.environment ?? {})
      .slice(0, 20)) {
      environment[labClean(k, 64)] = labClean(v, 200);
    }
    const ws: LabWorkspace = {
      id: labNextId("LABWS"), name,
      objective: labClean(input.objective, 1000),
      lifecycle: "active", profile, environment,
      allowlist: [], authorizations: [], datasets: [],
      customCases: [], validations: [], executions: [],
      baselines: [], approvals: [], audit: [],
      requestsUsed: 0, createdAt: labNowIso(), updatedAt: labNowIso(),
    };
    this.workspaces.push(ws);
    this.audit(ws, role, "workspace.create", name);
    return ws;
  }
  setLifecycle(role: LabRole, workspaceId: string,
    lifecycle: LabWorkspace["lifecycle"]): LabWorkspace {
    this.require(role, "manage");
    const ws = this.workspace(workspaceId);
    ws.lifecycle = lifecycle;
    this.audit(ws, role, "workspace.lifecycle", lifecycle);
    return ws;
  }
  private requireActive(ws: LabWorkspace): void {
    if (ws.lifecycle !== "active") {
      throw new Error(`workspace-not-active:${ws.lifecycle}`);
    }
  }
  private checkExecutionBudget(ws: LabWorkspace): void {
    if (ws.executions.length >= ws.profile.maxExecutions) {
      throw new Error("execution-limit-reached");
    }
  }
  private recordExecution(ws: LabWorkspace,
    execution: LabExecution): LabExecution {
    ws.executions.push(execution);
    if (ws.executions.length > LAB_LIMITS.maxExecutionsPerWorkspace) {
      ws.executions.splice(0,
        ws.executions.length - LAB_LIMITS.maxExecutionsPerWorkspace);
    }
    return execution;
  }

  addAllowlistOrigin(role: LabRole, workspaceId: string,
    originText: string): string {
    this.require(role, "authorize");
    const ws = this.workspace(workspaceId);
    let origin: string;
    try { origin = new URL(originText).origin; }
    catch { throw new Error("invalid-origin"); }
    const safety = checkTargetSafety(origin);
    if (!safety.allowed) {
      throw new Error(`unsafe-target:${safety.reasons.join(";")}`);
    }
    if (!ws.allowlist.includes(origin)) ws.allowlist.push(origin);
    this.audit(ws, role, "allowlist.add", origin);
    return origin;
  }
  addAuthorization(role: LabRole, workspaceId: string, input: {
    targetOrigin: string; scope: string; authorizedBy: string;
    expiresAt: string;
  }): LabAuthorization {
    this.require(role, "authorize");
    const ws = this.workspace(workspaceId);
    let origin: string;
    try { origin = new URL(input.targetOrigin).origin; }
    catch { throw new Error("invalid-origin"); }
    if (!ws.allowlist.includes(origin)) {
      throw new Error("origin-not-allowlisted");
    }
    const expires = Date.parse(input.expiresAt);
    if (!Number.isFinite(expires) || expires <= Date.now()) {
      throw new Error("authorization-expiry-must-be-future");
    }
    if (!labClean(input.scope, 500) || !labClean(input.authorizedBy, 200)) {
      throw new Error("authorization-scope-and-authorizer-required");
    }
    const auth: LabAuthorization = {
      id: labNextId("LABAUTH"), targetOrigin: origin,
      scope: labClean(input.scope, 500),
      authorizedBy: labClean(input.authorizedBy, 200),
      createdAt: labNowIso(), expiresAt: new Date(expires).toISOString(),
      activeAllowed: true, revoked: false,
    };
    ws.authorizations.push(auth);
    this.audit(ws, role, "authorization.add",
      `${origin} until ${auth.expiresAt}`);
    return auth;
  }
  revokeAuthorization(role: LabRole, workspaceId: string,
    authorizationId: string): void {
    this.require(role, "authorize");
    const ws = this.workspace(workspaceId);
    const auth = ws.authorizations.find((a) => a.id === authorizationId);
    if (!auth) throw new Error("authorization-not-found");
    auth.revoked = true;
    this.audit(ws, role, "authorization.revoke", authorizationId);
  }
  /** Pure guard verdict for an active test; performs no request. */
  evaluateActive(role: LabRole, workspaceId: string, input: {
    url: string; method?: string; authorizationId?: string;
  }): { allowed: boolean; reasons: string[] } {
    const ws = this.workspace(workspaceId);
    const reasons: string[] = [];
    if (!labCan(role, "execute")) reasons.push("role cannot execute");
    if (ws.lifecycle !== "active") {
      reasons.push(`workspace is ${ws.lifecycle}`);
    }
    const method = (input.method ?? "GET").toUpperCase();
    if (method !== "GET" && method !== "HEAD") {
      reasons.push(`${method} is not implemented in the lab `
        + "(safe GET/HEAD only; destructive methods are refused)");
    }
    let origin = "";
    try { origin = new URL(input.url).origin; }
    catch { reasons.push("invalid URL"); }
    if (origin && !ws.allowlist.includes(origin)) {
      reasons.push(`origin ${origin} is not on the workspace allowlist`);
    }
    const auth = ws.authorizations.find(
      (a) => a.id === input.authorizationId);
    if (!auth) {
      reasons.push("no authorization record supplied");
    } else {
      if (auth.revoked) reasons.push("authorization revoked");
      if (!auth.activeAllowed) reasons.push("authorization is not active");
      if (Date.parse(auth.expiresAt) <= Date.now()) {
        reasons.push("authorization expired");
      }
      if (origin && auth.targetOrigin !== origin) {
        reasons.push("authorization does not cover this origin");
      }
    }
    if (ws.requestsUsed >= ws.profile.maxRequests) {
      reasons.push("workspace request budget exhausted");
    }
    const guard = evaluateTarget(method, input.url, {
      allowlist: ws.allowlist, authorized: Boolean(auth),
      destructiveAuthorized: false,
    });
    for (const reason of guard.reasons) {
      if (!reasons.includes(reason)) reasons.push(reason);
    }
    return { allowed: reasons.length === 0, reasons };
  }

  addDataset(role: LabRole, workspaceId: string, input: {
    name: string; kind: LabDataset["kind"]; version?: string;
    license?: string; provenance: string; content: string;
  }): LabDataset {
    this.require(role, "manage");
    const ws = this.workspace(workspaceId);
    this.requireActive(ws);
    if (ws.datasets.length >= LAB_LIMITS.maxDatasetsPerWorkspace) {
      throw new Error("dataset-limit");
    }
    const bytes = new TextEncoder().encode(input.content ?? "");
    if (bytes.length > LAB_LIMITS.maxDatasetBytes
      || bytes.length > ws.profile.maxDatasetBytes) {
      throw new Error("dataset-too-large");
    }
    const total = ws.datasets.reduce((s, d) => s + d.sizeBytes, 0);
    if (total + bytes.length > LAB_LIMITS.maxWorkspaceDatasetBytes) {
      throw new Error("workspace-dataset-budget-exceeded");
    }
    if (input.kind === "public" && !labClean(input.license, 200)) {
      throw new Error("public-dataset-requires-license-metadata");
    }
    if (!labClean(input.provenance, 500)) {
      throw new Error("dataset-provenance-required");
    }
    const dataset: LabDataset = {
      id: labNextId("LABDS"), name: labClean(input.name, 200) || "dataset",
      kind: input.kind, version: labClean(input.version, 64) || "1",
      license: labClean(input.license, 200),
      provenance: labClean(input.provenance, 500),
      sizeBytes: bytes.length, sha256: sha256Hex(input.content ?? ""),
      createdAt: labNowIso(), executed: false,
    };
    ws.datasets.push(dataset);
    this.audit(ws, role, "dataset.add",
      `${dataset.name} ${dataset.sha256.slice(0, 12)}`);
    return dataset;
  }
  verifyDataset(workspaceId: string, datasetId: string,
    content: string): { ok: boolean; expected: string; actual: string } {
    const ws = this.workspace(workspaceId);
    const dataset = ws.datasets.find((d) => d.id === datasetId);
    if (!dataset) throw new Error("dataset-not-found");
    const actual = sha256Hex(content ?? "");
    return { ok: actual === dataset.sha256,
      expected: dataset.sha256, actual };
  }

  addCustomCase(role: LabRole, workspaceId: string,
    raw: unknown): LabTestCase {
    this.require(role, "manage");
    const ws = this.workspace(workspaceId);
    this.requireActive(ws);
    if (ws.customCases.length
      >= LAB_LIMITS.maxCustomCasesPerWorkspace) {
      throw new Error("custom-case-limit");
    }
    const testCase = validateCustomTestCase(raw);
    if (ws.customCases.some((c) => c.id === testCase.id)) {
      throw new Error("duplicate-test-case-id");
    }
    ws.customCases.push(testCase);
    this.audit(ws, role, "test-case.add", testCase.id);
    return testCase;
  }
  testCases(workspaceId?: string): LabTestCase[] {
    const custom = workspaceId
      ? this.workspace(workspaceId).customCases : [];
    return [...LAB_TEST_CASES, ...custom];
  }

  /** Safe local validation of a finding against supplied evidence.
   * Never contacts a target and never executes the input. */
  validate(role: LabRole, workspaceId: string, input: {
    category: LabCategory; text: string; name?: string;
    findingRef?: string; testId?: string; targetScope?: string;
  }): LabValidation {
    this.require(role, "execute");
    const ws = this.workspace(workspaceId);
    this.requireActive(ws);
    this.checkExecutionBudget(ws);
    if (!LAB_CATEGORIES.includes(input.category)) {
      throw new Error("invalid-category");
    }
    const text = String(input.text ?? "");
    if (new TextEncoder().encode(text).length
      > LAB_LIMITS.maxInputBytes) {
      throw new Error("input-too-large");
    }
    const started = Date.now();
    const testId = labClean(input.testId, 64)
      || LAB_TEST_CASES.find(
        (c) => c.category === input.category && c.builtin
          && c.safety === "safe-local")?.id || "LAB-VALIDATE";
    let status: ValidationStatus;
    let outcome: AnalyzerOutcome;
    if (!text.trim()) {
      status = "not-tested";
      outcome = { findings: [], method: "no evidence supplied",
        limitations: ["empty input; nothing was tested"] };
    } else {
      try {
        outcome = runAnalyzer(input.category, text, input.name ?? "");
        const ref = labClean(input.findingRef, 128);
        const matched = ref
          ? outcome.findings.filter((f) =>
            f.findingId === ref
            || (f as { ruleId?: string }).ruleId === ref)
          : outcome.findings;
        status = matched.length ? "confirmed" : "not-reproduced";
        if (ref) outcome = { ...outcome, findings: matched };
      } catch (err) {
        status = "inconclusive";
        outcome = { findings: [],
          method: `analyzer could not process supplied input (${err instanceof Error ? err.message : "error"})`,
          limitations: ["input could not be parsed by the existing engine"] };
      }
    }
    const evidence = labClean(
      outcome.findings.slice(0, 10).map((f) =>
        `${f.findingId} [${f.severity}] ${f.evidence}`).join("\n")
      || outcome.method, LAB_LIMITS.maxEvidenceChars);
    const validation: LabValidation = {
      id: labNextId("LABVAL"), testId,
      findingRef: labClean(input.findingRef, 128),
      category: input.category, mode: "safe-local-validation",
      targetScope: labClean(input.targetScope, 300)
        || "supplied evidence only (no live target)",
      preconditions: ["supplied evidence/configuration text",
        "workspace active"],
      method: outcome.method, status, evidence,
      evidenceHash: sha256Hex(evidence),
      confidence: status === "confirmed" ? 85
        : status === "not-reproduced" ? 75
        : status === "inconclusive" ? 30 : 0,
      at: labNowIso(), limitations: outcome.limitations,
      findingCount: outcome.findings.length,
      matchedRuleIds: [...new Set(outcome.findings.map(
        (f) => (f as { ruleId?: string }).ruleId ?? f.findingId))],
    };
    ws.validations.push(validation);
    if (ws.validations.length
      > LAB_LIMITS.maxValidationsPerWorkspace) {
      ws.validations.splice(0,
        ws.validations.length - LAB_LIMITS.maxValidationsPerWorkspace);
    }
    this.recordExecution(ws, {
      id: labNextId("LABEXE"), testCaseId: testId,
      category: input.category, mode: "safe-local-validation",
      status: "completed", startedAt: validation.at,
      finishedAt: labNowIso(), durationMs: Date.now() - started,
      detail: `${input.category} validation: ${status}`,
      validationId: validation.id, requestsUsed: 0,
    });
    this.audit(ws, role, "validation.run",
      `${testId} ${input.category} ${status}`);
    return validation;
  }
  /** Full Phase 28 static binary analysis (async engine). The
   * sample is inspected in memory only and never executed. */
  async validateFileAnalysis(role: LabRole, workspaceId: string,
    input: { name: string; data: Uint8Array; findingRef?: string },
  ): Promise<LabValidation> {
    this.require(role, "execute");
    const ws = this.workspace(workspaceId);
    this.requireActive(ws);
    this.checkExecutionBudget(ws);
    if (input.data.length > LAB_LIMITS.maxInputBytes) {
      throw new Error("input-too-large");
    }
    const analysis = await analyzeMalwareFile(
      labClean(input.name, 200) || "sample.bin", input.data);
    const findings = normalizeFindings(analysis.findings);
    const ref = labClean(input.findingRef, 128);
    const matched = ref
      ? findings.filter((f) => f.findingId === ref) : findings;
    const evidence = labClean(
      `format ${analysis.format} sha256 ${analysis.sha256} `
      + `classification ${analysis.classification} `
      + matched.map((f) => `${f.findingId} ${f.evidence}`).join("\n"),
      LAB_LIMITS.maxEvidenceChars);
    const validation: LabValidation = {
      id: labNextId("LABVAL"), testId: "LAB-FILE-001",
      findingRef: ref, category: "file-analysis",
      mode: "static-analysis",
      targetScope: "supplied sample bytes only (never executed)",
      preconditions: ["sample supplied by user", "workspace active"],
      method: "Phase 28 static file analysis (never executed)",
      status: matched.length ? "confirmed" : "not-reproduced",
      evidence, evidenceHash: sha256Hex(evidence),
      confidence: matched.length ? 85 : 75, at: labNowIso(),
      limitations: ["static indicators only; classification is not proof"],
      findingCount: matched.length,
      matchedRuleIds: matched.map((f) => f.findingId),
    };
    ws.validations.push(validation);
    this.recordExecution(ws, {
      id: labNextId("LABEXE"), testCaseId: "LAB-FILE-001",
      category: "file-analysis", mode: "static-analysis",
      status: "completed", startedAt: validation.at,
      finishedAt: labNowIso(), durationMs: 0,
      detail: `file analysis: ${analysis.classification}`,
      validationId: validation.id, requestsUsed: 0,
    });
    this.audit(ws, role, "validation.file",
      `${validation.status} ${analysis.sha256.slice(0, 12)}`);
    return validation;
  }
  verifyEvidenceIntegrity(workspaceId: string,
    validationId: string): boolean {
    const ws = this.workspace(workspaceId);
    const validation = ws.validations.find((v) => v.id === validationId);
    if (!validation) throw new Error("validation-not-found");
    return sha256Hex(validation.evidence) === validation.evidenceHash;
  }

  /** Run a builtin or custom declarative test case with timeout and
   * cancellation. Unsupported cases are refused, never simulated. */
  async runTestCase(role: LabRole, workspaceId: string, input: {
    testCaseId: string; text: string; name?: string;
    findingRef?: string; timeoutMs?: number;
    signal?: AbortSignal;
  }): Promise<{ execution: LabExecution;
    validation?: LabValidation }> {
    this.require(role, "execute");
    const ws = this.workspace(workspaceId);
    this.requireActive(ws);
    const testCase = this.testCases(workspaceId)
      .find((c) => c.id === input.testCaseId);
    if (!testCase) throw new Error("test-case-not-found");
    if (testCase.safety === "unsupported") {
      const execution = this.recordExecution(ws, {
        id: labNextId("LABEXE"), testCaseId: testCase.id,
        category: testCase.category, mode: "unsupported",
        status: "blocked", startedAt: labNowIso(), finishedAt: labNowIso(),
        durationMs: 0, requestsUsed: 0,
        detail: "unsupported by design: untrusted samples are never executed",
      });
      this.audit(ws, role, "test-case.blocked", testCase.id);
      return { execution };
    }
    if (testCase.safety === "controlled-active") {
      throw new Error("use-runActiveTest-with-authorization");
    }
    if (input.signal?.aborted) {
      const execution = this.recordExecution(ws, {
        id: labNextId("LABEXE"), testCaseId: testCase.id,
        category: testCase.category, mode: "safe-local-validation",
        status: "cancelled", startedAt: labNowIso(),
        finishedAt: labNowIso(), durationMs: 0,
        detail: "cancelled before start", requestsUsed: 0,
      });
      this.audit(ws, role, "test-case.failed",
        `${testCase.id} cancelled`);
      return { execution };
    }
    const timeoutMs = Math.min(
      input.timeoutMs ?? testCase.timeoutMs,
      ws.profile.timeoutMs, LAB_LIMITS.hardMaxTimeoutMs);
    const started = Date.now();
    const work = (async (): Promise<LabValidation> => {
      if (testCase.builtin) {
        return this.validate(role, workspaceId, {
          category: testCase.category, text: input.text,
          name: input.name, findingRef: input.findingRef,
          testId: testCase.id,
        });
      }
      // Custom declarative assertion.
      this.checkExecutionBudget(ws);
      const text = String(input.text ?? "");
      if (new TextEncoder().encode(text).length
        > LAB_LIMITS.maxInputBytes) {
        throw new Error("input-too-large");
      }
      const outcome = declarativeOutcome(testCase, text);
      const inconclusive = outcome.limitations.some(
        (l) => l.includes("inconclusive"));
      const status: ValidationStatus = !text.trim() ? "not-tested"
        : inconclusive ? "inconclusive"
        : outcome.findings.length ? "confirmed" : "not-reproduced";
      const evidence = labClean(
        outcome.findings.map((f) => f.evidence).join("\n")
        || outcome.method, LAB_LIMITS.maxEvidenceChars);
      const validation: LabValidation = {
        id: labNextId("LABVAL"), testId: testCase.id,
        findingRef: labClean(input.findingRef, 128),
        category: testCase.category, mode: "safe-local-validation",
        targetScope: "supplied evidence only (no live target)",
        preconditions: testCase.preconditions,
        method: outcome.method, status, evidence,
        evidenceHash: sha256Hex(evidence),
        confidence: status === "confirmed" ? 80
          : status === "not-reproduced" ? 80 : 30,
        at: labNowIso(), limitations: outcome.limitations,
        findingCount: outcome.findings.length,
        matchedRuleIds: outcome.findings.map((f) => f.findingId),
      };
      ws.validations.push(validation);
      return validation;
    })();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const guards = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(
        () => reject(new Error("lab-timeout")), timeoutMs);
      if (input.signal) {
        if (input.signal.aborted) reject(new Error("lab-cancelled"));
        input.signal.addEventListener("abort",
          () => reject(new Error("lab-cancelled")), { once: true });
      }
    });
    try {
      const validation = await Promise.race([work, guards]);
      const execution = testCase.builtin
        ? ws.executions[ws.executions.length - 1]
        : this.recordExecution(ws, {
          id: labNextId("LABEXE"), testCaseId: testCase.id,
          category: "custom", mode: "safe-local-validation",
          status: "completed", startedAt: validation.at,
          finishedAt: labNowIso(), durationMs: Date.now() - started,
          detail: `custom case ${testCase.id}: ${validation.status}`,
          validationId: validation.id, requestsUsed: 0,
        });
      this.audit(ws, role, "test-case.run",
        `${testCase.id} ${validation.status}`);
      return { execution, validation };
    } catch (err) {
      const message = err instanceof Error ? err.message : "error";
      const status: ExecutionStatus = message === "lab-timeout"
        ? "timeout" : message === "lab-cancelled"
        ? "cancelled" : "failed";
      const execution = this.recordExecution(ws, {
        id: labNextId("LABEXE"), testCaseId: testCase.id,
        category: testCase.category, mode: "safe-local-validation",
        status, startedAt: new Date(started).toISOString(),
        finishedAt: labNowIso(), durationMs: Date.now() - started,
        detail: labClean(message, 300), requestsUsed: 0,
      });
      this.audit(ws, role, "test-case.failed",
        `${testCase.id} ${status}`);
      return { execution };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  /** Controlled active test: one safe GET/HEAD through the Phase 17
   * guard stack. Blocked attempts are recorded and send nothing. */
  async runActiveTest(role: LabRole, workspaceId: string, input: {
    url: string; method?: string; authorizationId?: string;
    timeoutMs?: number; signal?: AbortSignal;
    fetchImpl: (url: string, init: Record<string, unknown>) => Promise<{
      status: number; statusText: string;
      headers: { get(name: string): string | null;
        forEach(cb: (v: string, k: string) => void): void };
      text(): Promise<string>;
    }>;
  }): Promise<{ execution: LabExecution;
    result?: { status: number; headers: Record<string, string>;
      redirects: string[]; validation: LabValidation } }> {
    const ws = this.workspace(workspaceId);
    const started = Date.now();
    const verdict = this.evaluateActive(role, workspaceId, input);
    if (!verdict.allowed) {
      const execution = this.recordExecution(ws, {
        id: labNextId("LABEXE"), testCaseId: "LAB-ACTIVE-001",
        category: "active-http", mode: "controlled-active",
        status: "blocked", startedAt: labNowIso(), finishedAt: labNowIso(),
        durationMs: 0, requestsUsed: 0,
        detail: labClean(`blocked: ${verdict.reasons.join("; ")}`, 500),
      });
      this.audit(ws, role, "active.blocked",
        verdict.reasons.join("; ").slice(0, 300));
      return { execution };
    }
    this.checkExecutionBudget(ws);
    const method = (input.method ?? "GET").toUpperCase();
    const timeoutMs = Math.min(
      input.timeoutMs ?? ws.profile.timeoutMs,
      LAB_LIMITS.hardMaxTimeoutMs);
    const request = {
      method, url: input.url, headers: {}, body: null,
    } as Parameters<typeof runActiveTest>[0];
    const work = runActiveTest(request, {
      allowlist: ws.allowlist, authorized: true,
      destructiveAuthorized: false, timeoutMs,
      // Workspace budget above is the enforcing limit; the Phase 17
      // global counter is a second layer with a high ceiling here.
      maxRequests: 100_000,
    }, input.fetchImpl);
    let timer: ReturnType<typeof setTimeout> | undefined;
    const guards = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(
        () => reject(new Error("lab-timeout")), timeoutMs + 1000);
      if (input.signal) {
        if (input.signal.aborted) reject(new Error("lab-cancelled"));
        input.signal.addEventListener("abort",
          () => reject(new Error("lab-cancelled")), { once: true });
      }
    });
    try {
      const res = await Promise.race([work, guards]);
      ws.requestsUsed += 1 + res.redirects.length;
      const headerText = Object.entries(res.headers)
        .map(([k, v]) => `${k}: ${v}`).join("\n");
      const validation = this.validate(role, workspaceId, {
        category: "headers", text: headerText,
        testId: "LAB-ACTIVE-001",
        targetScope: `authorized origin ${new URL(input.url).origin}`,
      });
      validation.mode = "controlled-active";
      const execution = this.recordExecution(ws, {
        id: labNextId("LABEXE"), testCaseId: "LAB-ACTIVE-001",
        category: "active-http", mode: "controlled-active",
        status: "completed",
        startedAt: new Date(started).toISOString(),
        finishedAt: labNowIso(), durationMs: Date.now() - started,
        detail: `${method} ${new URL(input.url).origin} -> ${res.status}`
          + ` (${res.redirects.length} guarded redirects)`,
        validationId: validation.id,
        requestsUsed: 1 + res.redirects.length,
      });
      this.audit(ws, role, "active.run", execution.detail);
      return { execution, result: {
        status: res.status, headers: res.headers,
        redirects: res.redirects, validation } };
    } catch (err) {
      const message = err instanceof Error ? err.message : "error";
      const status: ExecutionStatus = message === "lab-timeout"
        ? "timeout" : message === "lab-cancelled"
        ? "cancelled" : message.startsWith("blocked:")
        ? "blocked" : "failed";
      const execution = this.recordExecution(ws, {
        id: labNextId("LABEXE"), testCaseId: "LAB-ACTIVE-001",
        category: "active-http", mode: "controlled-active",
        status, startedAt: new Date(started).toISOString(),
        finishedAt: labNowIso(), durationMs: Date.now() - started,
        detail: labClean(message, 500), requestsUsed: 0,
      });
      this.audit(ws, role, "active.failed", `${status}: ${message}`);
      return { execution };
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  addBaseline(role: LabRole, workspaceId: string, input: {
    findingRef: string; category: LabCategory;
    severity?: Severity; evidence?: string;
  }): LabBaseline {
    this.require(role, "manage");
    const ws = this.workspace(workspaceId);
    if (ws.baselines.length >= LAB_LIMITS.maxBaselinesPerWorkspace) {
      throw new Error("baseline-limit");
    }
    if (!labClean(input.findingRef, 128)) {
      throw new Error("finding-ref-required");
    }
    const baseline: LabBaseline = {
      id: labNextId("LABBASE"),
      findingRef: labClean(input.findingRef, 128),
      category: input.category,
      severity: input.severity ?? "MEDIUM", state: "open",
      evidenceHash: sha256Hex(labClean(input.evidence, 2000)),
      createdAt: labNowIso(), history: [],
    };
    ws.baselines.push(baseline);
    this.audit(ws, role, "baseline.add", baseline.findingRef);
    return baseline;
  }
  /** Re-run the approved safe check for one baseline. A finding is
   * marked resolved only on a successful not-reproduced validation;
   * inconclusive/not-tested never resolves anything. */
  revalidateBaseline(role: LabRole, workspaceId: string,
    baselineId: string, text: string, name?: string,
  ): { baseline: LabBaseline; validation: LabValidation;
    outcome: LabBaseline["history"][number]["outcome"] } {
    this.require(role, "execute");
    const ws = this.workspace(workspaceId);
    const baseline = ws.baselines.find((b) => b.id === baselineId);
    if (!baseline) throw new Error("baseline-not-found");
    const validation = this.validate(role, workspaceId, {
      category: baseline.category, text, name,
      findingRef: baseline.findingRef,
    });
    let outcome: LabBaseline["history"][number]["outcome"];
    if (validation.status === "confirmed") {
      outcome = baseline.state === "resolved"
        ? "regression" : "still-open";
      baseline.state = "open";
    } else if (validation.status === "not-reproduced") {
      outcome = "resolved";
      baseline.state = "resolved";
    } else {
      outcome = "inconclusive"; // state unchanged, never auto-resolved
    }
    baseline.history.push({
      at: validation.at, status: validation.status, outcome,
      validationId: validation.id,
    });
    baseline.evidenceHash = validation.evidenceHash;
    this.audit(ws, role, "baseline.revalidate",
      `${baseline.findingRef} ${outcome}`);
    return { baseline, validation, outcome };
  }
  runRegression(role: LabRole, workspaceId: string,
    inputs: Partial<Record<LabCategory, string>>,
  ): Array<{ baselineId: string; findingRef: string;
    outcome: string }> {
    this.require(role, "execute");
    const ws = this.workspace(workspaceId);
    const results: Array<{ baselineId: string; findingRef: string;
      outcome: string }> = [];
    for (const baseline of ws.baselines) {
      const text = inputs[baseline.category];
      if (text === undefined) {
        results.push({ baselineId: baseline.id,
          findingRef: baseline.findingRef,
          outcome: "not-tested (no input supplied)" });
        continue;
      }
      const { outcome } = this.revalidateBaseline(
        role, workspaceId, baseline.id, text);
      results.push({ baselineId: baseline.id,
        findingRef: baseline.findingRef, outcome });
    }
    this.audit(ws, role, "regression.run",
      `${results.length} baselines checked`);
    return results;
  }

  requestApproval(role: LabRole, workspaceId: string, input: {
    kind: LabApproval["kind"]; detail: string;
  }): LabApproval {
    this.require(role, "execute");
    const ws = this.workspace(workspaceId);
    const approval: LabApproval = {
      id: labNextId("LABAPR"), kind: input.kind,
      detail: labClean(input.detail, 500), requestedBy: role,
      requestedAt: labNowIso(), status: "pending",
    };
    ws.approvals.push(approval);
    this.audit(ws, role, "approval.request", input.kind);
    return approval;
  }
  decideApproval(role: LabRole, workspaceId: string,
    approvalId: string, approve: boolean): LabApproval {
    this.require(role, "authorize");
    const ws = this.workspace(workspaceId);
    const approval = ws.approvals.find((a) => a.id === approvalId);
    if (!approval) throw new Error("approval-not-found");
    if (approval.status !== "pending") {
      throw new Error("approval-already-decided");
    }
    approval.status = approve ? "approved" : "rejected";
    approval.decidedBy = role;
    approval.decidedAt = labNowIso();
    this.audit(ws, role, "approval.decide",
      `${approvalId} ${approval.status}`);
    return approval;
  }

  /** Safe cleanup: removes only old finished executions. Datasets,
   * baselines, validations and audit history are preserved. */
  cleanup(role: LabRole, workspaceId: string,
    olderThanDays = 90): { removedExecutions: number } {
    this.require(role, "cleanup");
    const ws = this.workspace(workspaceId);
    const cutoff = Date.now() - olderThanDays * 86_400_000;
    const before = ws.executions.length;
    ws.executions = ws.executions.filter((e) =>
      Date.parse(e.finishedAt) >= cutoff
      || e.status === "pending-approval");
    const removedExecutions = before - ws.executions.length;
    this.audit(ws, role, "workspace.cleanup",
      `${removedExecutions} old executions removed`);
    return { removedExecutions };
  }
  deleteWorkspace(role: LabRole, workspaceId: string): void {
    this.require(role, "cleanup");
    const ws = this.workspace(workspaceId);
    if (ws.lifecycle !== "archived") {
      throw new Error("archive-workspace-before-delete");
    }
    this.workspaces = this.workspaces.filter(
      (w) => w.id !== workspaceId);
  }

  summary(): LabSummary {
    let executions = 0, failed = 0, blocked = 0;
    let pendingApprovals = 0, regressions = 0;
    let verifiedFindings = 0, datasets = 0, datasetBytes = 0;
    let requestsUsed = 0, customCases = 0;
    for (const ws of this.workspaces) {
      executions += ws.executions.length;
      failed += ws.executions.filter((e) =>
        e.status === "failed" || e.status === "timeout").length;
      blocked += ws.executions.filter(
        (e) => e.status === "blocked").length;
      pendingApprovals += ws.approvals.filter(
        (a) => a.status === "pending").length;
      regressions += ws.baselines.filter((b) =>
        b.history.some((h) => h.outcome === "regression")).length;
      verifiedFindings += ws.validations.filter(
        (v) => v.status === "confirmed").length;
      datasets += ws.datasets.length;
      datasetBytes += ws.datasets.reduce(
        (s, d) => s + d.sizeBytes, 0);
      requestsUsed += ws.requestsUsed;
      customCases += ws.customCases.length;
    }
    return {
      workspaces: this.workspaces.length,
      testCases: LAB_TEST_CASES.length + customCases,
      executions, failed, blocked, pendingApprovals, regressions,
      verifiedFindings, datasets, datasetBytes, requestsUsed,
      empty: this.workspaces.length === 0,
    };
  }
  workspaceSummary(workspaceId: string): Record<string, unknown> {
    const ws = this.workspace(workspaceId);
    return {
      id: ws.id, name: ws.name, lifecycle: ws.lifecycle,
      objective: ws.objective, environment: ws.environment,
      profile: ws.profile, allowlist: ws.allowlist,
      authorizations: ws.authorizations.length,
      datasets: ws.datasets.length,
      customCases: ws.customCases.length,
      validations: ws.validations.length,
      executions: ws.executions.length,
      baselines: ws.baselines.length,
      openBaselines: ws.baselines.filter(
        (b) => b.state === "open").length,
      pendingApprovals: ws.approvals.filter(
        (a) => a.status === "pending").length,
      requestsUsed: ws.requestsUsed,
      isolation: "application-layer workspace separation "
        + "(not OS isolation)",
    };
  }

  serialize(): string {
    return JSON.stringify({ version: 1, workspaces: this.workspaces });
  }
  static deserialize(text: string): LabStore {
    const store = new LabStore();
    let parsed: unknown;
    try { parsed = JSON.parse(text); } catch { return store; }
    const workspaces = (parsed as { workspaces?: unknown[] })
      ?.workspaces;
    if (!Array.isArray(workspaces)) return store;
    for (const raw of workspaces.slice(0, LAB_LIMITS.maxWorkspaces)) {
      const ws = raw as LabWorkspace;
      if (!ws || typeof ws.id !== "string"
        || typeof ws.name !== "string") continue;
      ws.allowlist = Array.isArray(ws.allowlist) ? ws.allowlist : [];
      ws.authorizations = Array.isArray(ws.authorizations)
        ? ws.authorizations : [];
      ws.datasets = Array.isArray(ws.datasets) ? ws.datasets : [];
      ws.customCases = Array.isArray(ws.customCases)
        ? ws.customCases.filter((c) => {
          try { validateCustomTestCase(c); return true; }
          catch { return false; }
        }) : [];
      ws.validations = Array.isArray(ws.validations)
        ? ws.validations : [];
      ws.executions = (Array.isArray(ws.executions)
        ? ws.executions : []).map((e) =>
        // Recovery: a run left pending by a closed app is
        // interrupted, never silently completed.
        e.status === "pending-approval"
          ? { ...e, status: "interrupted" as ExecutionStatus } : e);
      ws.baselines = Array.isArray(ws.baselines) ? ws.baselines : [];
      ws.approvals = Array.isArray(ws.approvals) ? ws.approvals : [];
      ws.audit = Array.isArray(ws.audit) ? ws.audit : [];
      ws.requestsUsed = Number(ws.requestsUsed ?? 0);
      store.workspaces.push(ws);
    }
    return store;
  }
}

export function labReportData(store: LabStore,
  workspaceId?: string): Record<string, unknown> {
  const workspaces = workspaceId
    ? [store.workspace(workspaceId)] : store.workspaces;
  return {
    report: "SafePhone BD Security Testing Laboratory",
    version: "2.0.0", generatedAt: labNowIso(),
    summary: store.summary(),
    limitations: LAB_LIMITATIONS,
    pdfSupported: false,
    note: "Research records only; not certification or formal "
      + "penetration-testing assurance. PDF export is not supported "
      + "by this static architecture; use JSON/CSV/Markdown.",
    workspaces: workspaces.map((ws) => ({
      ...store.workspaceSummary(ws.id),
      authorizedScope: ws.authorizations.map((a) => ({
        origin: a.targetOrigin, scope: a.scope,
        authorizedBy: a.authorizedBy, expiresAt: a.expiresAt,
        revoked: a.revoked,
      })),
      datasets: ws.datasets,
      validations: ws.validations,
      executions: ws.executions,
      baselines: ws.baselines,
      approvals: ws.approvals,
      auditEntries: ws.audit.length,
      auditChainValid: store.verifyAuditChain(ws.id),
    })),
  };
}
export function labReportCsv(store: LabStore,
  workspaceId?: string): string {
  const workspaces = workspaceId
    ? [store.workspace(workspaceId)] : store.workspaces;
  const esc = (v: unknown): string =>
    `"${String(v ?? "").replace(/"/g, '""')}"`;
  const rows = [[
    "workspace", "validation_id", "test_id", "category", "mode",
    "status", "finding_ref", "confidence", "at", "evidence_hash",
  ].join(",")];
  for (const ws of workspaces) {
    for (const v of ws.validations) {
      rows.push([ws.name, v.id, v.testId, v.category, v.mode,
        v.status, v.findingRef, v.confidence, v.at, v.evidenceHash,
      ].map(esc).join(","));
    }
  }
  return rows.join("\n") + "\n";
}
export function labReportMarkdown(store: LabStore,
  workspaceId?: string): string {
  const data = labReportData(store, workspaceId);
  const summary = store.summary();
  const lines: string[] = [
    "# SafePhone BD — Security Testing Laboratory Report",
    "",
    `Generated: ${String(data.generatedAt)} · Version 2.0.0`,
    "",
    "Research records only; not certification or formal "
      + "penetration-testing assurance.",
    "",
    "## Summary (from persisted records)",
    "",
    `- Workspaces: ${summary.workspaces}`,
    `- Registered test cases: ${summary.testCases}`,
    `- Executions: ${summary.executions} `
      + `(failed/timeout ${summary.failed}, blocked ${summary.blocked})`,
    `- Verified (confirmed) findings: ${summary.verifiedFindings}`,
    `- Regressions: ${summary.regressions}`,
    `- Pending approvals: ${summary.pendingApprovals}`,
    `- Datasets: ${summary.datasets} (${summary.datasetBytes} bytes)`,
    `- Active requests used: ${summary.requestsUsed}`,
    "",
  ];
  const workspaces = workspaceId
    ? [store.workspace(workspaceId)] : store.workspaces;
  for (const ws of workspaces) {
    lines.push(`## Workspace: ${ws.name}`, "",
      `- Objective: ${ws.objective || "(not recorded)"}`,
      `- Lifecycle: ${ws.lifecycle}`,
      "- Isolation: application-layer workspace separation "
        + "(not OS isolation)",
      `- Allowlisted origins: ${ws.allowlist.join(", ") || "none"}`,
      "", "### Authorized scope", "");
    if (!ws.authorizations.length) {
      lines.push("No authorization records; active testing is blocked.",
        "");
    }
    for (const auth of ws.authorizations) {
      lines.push(`- ${auth.targetOrigin} — ${auth.scope} `
        + `(by ${auth.authorizedBy}, expires ${auth.expiresAt}`
        + `${auth.revoked ? ", REVOKED" : ""})`);
    }
    lines.push("", "### Methodology", "",
      "Static analysis and safe local validation reuse the existing "
      + "offline engines over supplied evidence. Controlled active "
      + "testing is one safe GET/HEAD to an allowlisted, explicitly "
      + "authorized origin through the Phase 17 guard stack. Samples "
      + "are never executed.", "",
      "### Validation results", "");
    if (!ws.validations.length) {
      lines.push("No validations recorded.", "");
    }
    for (const v of ws.validations) {
      lines.push(`- ${v.id} ${v.testId} [${v.category}/${v.mode}] `
        + `${v.status} (confidence ${v.confidence}%) — ${v.method}`);
    }
    lines.push("", "### Regression status", "");
    if (!ws.baselines.length) lines.push("No baselines recorded.", "");
    for (const b of ws.baselines) {
      const last = b.history[b.history.length - 1];
      lines.push(`- ${b.findingRef} [${b.category}] ${b.state}`
        + (last ? ` (last: ${last.outcome} at ${last.at})` : ""));
    }
    lines.push("", "### False-positive considerations", "",
      "Confirmed means the supplied evidence triggered the existing "
      + "engine rule; not-reproduced means the supplied input did not "
      + "trigger it. Neither proves live-target safety. Review "
      + "evidence and limitations per validation.", "",
      "### Remediation guidance", "",
      "Use each validation's matched rule ids with the originating "
      + "tool's remediation text, then revalidate with fresh evidence; "
      + "a baseline resolves only on a successful not-reproduced run.",
      "");
  }
  lines.push("## Limitations", "",
    ...LAB_LIMITATIONS.map((l) => `- ${l}`), "");
  return lines.join("\n");
}
