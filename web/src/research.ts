/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { redact, ENGINE_VERSION } from "./tools.js";
import { RULES } from "./source.js";
import { JAVA_RULES } from "./java.js";
import { KOTLIN_RULES } from "./kotlin.js";
import { JSTS_RULES } from "./jsts.js";
import { PYTHON_RULES } from "./python.js";
import { PHP_RULES } from "./php.js";
import { GO_RULES } from "./go.js";
import { CXX_RULES } from "./cxx.js";
import { RUST_RULES } from "./rust.js";
import { CSHARP_RULES } from "./csharp.js";
import { SWIFT_RULES } from "./swift.js";
import { DART_RULES } from "./dart.js";
import { RUBY_RULES } from "./ruby.js";
import { SQL_RULES } from "./sql.js";
import { BASH_RULES } from "./bash.js";
import {
  compareVersions, isCveId, parseCwe, sha256Hex,
} from "./intel.js";
import type { IntelStore } from "./intel.js";
import type { Role } from "./risk.js";
import type { AnalysisResult, Finding, Severity } from "./types.js";

/** Phase 23 — Advanced Security Research & Continuous Validation.
 *
 * Local-first research workspace: isolated projects, a structured
 * (data-only) custom detection-rule language, regression/baseline
 * comparison, vulnerability research records, correlation against
 * the user-imported Phase 16 intel dataset, and local cancellable
 * automation jobs. No LLM, no paid API, no cloud, no network.
 *
 * Safety/honesty rules (enforced in code and tests):
 * - Custom rules are validated structured JSON. They are NEVER
 *   executed as code: no eval, no Function constructor, no script
 *   loading. Conditions are interpreted by the bounded evaluator
 *   below, and regular expressions pass length/complexity caps and
 *   dangerous-construct rejection before use.
 * - CVE identifiers are never invented. A user-entered CVE id is
 *   format-validated and labelled "unverified" unless it matches a
 *   record in the user's imported intel dataset.
 * - No scanning and no hidden background network activity. Every
 *   job is user-started, local, cancellable and resource-bounded;
 *   "scheduled" means queued inside the open app only.
 * - Shipped state is empty: no fabricated research, vulnerability
 *   or intelligence records. */

export const RESEARCH_LIMITS = {
  maxProjects: 50,
  maxRulesPerProject: 500,
  maxSnapshotsPerProject: 100,
  maxFindingsPerSnapshot: 2000,
  maxRecordsPerProject: 1000,
  maxJobs: 100,
  maxRuleBytes: 64 * 1024,
  maxPackBytes: 1024 * 1024,
  maxSampleBytes: 256 * 1024,
  maxRegexInputChars: 64 * 1024,
  maxRegexLength: 200,
  maxConditionDepth: 5,
  maxConditions: 64,
  maxTextChars: 20000,
} as const;

export type RuleCategory = "static" | "behavioral-indicator"
  | "file-metadata" | "network" | "http" | "source" | "dependency"
  | "apk" | "config";
export const RULE_CATEGORIES: RuleCategory[] = [
  "static", "behavioral-indicator", "file-metadata", "network",
  "http", "source", "dependency", "apk", "config",
];

export type ConditionOp = "contains" | "not-contains" | "equals"
  | "regex" | "present" | "absent" | "gt" | "lt" | "version-lt"
  | "version-in-range" | "in";
export const CONDITION_OPS: ConditionOp[] = [
  "contains", "not-contains", "equals", "regex", "present",
  "absent", "gt", "lt", "version-lt", "version-in-range", "in",
];

/** Fields a condition may read. Anything else is rejected. */
export const RULE_FIELDS = [
  "text", "header", "file.name", "file.type", "file.size",
  "file.entropy", "dependency.name", "dependency.version",
  "dependency.ecosystem", "manifest.package", "manifest.debuggable",
  "manifest.allowBackup", "manifest.exported", "manifest.permission",
  "finding.id", "finding.severity", "finding.category",
  "finding.evidence", "config.key", "config.value",
] as const;

export interface RuleCondition {
  field: string;
  /** For header/config.key style fields: the specific name. */
  name?: string;
  op: ConditionOp;
  value?: string;
}
export interface RuleGroup {
  all?: RuleNode[];
  any?: RuleNode[];
  not?: RuleNode;
}
export type RuleNode = RuleCondition | RuleGroup;

export interface DetectionRule {
  id: string;
  version: string;
  title: string;
  description: string;
  category: RuleCategory;
  severity: Severity;
  confidence: number;
  enabled: boolean;
  status: "active" | "deprecated";
  condition: RuleNode;
  evidenceRequirement: string;
  falsePositiveNotes: string;
  remediation: string;
  cwe?: string;
  createdAt: string;
  updatedAt: string;
}

export interface Suppression {
  id: string;
  ruleId: string;
  /** Optional fingerprint/reference the suppression applies to. */
  reference?: string;
  reason: string;
  expiresAt: string;
  createdAt: string;
}

export type SampleKind = "headers" | "text" | "source" | "manifest"
  | "findings" | "file-metadata" | "dependency" | "apk" | "config";
export interface RuleSample {
  kind: SampleKind;
  text?: string;
  fields?: Record<string, string | number | boolean>;
  headers?: Record<string, string>;
  dependencies?: Array<{ name: string; version: string; ecosystem?: string }>;
  findings?: Finding[];
}

const RS_SEVERITIES: Severity[] = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
const RULE_ID_RE = /^[A-Z][A-Z0-9]{1,15}-[0-9]{1,6}$/;
const SEMVER_RE = /^\d+\.\d+\.\d+$/;

function rsIsRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}
function rsText(v: unknown, max = 2000): string {
  return typeof v === "string" ? v.slice(0, max) : "";
}
function rsNow(): string { return new Date().toISOString(); }
let rsSeq = 0;
function rsId(prefix: string): string {
  rsSeq += 1;
  return `${prefix}-${Date.now().toString(36)}-${rsSeq}`;
}

/* ---------------- regex safety ---------------- */

/** Reject regexes that are oversized or carry classic ReDoS shapes:
 * nested quantifiers, quantified alternation groups, backreferences
 * and lookarounds. This is a conservative guard, not a proof; the
 * evaluator additionally caps the input length it will scan. */
export function rsRegexProblem(pattern: string): string | null {
  if (!pattern) return "regex is empty";
  if (pattern.length > RESEARCH_LIMITS.maxRegexLength) {
    return `regex exceeds ${RESEARCH_LIMITS.maxRegexLength} characters`;
  }
  if (/\\[1-9]/.test(pattern)) return "backreferences are not allowed";
  if (/\(\?<?[=!]/.test(pattern)) return "lookarounds are not allowed";
  if (/\([^)]*[+*][^)]*\)\s*(?:[+*]|\{\d)/.test(pattern)) {
    return "nested quantifiers are not allowed";
  }
  if (/\([^)]*\|[^)]*\)\s*(?:[+*]|\{\d)/.test(pattern)) {
    return "quantified alternation groups are not allowed";
  }
  if ((pattern.match(/[+*]|\{\d+,\d*\}/g) ?? []).length > 12) {
    return "too many quantifiers";
  }
  try {
    new RegExp(pattern);
  } catch {
    return "regex does not compile";
  }
  return null;
}

/* ---------------- rule validation ---------------- */

export interface RuleValidation { ok: boolean; errors: string[] }

function rsValidateNode(
  node: unknown, depth: number, counter: { n: number }, errors: string[],
): void {
  if (depth > RESEARCH_LIMITS.maxConditionDepth) {
    errors.push(`condition nesting exceeds depth ${RESEARCH_LIMITS.maxConditionDepth}`);
    return;
  }
  if (!rsIsRecord(node)) { errors.push("condition must be an object"); return; }
  const groupKeys = ["all", "any", "not"].filter((k) => k in node);
  if (groupKeys.length > 1) {
    errors.push("a group may use only one of all/any/not");
    return;
  }
  if (groupKeys.length === 1) {
    const key = groupKeys[0];
    if (key === "not") {
      rsValidateNode(node.not, depth + 1, counter, errors);
      return;
    }
    const list = node[key];
    if (!Array.isArray(list) || !list.length) {
      errors.push(`"${key}" must be a non-empty array`);
      return;
    }
    for (const child of list) rsValidateNode(child, depth + 1, counter, errors);
    return;
  }
  counter.n += 1;
  if (counter.n > RESEARCH_LIMITS.maxConditions) {
    errors.push(`more than ${RESEARCH_LIMITS.maxConditions} conditions`);
    return;
  }
  const field = rsText(node.field, 64);
  if (!(RULE_FIELDS as readonly string[]).includes(field)) {
    errors.push(`unknown field "${field}"`);
  }
  const op = rsText(node.op, 32);
  if (!(CONDITION_OPS as string[]).includes(op)) {
    errors.push(`unknown operator "${op}"`);
  }
  const value = typeof node.value === "string" ? node.value : undefined;
  if (op !== "present" && op !== "absent" && value === undefined) {
    errors.push(`operator "${op}" requires a value`);
  }
  if (value !== undefined && value.length > 1000) {
    errors.push("condition value exceeds 1000 characters");
  }
  if (op === "regex" && value !== undefined) {
    const problem = rsRegexProblem(value);
    if (problem) errors.push(problem);
  }
  if (node.name !== undefined && typeof node.name !== "string") {
    errors.push("condition name must be a string");
  }
}

export function validateRule(raw: unknown): RuleValidation {
  const errors: string[] = [];
  if (!rsIsRecord(raw)) return { ok: false, errors: ["rule must be an object"] };
  const bytes = JSON.stringify(raw).length;
  if (bytes > RESEARCH_LIMITS.maxRuleBytes) {
    errors.push(`rule exceeds ${RESEARCH_LIMITS.maxRuleBytes} bytes`);
  }
  if (!RULE_ID_RE.test(rsText(raw.id, 32))) {
    errors.push('id must look like "CUSTOM-001"');
  }
  if (!SEMVER_RE.test(rsText(raw.version, 16))) {
    errors.push("version must be semver (x.y.z)");
  }
  if (!rsText(raw.title).trim()) errors.push("title is required");
  if (!(RULE_CATEGORIES as string[]).includes(rsText(raw.category, 32))) {
    errors.push("unknown category");
  }
  if (!(RS_SEVERITIES as string[]).includes(rsText(raw.severity, 16))) {
    errors.push("unknown severity");
  }
  const confidence = raw.confidence;
  if (typeof confidence !== "number" || confidence < 0 || confidence > 100) {
    errors.push("confidence must be 0-100");
  }
  if (raw.status !== undefined && raw.status !== "active"
    && raw.status !== "deprecated") {
    errors.push("status must be active or deprecated");
  }
  if (raw.cwe !== undefined && !parseCwe(raw.cwe)) {
    errors.push("cwe must look like CWE-79");
  }
  if (raw.condition === undefined) {
    errors.push("condition is required");
  } else {
    rsValidateNode(raw.condition, 0, { n: 0 }, errors);
  }
  return { ok: errors.length === 0, errors };
}

export function normalizeRule(raw: Record<string, unknown>): DetectionRule {
  const now = rsNow();
  return {
    id: rsText(raw.id, 32),
    version: rsText(raw.version, 16),
    title: rsText(raw.title, 200),
    description: rsText(raw.description),
    category: rsText(raw.category, 32) as RuleCategory,
    severity: rsText(raw.severity, 16) as Severity,
    confidence: Math.round(Number(raw.confidence) || 0),
    enabled: raw.enabled !== false,
    status: raw.status === "deprecated" ? "deprecated" : "active",
    condition: raw.condition as RuleNode,
    evidenceRequirement: rsText(raw.evidenceRequirement),
    falsePositiveNotes: rsText(raw.falsePositiveNotes),
    remediation: rsText(raw.remediation),
    cwe: parseCwe(raw.cwe) ?? undefined,
    createdAt: rsText(raw.createdAt, 40) || now,
    updatedAt: now,
  };
}

/* ---------------- sample normalization + evaluation ---------------- */

export interface NormalizedSample {
  text: string;
  headers: Record<string, string>;
  fields: Record<string, string>;
  dependencies: Array<{ name: string; version: string; ecosystem: string }>;
  findings: Finding[];
}

export function normalizeSample(sample: RuleSample): NormalizedSample {
  const text = (sample.text ?? "").slice(0, RESEARCH_LIMITS.maxSampleBytes);
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(sample.headers ?? {})) {
    headers[k.toLowerCase()] = String(v).slice(0, 2000);
  }
  if (sample.kind === "headers" && text) {
    for (const line of text.split(/\r?\n/).slice(0, 500)) {
      const at = line.indexOf(":");
      if (at > 0) {
        headers[line.slice(0, at).trim().toLowerCase()] =
          line.slice(at + 1).trim().slice(0, 2000);
      }
    }
  }
  const fields: Record<string, string> = {};
  for (const [k, v] of Object.entries(sample.fields ?? {})) {
    fields[k] = String(v).slice(0, 2000);
  }
  const dependencies = (sample.dependencies ?? []).slice(0, 5000).map((d) => ({
    name: String(d.name).slice(0, 200),
    version: String(d.version).slice(0, 100),
    ecosystem: String(d.ecosystem ?? "").slice(0, 50),
  }));
  if ((sample.kind === "manifest" || sample.kind === "dependency")
    && text && !dependencies.length) {
    for (const line of text.split(/\r?\n/).slice(0, 5000)) {
      const m = line.trim().match(/^([A-Za-z0-9@][\w@./:-]*?)[@\s=]+v?([0-9][\w.+-]*)$/);
      if (m) dependencies.push({ name: m[1], version: m[2], ecosystem: "" });
    }
  }
  let findings = (sample.findings ?? []).slice(0, 2000);
  if (sample.kind === "findings" && text && !findings.length) {
    try {
      const parsed = JSON.parse(text) as unknown;
      const list = Array.isArray(parsed)
        ? parsed
        : rsIsRecord(parsed) && Array.isArray(parsed.findings)
          ? parsed.findings : [];
      findings = list.filter(rsIsRecord).slice(0, 2000) as unknown as Finding[];
    } catch { findings = []; }
  }
  return { text, headers, fields, dependencies, findings };
}

function rsFieldValues(cond: RuleCondition, s: NormalizedSample): string[] {
  switch (cond.field) {
    case "text": return s.text ? [s.text] : [];
    case "header": {
      const name = (cond.name ?? "").toLowerCase();
      return name && s.headers[name] !== undefined ? [s.headers[name]] : [];
    }
    case "dependency.name": return s.dependencies.map((d) => d.name);
    case "dependency.version": return s.dependencies.map((d) => d.version);
    case "dependency.ecosystem": return s.dependencies.map((d) => d.ecosystem);
    case "finding.id": return s.findings.map((f) => String(f.findingId ?? ""));
    case "finding.severity": return s.findings.map((f) => String(f.severity ?? ""));
    case "finding.category": return s.findings.map((f) => String(f.category ?? ""));
    case "finding.evidence": return s.findings.map((f) => String(f.evidence ?? ""));
    case "config.key": return Object.keys(s.fields);
    case "config.value": {
      const name = cond.name ?? "";
      return name && s.fields[name] !== undefined ? [s.fields[name]] : [];
    }
    default: {
      const v = s.fields[cond.field];
      return v === undefined ? [] : [v];
    }
  }
}

function rsVersionInRange(version: string, range: string): boolean {
  const parts = range.trim().split(/\s+/).filter(Boolean).slice(0, 4);
  if (!parts.length) return false;
  return parts.every((part) => {
    const m = part.match(/^(>=|<=|>|<|=)?v?(.+)$/);
    if (!m) return false;
    const cmp = compareVersions(version, m[2]);
    switch (m[1] ?? "=") {
      case ">=": return cmp >= 0;
      case "<=": return cmp <= 0;
      case ">": return cmp > 0;
      case "<": return cmp < 0;
      default: return cmp === 0;
    }
  });
}

function rsEvalCondition(cond: RuleCondition, s: NormalizedSample): boolean {
  const values = rsFieldValues(cond, s);
  const value = cond.value ?? "";
  switch (cond.op) {
    case "present": return values.length > 0 && values.some((v) => v !== "");
    case "absent": return values.length === 0 || values.every((v) => v === "");
    case "contains":
      return values.some((v) => v.toLowerCase().includes(value.toLowerCase()));
    case "not-contains":
      return values.length > 0
        && values.every((v) => !v.toLowerCase().includes(value.toLowerCase()));
    case "equals":
      return values.some((v) => v.toLowerCase() === value.toLowerCase());
    case "in": {
      const options = value.split(",").map((x) => x.trim().toLowerCase());
      return values.some((v) => options.includes(v.toLowerCase()));
    }
    case "regex": {
      if (rsRegexProblem(value)) return false;
      const re = new RegExp(value, "i");
      return values.some((v) =>
        re.test(v.slice(0, RESEARCH_LIMITS.maxRegexInputChars)));
    }
    case "gt": return values.some((v) => Number(v) > Number(value));
    case "lt": return values.some((v) => Number(v) < Number(value));
    case "version-lt":
      return values.some((v) => compareVersions(v, value) < 0);
    case "version-in-range":
      return values.some((v) => rsVersionInRange(v, value));
    default: return false;
  }
}

function rsEvalNode(node: RuleNode, s: NormalizedSample, depth: number): boolean {
  if (depth > RESEARCH_LIMITS.maxConditionDepth) return false;
  const group = node as RuleGroup;
  if (group.all) return group.all.every((n) => rsEvalNode(n, s, depth + 1));
  if (group.any) return group.any.some((n) => rsEvalNode(n, s, depth + 1));
  if (group.not) return !rsEvalNode(group.not, s, depth + 1);
  return rsEvalCondition(node as RuleCondition, s);
}

export interface RuleRunResult {
  ruleId: string;
  matched: boolean;
  suppressed: boolean;
  suppressionReason?: string;
  finding?: Finding;
}

export function evaluateRule(
  rule: DetectionRule, sample: RuleSample,
  suppressions: Suppression[] = [], now: Date = new Date(),
): RuleRunResult {
  const validation = validateRule(rule);
  if (!validation.ok) {
    throw new Error(`invalid rule ${rule.id}: ${validation.errors.join("; ")}`);
  }
  if (!rule.enabled || rule.status === "deprecated") {
    return { ruleId: rule.id, matched: false, suppressed: false };
  }
  const normalized = normalizeSample(sample);
  const matched = rsEvalNode(rule.condition, normalized, 0);
  if (!matched) return { ruleId: rule.id, matched: false, suppressed: false };
  const active = suppressions.find((sup) => sup.ruleId === rule.id
    && Date.parse(sup.expiresAt) > now.getTime());
  if (active) {
    return {
      ruleId: rule.id, matched: true, suppressed: true,
      suppressionReason: active.reason,
    };
  }
  const finding: Finding = {
    findingId: rule.id,
    scannerId: "safephone-research",
    category: rule.category,
    severity: rule.severity,
    confidence: rule.confidence,
    reference: { kind: sample.kind, value: rule.id },
    evidence: redact(
      `custom rule ${rule.id} v${rule.version} matched ${sample.kind} sample`
      + (rule.evidenceRequirement
        ? `; evidence required: ${rule.evidenceRequirement}` : "")),
    explanation: {
      bn: rule.description || rule.title,
      en: rule.description || rule.title,
    },
    remediation: {
      bn: rule.remediation || "Review the matched evidence manually.",
      en: rule.remediation || "Review the matched evidence manually.",
    },
    engineVersion: ENGINE_VERSION,
    ruleId: rule.id,
    verification: "POTENTIAL",
    cwe: rule.cwe,
    firstDetectedAt: now.toISOString(),
    lastDetectedAt: now.toISOString(),
  };
  return { ruleId: rule.id, matched: true, suppressed: false, finding };
}

export function runRules(
  rules: DetectionRule[], sample: RuleSample,
  suppressions: Suppression[] = [],
): AnalysisResult {
  const findings: Finding[] = [];
  for (const rule of rules.slice(0, RESEARCH_LIMITS.maxRulesPerProject)) {
    const result = evaluateRule(rule, sample, suppressions);
    if (result.finding) findings.push(result.finding);
  }
  return {
    schemaVersion: "1.0.0",
    scannerId: "safephone-research",
    engineVersion: ENGINE_VERSION,
    summary: { findingCount: findings.length },
    findings,
    generatedAt: rsNow(),
    details: { sampleKind: sample.kind, rulesEvaluated: String(rules.length) },
  };
}

/* ---------------- built-in rule catalog (real counts) ---------------- */

export interface RuleFamilyInfo {
  family: string;
  category: RuleCategory;
  count: number;
  source: string;
  note: string;
}

/** Counts are taken from the actual registries/ID ranges shipped in
 * this build — HDR registry (37), analyzer RULES (live array), and
 * the documented ID ranges of the other engines. */
export function builtinRuleCatalog(): RuleFamilyInfo[] {
  return [
    { family: "HDR", category: "http", count: 37, source: "schema/hdr-rules.json", note: "HTTP header / web configuration rules HDR-000…036" },
    { family: "SRC", category: "source", count: RULES.length, source: "web/src/source.ts RULES", note: "Legacy token-aware source rule IDs, preserved inside the AST engines (Java Phase 42, Kotlin/Android Phase 43, JS/TS Phase 44, Python Phase 45, PHP Phase 46, Go Phase 47, C/C++ Phase 48, Rust Phase 49, C# Phase 50, Swift Phase 51, Dart/Flutter Phase 52, Ruby/Rails Phase 53, SQL/database Phase 54, Bash/POSIX Shell Phase 55 — all 16 languages AST-based; token rules remain only as labelled parse-failure fallback)" },
    { family: "JAVA", category: "source", count: JAVA_RULES.length, source: "web/src/java.ts JAVA_RULES", note: "Java AST + taint + Spring + dependency rules (Phase 42); includes 12 upgraded SRC IDs also listed in SRC family" },
    { family: "KOTLIN", category: "source", count: KOTLIN_RULES.length, source: "web/src/kotlin.ts KOTLIN_RULES", note: "Kotlin AST + taint + Android manifest/source + Gradle dependency rules (Phase 43); includes 11 upgraded SRC IDs also listed in SRC family" },
    { family: "JSTS", category: "source", count: JSTS_RULES.length, source: "web/src/jsts.ts JSTS_RULES", note: "JS/TS AST + taint + framework + npm dependency rules (Phase 44); includes 12 upgraded SRC IDs also listed in SRC family" },
    { family: "PYTHON", category: "source", count: PYTHON_RULES.length, source: "web/src/python.ts PYTHON_RULES", note: "Python AST + taint + Django/Flask/FastAPI + dependency rules (Phase 45); includes 12 upgraded SRC IDs also listed in SRC family" },
    { family: "PHP", category: "source", count: PHP_RULES.length, source: "web/src/php.ts PHP_RULES", note: "PHP AST + taint + Laravel/Symfony/WordPress + Composer rules (Phase 46); includes 12 upgraded SRC IDs also listed in SRC family" },
    { family: "GO", category: "source", count: GO_RULES.length, source: "web/src/go.ts GO_RULES", note: "Go AST + flow-sensitive data-flow (SSA-like) + taint + net/http/Gin/Echo/Fiber + go.mod rules (Phase 47); includes 10 upgraded SRC IDs also listed in SRC family" },
    { family: "CXX", category: "source", count: CXX_RULES.length, source: "web/src/cxx.ts CXX_RULES", note: "C/C++ AST + memory-lifecycle/buffer/taint data-flow + concurrency/JNI/build-hardening rules (Phase 48); includes 9 upgraded SRC IDs also listed in SRC family" },
    { family: "RUST", category: "source", count: RUST_RULES.length, source: "web/src/rust.ts RUST_RULES", note: "Rust AST + flow-sensitive AST data-flow + unsafe/FFI/concurrency audit + framework/Cargo rules (Phase 49); includes 8 upgraded SRC IDs also listed in SRC family" },
    { family: "CSHARP", category: "source", count: CSHARP_RULES.length, source: "web/src/csharp.ts CSHARP_RULES", note: "C# AST + flow-sensitive AST data-flow + ASP.NET Core/EF Core/ADO.NET/Dapper + NuGet/config rules (Phase 50); includes 11 upgraded SRC IDs also listed in SRC family" },
    { family: "SWIFT", category: "source", count: SWIFT_RULES.length, source: "web/src/swift.ts SWIFT_RULES", note: "Swift AST + flow-sensitive AST data-flow + iOS/macOS config + SPM/CocoaPods/Carthage/Xcode rules (Phase 51); includes 9 upgraded SRC IDs also listed in SRC family" },
    { family: "DART", category: "source", count: DART_RULES.length, source: "web/src/dart.ts DART_RULES", note: "Dart AST + flow-sensitive AST data-flow + Flutter platform config + pub/Gradle/CocoaPods rules (Phase 52); includes 9 upgraded SRC IDs also listed in SRC family" },
    { family: "RUBY", category: "source", count: RUBY_RULES.length, source: "web/src/ruby.ts RUBY_RULES", note: "Ruby AST + flow-sensitive AST data-flow + Rails/Sinatra/Hanami/Grape/Roda/Rack + ERB + gem supply-chain rules (Phase 53); includes 10 upgraded SRC IDs also listed in SRC family" },
    { family: "SQL", category: "source", count: SQL_RULES.length, source: "web/src/sql.ts SQL_RULES", note: "SQL dialect-aware AST (PostgreSQL/MySQL/MariaDB-subset/SQLite/T-SQL/Oracle) + privilege/config/migration/backup rules (Phase 54); SQL never executed, no database connection; includes 6 upgraded SRC IDs also listed in SRC family" },
    { family: "SH", category: "source", count: BASH_RULES.length, source: "web/src/bash.ts BASH_RULES", note: "Bash/POSIX Shell AST with per-expansion quoting context + flow-sensitive taint + download/install/source inventory rules (Phase 55); scripts never executed; includes 9 upgraded SRC IDs also listed in SRC family" },
    { family: "API", category: "http", count: 30, source: "web/src/api.ts", note: "OpenAPI passive rules API-001…030" },
    { family: "JWT", category: "config", count: 10, source: "web/src/api.ts", note: "JWT configuration rules JWT-001…010" },
    { family: "GQL", category: "http", count: 7, source: "web/src/api.ts", note: "GraphQL static rules GQL-001…007" },
    { family: "SUP", category: "dependency", count: 15, source: "web/src/supply.ts", note: "Supply-chain rules SUP-001…015" },
    { family: "CICD", category: "config", count: 8, source: "web/src/supply.ts", note: "GitHub Actions rules CICD-001…008" },
    { family: "FOR", category: "file-metadata", count: 20, source: "web/src/forensics.ts", note: "Forensics indicators FOR-001…020" },
    { family: "PWD", category: "static", count: 11, source: "web/src/password.ts", note: "Password rules PWD-000…010" },
    { family: "INT", category: "network", count: 4, source: "web/src/intel.ts", note: "Intel correlation findings INT-001…004" },
  ];
}

/* ---------------- research records ---------------- */

export interface ResearchExperiment {
  id: string; title: string; hypothesis: string;
  status: "planned" | "running" | "done" | "abandoned";
  createdAt: string; notes: string;
}
export interface ResearchNote {
  id: string; title: string; body: string; createdAt: string;
}
export interface EvidenceRef {
  id: string; label: string; sha256: string; note: string; addedAt: string;
}
export interface RuleTestCase {
  id: string; ruleId: string; name: string;
  sample: RuleSample; expected: "match" | "no-match"; createdAt: string;
}
export interface ReproductionRecord {
  id: string; title: string; steps: string;
  status: "not-attempted" | "reproduced" | "not-reproduced" | "partial";
  observed: string; createdAt: string;
}
export type DisclosureStatus = "private" | "reported" | "coordinating"
  | "disclosed" | "fixed-upstream" | "wont-fix";
export interface VulnResearchRecord {
  id: string;
  product: string;
  affectedVersion: string;
  category: string;
  description: string;
  evidence: string;
  reproductionStatus: ReproductionRecord["status"];
  impact: string;
  cwe?: string;
  cveId?: string;
  /** Never "confirmed" from user input alone. */
  cveStatus: "none" | "unverified" | "matched-in-imported-intel";
  remediation: string;
  disclosureStatus: DisclosureStatus;
  createdAt: string;
  updatedAt: string;
}
export interface FindingSnapshot {
  id: string; label: string; target: string; at: string;
  findings: Finding[];
}
export interface Baseline {
  id: string; label: string;
  targetType: "android-app" | "web-app" | "api" | "repository"
    | "dependencies" | "config";
  target: string; at: string;
  items: Record<string, string>;
  findings: Finding[];
}
export interface ResearchHistoryEvent {
  at: string; actor: Role; action: string; detail: string;
}
export interface ResearchProject {
  id: string;
  name: string;
  description: string;
  createdAt: string;
  /** Configurable per-project permissions (local in-app roles). */
  permissions: { editRole: Role; runRole: Role };
  experiments: ResearchExperiment[];
  notes: ResearchNote[];
  evidence: EvidenceRef[];
  testCases: RuleTestCase[];
  reproductions: ReproductionRecord[];
  vulns: VulnResearchRecord[];
  rules: DetectionRule[];
  suppressions: Suppression[];
  snapshots: FindingSnapshot[];
  baselines: Baseline[];
  history: ResearchHistoryEvent[];
}

export type AutomationKind = "rule-validation" | "dependency-recheck"
  | "regression" | "report" | "findings-compare";
export interface AutomationJob {
  id: string;
  projectId: string;
  kind: AutomationKind;
  status: "queued" | "running" | "paused" | "cancelled" | "done" | "failed";
  createdAt: string;
  startedAt?: string;
  finishedAt?: string;
  progress: string;
  result?: string;
  error?: string;
  /** Stored manifest/sample text for dependency recheck (capped). */
  payload?: string;
}

const ROLE_RANK: Record<Role, number> = { viewer: 0, analyst: 1, admin: 2 };
export function rsCan(role: Role, required: Role): boolean {
  return ROLE_RANK[role] >= ROLE_RANK[required];
}

function rsCapFindings(findings: Finding[]): Finding[] {
  return findings.slice(0, RESEARCH_LIMITS.maxFindingsPerSnapshot).map((f) => ({
    ...f, evidence: redact(String(f.evidence ?? "")),
  }));
}
export function rsFingerprint(f: Finding): string {
  return sha256Hex([
    f.findingId, f.reference?.kind ?? "", f.reference?.value ?? "",
    String(f.reference?.line ?? ""), f.evidence ?? "",
  ].join("|")).slice(0, 24);
}

/* ---------------- regression + baseline comparison ---------------- */

export interface RegressionResult {
  newFindings: Finding[];
  fixedFindings: Finding[];
  stillOpen: Finding[];
  reintroduced: Finding[];
  /** Fixed entries are snapshot evidence, not proof of a code fix. */
  remediationVerification: Array<{ finding: Finding; label: string }>;
}

export function compareSnapshots(
  older: FindingSnapshot, newer: FindingSnapshot,
  evenOlder?: FindingSnapshot,
): RegressionResult {
  const oldMap = new Map(older.findings.map((f) => [rsFingerprint(f), f]));
  const newMap = new Map(newer.findings.map((f) => [rsFingerprint(f), f]));
  const ancient = new Set(
    (evenOlder?.findings ?? []).map((f) => rsFingerprint(f)));
  const newFindings: Finding[] = [];
  const stillOpen: Finding[] = [];
  const reintroduced: Finding[] = [];
  for (const [fp, f] of newMap) {
    if (oldMap.has(fp)) stillOpen.push(f);
    else if (ancient.has(fp)) reintroduced.push(f);
    else newFindings.push(f);
  }
  const fixedFindings = [...oldMap.entries()]
    .filter(([fp]) => !newMap.has(fp)).map(([, f]) => f);
  return {
    newFindings, fixedFindings, stillOpen, reintroduced,
    remediationVerification: fixedFindings.map((finding) => ({
      finding,
      label: "absent in newer snapshot of the same target "
        + "(snapshot evidence — verify the fix in code)",
    })),
  };
}

export interface BaselineDrift {
  addedItems: string[];
  removedItems: string[];
  changedItems: Array<{ key: string; from: string; to: string }>;
  findings: RegressionResult;
}
export function baselineDrift(
  baseline: Baseline, currentItems: Record<string, string>,
  currentFindings: Finding[],
): BaselineDrift {
  const addedItems = Object.keys(currentItems)
    .filter((k) => !(k in baseline.items));
  const removedItems = Object.keys(baseline.items)
    .filter((k) => !(k in currentItems));
  const changedItems = Object.keys(currentItems)
    .filter((k) => k in baseline.items && baseline.items[k] !== currentItems[k])
    .map((k) => ({ key: k, from: baseline.items[k], to: currentItems[k] }));
  const findings = compareSnapshots(
    { id: baseline.id, label: baseline.label, target: baseline.target,
      at: baseline.at, findings: baseline.findings },
    { id: "current", label: "current", target: baseline.target,
      at: rsNow(), findings: currentFindings });
  return { addedItems, removedItems, changedItems, findings };
}

export interface RuleRegressionResult {
  total: number; passed: number; failed: number;
  results: Array<{ testCaseId: string; ruleId: string; name: string;
    expected: string; actual: string; pass: boolean; detail: string }>;
}
export function runRuleRegression(project: ResearchProject): RuleRegressionResult {
  const results: RuleRegressionResult["results"] = [];
  for (const tc of project.testCases) {
    const rule = project.rules.find((r) => r.id === tc.ruleId);
    if (!rule) {
      results.push({ testCaseId: tc.id, ruleId: tc.ruleId, name: tc.name,
        expected: tc.expected, actual: "missing-rule", pass: false,
        detail: "rule not found in project" });
      continue;
    }
    try {
      const run = evaluateRule(rule, tc.sample, project.suppressions);
      const actual = run.matched && !run.suppressed ? "match" : "no-match";
      results.push({ testCaseId: tc.id, ruleId: tc.ruleId, name: tc.name,
        expected: tc.expected, actual, pass: actual === tc.expected,
        detail: run.suppressed
          ? `suppressed: ${run.suppressionReason ?? ""}`
          : `rule v${rule.version}` });
    } catch (err) {
      results.push({ testCaseId: tc.id, ruleId: tc.ruleId, name: tc.name,
        expected: tc.expected, actual: "error", pass: false,
        detail: err instanceof Error ? err.message : "error" });
    }
  }
  return {
    total: results.length,
    passed: results.filter((r) => r.pass).length,
    failed: results.filter((r) => !r.pass).length,
    results,
  };
}

/* ---------------- rule packs + diff ---------------- */

export interface RulePack {
  format: "safephone-rule-pack";
  formatVersion: 1;
  exportedAt: string;
  rules: DetectionRule[];
  sha256: string;
}
export function exportRulePack(rules: DetectionRule[]): RulePack {
  const clean = rules.slice(0, RESEARCH_LIMITS.maxRulesPerProject);
  return {
    format: "safephone-rule-pack",
    formatVersion: 1,
    exportedAt: rsNow(),
    rules: clean,
    sha256: sha256Hex(JSON.stringify(clean)),
  };
}
export function importRulePack(text: string): {
  rules: DetectionRule[]; rejected: number; integrity: "verified" | "absent";
} {
  if (text.length > RESEARCH_LIMITS.maxPackBytes) {
    throw new Error("rule pack too large");
  }
  const data = JSON.parse(text) as unknown;
  if (!rsIsRecord(data) || data.format !== "safephone-rule-pack"
    || !Array.isArray(data.rules)) {
    throw new Error("not a SafePhone rule pack");
  }
  let integrity: "verified" | "absent" = "absent";
  if (typeof data.sha256 === "string") {
    if (sha256Hex(JSON.stringify(data.rules)) !== data.sha256) {
      throw new Error("rule pack integrity hash mismatch — import cancelled");
    }
    integrity = "verified";
  }
  const rules: DetectionRule[] = [];
  let rejected = 0;
  for (const raw of data.rules.slice(0, RESEARCH_LIMITS.maxRulesPerProject)) {
    if (rsIsRecord(raw) && validateRule(raw).ok) rules.push(normalizeRule(raw));
    else rejected += 1;
  }
  return { rules, rejected, integrity };
}

export function diffRules(
  a: DetectionRule, b: DetectionRule,
): Array<{ field: string; from: string; to: string }> {
  const fields = ["version", "title", "description", "category", "severity",
    "confidence", "enabled", "status", "evidenceRequirement",
    "falsePositiveNotes", "remediation", "cwe"] as const;
  const out: Array<{ field: string; from: string; to: string }> = [];
  for (const field of fields) {
    if (String(a[field] ?? "") !== String(b[field] ?? "")) {
      out.push({ field, from: String(a[field] ?? ""), to: String(b[field] ?? "") });
    }
  }
  if (JSON.stringify(a.condition) !== JSON.stringify(b.condition)) {
    out.push({ field: "condition", from: JSON.stringify(a.condition),
      to: JSON.stringify(b.condition) });
  }
  return out;
}

/* ---------------- intel correlation ---------------- */

export interface IndicatorInput {
  type: "hash" | "domain" | "ip" | "cve" | "package";
  value: string;
}
export interface CorrelationHit {
  indicator: IndicatorInput;
  status: "matched" | "no-match" | "no-data" | "unsupported";
  confidence?: number;
  source?: string;
  detail: string;
}
export interface CorrelationResult {
  hits: CorrelationHit[];
  datasetCount: number;
  recordCount: number;
  newestSourceUpdatedAt?: string;
  stale: boolean;
  note: string;
}

export function correlateIndicators(
  indicators: IndicatorInput[], intel: IntelStore | null,
): CorrelationResult {
  const stats = intel?.stats();
  const hasData = Boolean(stats && (stats.recordCount > 0
    || stats.indicatorCount > 0));
  const hits: CorrelationHit[] = indicators.slice(0, 500).map((indicator) => {
    if (!intel || !hasData) {
      return { indicator, status: "no-data" as const,
        detail: "no imported intel dataset — import NVD/KEV/OSV/threat data first" };
    }
    if (indicator.type === "ip") {
      return { indicator, status: "unsupported" as const,
        detail: "imported dataset schema has no IP indicator type" };
    }
    if (indicator.type === "hash") {
      const hit = intel.lookupHash(indicator.value);
      return hit
        ? { indicator, status: "matched" as const, confidence: hit.confidence,
            source: hit.source, detail: `hash indicator from ${hit.source}` }
        : { indicator, status: "no-match" as const,
            detail: "hash not present in imported dataset" };
    }
    if (indicator.type === "domain") {
      const hit = intel.lookupDomain(indicator.value);
      return hit
        ? { indicator, status: "matched" as const, confidence: hit.confidence,
            source: hit.source, detail: `domain indicator ${hit.value}` }
        : { indicator, status: "no-match" as const,
            detail: "domain not present in imported dataset" };
    }
    if (indicator.type === "cve") {
      if (!isCveId(indicator.value)) {
        return { indicator, status: "no-match" as const,
          detail: "not a valid CVE id format" };
      }
      const hit = intel.lookup(indicator.value);
      return hit
        ? { indicator, status: "matched" as const, confidence: hit.confidence,
            source: hit.source,
            detail: `${hit.id} severity ${hit.severity}`
              + (hit.knownExploited ? " · CISA KEV listed" : "") }
        : { indicator, status: "no-match" as const,
            detail: "CVE not present in imported dataset" };
    }
    let records = intel.recordsForPackageName(indicator.value);
    if (!records.length) {
      // Maven-style "group:artifact" records: match the artifact part.
      const wanted = indicator.value.toLowerCase();
      records = intel.search(indicator.value, 50).filter((record) =>
        record.affected.some((a) =>
          a.name.toLowerCase().endsWith(`:${wanted}`)
          || a.name.toLowerCase().endsWith(`/${wanted}`)));
    }
    return records.length
      ? { indicator, status: "matched" as const,
          confidence: Math.max(...records.map((r) => r.confidence)),
          source: records[0].source,
          detail: `${records.length} record(s): `
            + records.slice(0, 5).map((r) => r.id).join(", ") }
      : { indicator, status: "no-match" as const,
          detail: "package not present in imported dataset" };
  });
  return {
    hits,
    datasetCount: stats?.datasets.length ?? 0,
    recordCount: stats?.recordCount ?? 0,
    newestSourceUpdatedAt: stats?.newestSourceUpdatedAt,
    stale: stats?.stale ?? false,
    note: hasData
      ? "correlation uses only the user-imported dataset; absence is not proof of safety"
      : "shipped intel dataset is empty; nothing was downloaded",
  };
}

/* ---------------- store ---------------- */

export class ResearchStore {
  projects: ResearchProject[] = [];
  jobs: AutomationJob[] = [];
  private jobFlags = new Map<string, { pause: boolean; cancel: boolean }>();

  private log(project: ResearchProject, actor: Role,
    action: string, detail: string): void {
    project.history.push({ at: rsNow(), actor, action, detail });
    if (project.history.length > 1000) {
      project.history = project.history.slice(-1000);
    }
  }
  project(id: string): ResearchProject {
    const found = this.projects.find((p) => p.id === id);
    if (!found) throw new Error("unknown-project");
    return found;
  }
  private requireEdit(role: Role, project: ResearchProject): void {
    if (!rsCan(role, project.permissions.editRole)) {
      throw new Error("permission-denied");
    }
  }
  private requireRun(role: Role, project: ResearchProject): void {
    if (!rsCan(role, project.permissions.runRole)) {
      throw new Error("permission-denied");
    }
  }

  createProject(role: Role, name: string, description = ""): ResearchProject {
    if (!rsCan(role, "analyst")) throw new Error("permission-denied");
    if (this.projects.length >= RESEARCH_LIMITS.maxProjects) {
      throw new Error("project-limit");
    }
    if (!name.trim()) throw new Error("name-required");
    const project: ResearchProject = {
      id: rsId("proj"), name: name.trim().slice(0, 200),
      description: description.slice(0, 2000), createdAt: rsNow(),
      permissions: { editRole: "analyst", runRole: "analyst" },
      experiments: [], notes: [], evidence: [], testCases: [],
      reproductions: [], vulns: [], rules: [], suppressions: [],
      snapshots: [], baselines: [], history: [],
    };
    this.projects.push(project);
    this.log(project, role, "project-created", project.name);
    return project;
  }
  setPermissions(role: Role, projectId: string,
    permissions: { editRole: Role; runRole: Role }): void {
    if (role !== "admin") throw new Error("permission-denied");
    const project = this.project(projectId);
    project.permissions = permissions;
    this.log(project, role, "permissions-changed",
      `edit=${permissions.editRole} run=${permissions.runRole}`);
  }
  addExperiment(role: Role, projectId: string,
    title: string, hypothesis: string): ResearchExperiment {
    const project = this.project(projectId);
    this.requireEdit(role, project);
    const item: ResearchExperiment = {
      id: rsId("exp"), title: title.slice(0, 200),
      hypothesis: hypothesis.slice(0, RESEARCH_LIMITS.maxTextChars),
      status: "planned", createdAt: rsNow(), notes: "",
    };
    project.experiments.push(item);
    this.log(project, role, "experiment-added", item.title);
    return item;
  }
  addNote(role: Role, projectId: string,
    title: string, body: string): ResearchNote {
    const project = this.project(projectId);
    this.requireEdit(role, project);
    const item: ResearchNote = {
      id: rsId("note"), title: title.slice(0, 200),
      body: redact(body.slice(0, RESEARCH_LIMITS.maxTextChars)),
      createdAt: rsNow(),
    };
    project.notes.push(item);
    this.log(project, role, "note-added", item.title);
    return item;
  }
  /** Evidence is stored as a hash reference only — bytes never persist. */
  addEvidence(role: Role, projectId: string, label: string,
    contentOrHash: string, note = ""): EvidenceRef {
    const project = this.project(projectId);
    this.requireEdit(role, project);
    const trimmed = contentOrHash.trim();
    const sha256 = /^[0-9a-f]{64}$/i.test(trimmed)
      ? trimmed.toLowerCase() : sha256Hex(trimmed);
    const item: EvidenceRef = {
      id: rsId("ev"), label: label.slice(0, 200), sha256,
      note: redact(note.slice(0, 2000)), addedAt: rsNow(),
    };
    project.evidence.push(item);
    this.log(project, role, "evidence-added", `${item.label} ${sha256.slice(0, 12)}…`);
    return item;
  }
  verifyEvidence(projectId: string, evidenceId: string,
    content: string): boolean {
    const project = this.project(projectId);
    const item = project.evidence.find((e) => e.id === evidenceId);
    if (!item) throw new Error("unknown-evidence");
    return sha256Hex(content) === item.sha256;
  }
  addTestCase(role: Role, projectId: string, input: {
    ruleId: string; name: string; sample: RuleSample;
    expected: "match" | "no-match";
  }): RuleTestCase {
    const project = this.project(projectId);
    this.requireEdit(role, project);
    const item: RuleTestCase = {
      id: rsId("tc"), ruleId: input.ruleId, name: input.name.slice(0, 200),
      sample: input.sample, expected: input.expected, createdAt: rsNow(),
    };
    project.testCases.push(item);
    this.log(project, role, "test-case-added", `${item.ruleId}: ${item.name}`);
    return item;
  }
  addReproduction(role: Role, projectId: string, input: {
    title: string; steps: string;
    status: ReproductionRecord["status"]; observed: string;
  }): ReproductionRecord {
    const project = this.project(projectId);
    this.requireEdit(role, project);
    const item: ReproductionRecord = {
      id: rsId("repro"), title: input.title.slice(0, 200),
      steps: redact(input.steps.slice(0, RESEARCH_LIMITS.maxTextChars)),
      status: input.status,
      observed: redact(input.observed.slice(0, RESEARCH_LIMITS.maxTextChars)),
      createdAt: rsNow(),
    };
    project.reproductions.push(item);
    this.log(project, role, "reproduction-added", item.title);
    return item;
  }
  addVuln(role: Role, projectId: string, input: {
    product: string; affectedVersion: string; category: string;
    description: string; evidence: string;
    reproductionStatus: ReproductionRecord["status"]; impact: string;
    cwe?: string; cveId?: string; remediation: string;
    disclosureStatus: DisclosureStatus;
  }, intel?: IntelStore | null): VulnResearchRecord {
    const project = this.project(projectId);
    this.requireEdit(role, project);
    if (project.vulns.length >= RESEARCH_LIMITS.maxRecordsPerProject) {
      throw new Error("record-limit");
    }
    let cveId: string | undefined;
    let cveStatus: VulnResearchRecord["cveStatus"] = "none";
    if (input.cveId?.trim()) {
      if (!isCveId(input.cveId.trim())) throw new Error("invalid-cve-format");
      cveId = input.cveId.trim().toUpperCase();
      cveStatus = intel?.lookup(cveId)
        ? "matched-in-imported-intel" : "unverified";
    }
    const item: VulnResearchRecord = {
      id: `RSR-${String(project.vulns.length + 1).padStart(4, "0")}`,
      product: input.product.slice(0, 200),
      affectedVersion: input.affectedVersion.slice(0, 100),
      category: input.category.slice(0, 100),
      description: redact(input.description.slice(0, RESEARCH_LIMITS.maxTextChars)),
      evidence: redact(input.evidence.slice(0, RESEARCH_LIMITS.maxTextChars)),
      reproductionStatus: input.reproductionStatus,
      impact: input.impact.slice(0, 2000),
      cwe: input.cwe ? parseCwe(input.cwe) ?? undefined : undefined,
      cveId, cveStatus,
      remediation: input.remediation.slice(0, 2000),
      disclosureStatus: input.disclosureStatus,
      createdAt: rsNow(), updatedAt: rsNow(),
    };
    if (input.cwe && !item.cwe) throw new Error("invalid-cwe-format");
    project.vulns.push(item);
    this.log(project, role, "vuln-record-added",
      `${item.id} ${item.product} cve=${cveStatus}`);
    return item;
  }
  upsertRule(role: Role, projectId: string,
    raw: Record<string, unknown>): DetectionRule {
    const project = this.project(projectId);
    this.requireEdit(role, project);
    const validation = validateRule(raw);
    if (!validation.ok) throw new Error(validation.errors.join("; "));
    const rule = normalizeRule(raw);
    const at = project.rules.findIndex((r) => r.id === rule.id);
    if (at >= 0) {
      rule.createdAt = project.rules[at].createdAt;
      project.rules[at] = rule;
    } else {
      if (project.rules.length >= RESEARCH_LIMITS.maxRulesPerProject) {
        throw new Error("rule-limit");
      }
      project.rules.push(rule);
    }
    this.log(project, role, "rule-saved", `${rule.id} v${rule.version}`);
    return rule;
  }
  setRuleEnabled(role: Role, projectId: string,
    ruleId: string, enabled: boolean): void {
    const project = this.project(projectId);
    this.requireEdit(role, project);
    const rule = project.rules.find((r) => r.id === ruleId);
    if (!rule) throw new Error("unknown-rule");
    rule.enabled = enabled;
    rule.updatedAt = rsNow();
    this.log(project, role, enabled ? "rule-enabled" : "rule-disabled", ruleId);
  }
  deprecateRule(role: Role, projectId: string, ruleId: string): void {
    const project = this.project(projectId);
    this.requireEdit(role, project);
    const rule = project.rules.find((r) => r.id === ruleId);
    if (!rule) throw new Error("unknown-rule");
    rule.status = "deprecated";
    rule.enabled = false;
    rule.updatedAt = rsNow();
    this.log(project, role, "rule-deprecated", ruleId);
  }
  addSuppression(role: Role, projectId: string, input: {
    ruleId: string; reference?: string; reason: string; expiresAt: string;
  }): Suppression {
    const project = this.project(projectId);
    this.requireEdit(role, project);
    if (!input.reason.trim()) throw new Error("reason-required");
    if (!(Date.parse(input.expiresAt) > Date.now())) {
      throw new Error("expiry-must-be-future");
    }
    const item: Suppression = {
      id: rsId("sup"), ruleId: input.ruleId, reference: input.reference,
      reason: input.reason.slice(0, 1000), expiresAt: input.expiresAt,
      createdAt: rsNow(),
    };
    project.suppressions.push(item);
    this.log(project, role, "suppression-added",
      `${item.ruleId} until ${item.expiresAt}: ${item.reason}`);
    return item;
  }
  importPack(role: Role, projectId: string, text: string): {
    imported: number; rejected: number; integrity: string;
  } {
    const project = this.project(projectId);
    this.requireEdit(role, project);
    const { rules, rejected, integrity } = importRulePack(text);
    let imported = 0;
    for (const rule of rules) {
      const at = project.rules.findIndex((r) => r.id === rule.id);
      if (at >= 0) project.rules[at] = rule;
      else if (project.rules.length < RESEARCH_LIMITS.maxRulesPerProject) {
        project.rules.push(rule);
      } else continue;
      imported += 1;
    }
    this.log(project, role, "rule-pack-imported",
      `${imported} imported, ${rejected} rejected, integrity ${integrity}`);
    return { imported, rejected, integrity };
  }
  addSnapshot(role: Role, projectId: string, label: string,
    target: string, findings: Finding[]): FindingSnapshot {
    const project = this.project(projectId);
    this.requireEdit(role, project);
    if (project.snapshots.length >= RESEARCH_LIMITS.maxSnapshotsPerProject) {
      throw new Error("snapshot-limit");
    }
    const item: FindingSnapshot = {
      id: rsId("snap"), label: label.slice(0, 200),
      target: target.slice(0, 500), at: rsNow(),
      findings: rsCapFindings(findings),
    };
    project.snapshots.push(item);
    this.log(project, role, "snapshot-added",
      `${item.label} (${item.findings.length} findings)`);
    return item;
  }
  addBaseline(role: Role, projectId: string, input: {
    label: string; targetType: Baseline["targetType"]; target: string;
    items: Record<string, string>; findings: Finding[];
  }): Baseline {
    const project = this.project(projectId);
    this.requireEdit(role, project);
    const items: Record<string, string> = {};
    for (const [k, v] of Object.entries(input.items).slice(0, 1000)) {
      items[k.slice(0, 200)] = String(v).slice(0, 2000);
    }
    const item: Baseline = {
      id: rsId("base"), label: input.label.slice(0, 200),
      targetType: input.targetType, target: input.target.slice(0, 500),
      at: rsNow(), items, findings: rsCapFindings(input.findings),
    };
    project.baselines.push(item);
    this.log(project, role, "baseline-added", item.label);
    return item;
  }

  /* -------- automation: local queued jobs, pause/cancel -------- */
  queueJob(role: Role, projectId: string, kind: AutomationKind,
    payload = ""): AutomationJob {
    const project = this.project(projectId);
    this.requireRun(role, project);
    if (this.jobs.length >= RESEARCH_LIMITS.maxJobs) {
      this.jobs = this.jobs.filter((j) =>
        j.status === "queued" || j.status === "running" || j.status === "paused");
      if (this.jobs.length >= RESEARCH_LIMITS.maxJobs) {
        throw new Error("job-limit");
      }
    }
    const job: AutomationJob = {
      id: rsId("job"), projectId, kind, status: "queued",
      createdAt: rsNow(), progress: "queued",
      payload: payload.slice(0, RESEARCH_LIMITS.maxSampleBytes),
    };
    this.jobs.push(job);
    this.jobFlags.set(job.id, { pause: false, cancel: false });
    this.log(project, role, "job-queued", `${kind} ${job.id}`);
    return job;
  }
  pauseJob(jobId: string): void {
    const flags = this.jobFlags.get(jobId);
    if (flags) flags.pause = true;
    const job = this.jobs.find((j) => j.id === jobId);
    if (job && job.status === "running") job.status = "paused";
  }
  resumeJob(jobId: string): void {
    const flags = this.jobFlags.get(jobId);
    if (flags) flags.pause = false;
    const job = this.jobs.find((j) => j.id === jobId);
    if (job && job.status === "paused") job.status = "running";
  }
  cancelJob(jobId: string): void {
    const flags = this.jobFlags.get(jobId);
    if (flags) flags.cancel = true;
    const job = this.jobs.find((j) => j.id === jobId);
    if (job && (job.status === "queued" || job.status === "paused")) {
      job.status = "cancelled";
      job.finishedAt = rsNow();
      job.progress = "cancelled before completion";
    }
  }
  /** Runs one job in small steps, yielding between steps so pause and
   * cancel take effect. Local only; no network is ever used. */
  async runJob(jobId: string, intel?: IntelStore | null): Promise<AutomationJob> {
    const job = this.jobs.find((j) => j.id === jobId);
    if (!job) throw new Error("unknown-job");
    if (job.status === "cancelled" || job.status === "done") return job;
    const project = this.project(job.projectId);
    const flags = this.jobFlags.get(job.id)
      ?? { pause: false, cancel: false };
    this.jobFlags.set(job.id, flags);
    job.status = "running";
    job.startedAt = rsNow();
    const step = async (label: string): Promise<boolean> => {
      job.progress = label;
      await new Promise((resolve) => setTimeout(resolve, 0));
      while (flags.pause && !flags.cancel) {
        job.status = "paused";
        await new Promise((resolve) => setTimeout(resolve, 5));
      }
      if (flags.cancel) return false;
      job.status = "running";
      return true;
    };
    try {
      let result = "";
      if (job.kind === "rule-validation") {
        let bad = 0;
        for (const rule of project.rules) {
          if (!(await step(`validating ${rule.id}`))) break;
          if (!validateRule(rule).ok) bad += 1;
        }
        result = `${project.rules.length} rules validated, ${bad} invalid`;
      } else if (job.kind === "regression") {
        if (await step("running rule regression")) {
          const regression = runRuleRegression(project);
          result = `rule regression ${regression.passed}/${regression.total} passed`;
        }
      } else if (job.kind === "dependency-recheck") {
        if (await step("rechecking stored manifest")) {
          const sample = normalizeSample({
            kind: "manifest", text: job.payload ?? "",
          });
          const correlation = correlateIndicators(
            sample.dependencies.map((d) => ({
              type: "package" as const, value: d.name,
            })), intel ?? null);
          const matched = correlation.hits
            .filter((h) => h.status === "matched").length;
          result = `${sample.dependencies.length} dependencies rechecked, `
            + `${matched} matched imported intel`;
        }
      } else if (job.kind === "findings-compare") {
        if (await step("comparing snapshots")) {
          const snaps = project.snapshots;
          if (snaps.length < 2) {
            result = "need at least two snapshots to compare";
          } else {
            const diff = compareSnapshots(
              snaps[snaps.length - 2], snaps[snaps.length - 1],
              snaps[snaps.length - 3]);
            result = `new ${diff.newFindings.length}, fixed `
              + `${diff.fixedFindings.length}, still open `
              + `${diff.stillOpen.length}, reintroduced `
              + `${diff.reintroduced.length}`;
          }
        }
      } else {
        if (await step("generating report")) {
          result = researchReportMarkdown(this, project.id, "research")
            .slice(0, 500);
        }
      }
      if (flags.cancel) {
        job.status = "cancelled";
        job.progress = "cancelled by user";
      } else {
        job.status = "done";
        job.result = result;
        job.progress = "done";
      }
    } catch (err) {
      job.status = "failed";
      job.error = err instanceof Error ? err.message : "job failed";
    }
    job.finishedAt = rsNow();
    this.log(project, "analyst", "job-finished",
      `${job.kind} ${job.id}: ${job.status}`);
    return job;
  }

  summary(): {
    projects: number; rules: number; vulns: number;
    snapshots: number; baselines: number; jobs: number;
  } {
    return {
      projects: this.projects.length,
      rules: this.projects.reduce((n, p) => n + p.rules.length, 0),
      vulns: this.projects.reduce((n, p) => n + p.vulns.length, 0),
      snapshots: this.projects.reduce((n, p) => n + p.snapshots.length, 0),
      baselines: this.projects.reduce((n, p) => n + p.baselines.length, 0),
      jobs: this.jobs.length,
    };
  }
  serialize(): string {
    return JSON.stringify({ projects: this.projects, jobs: this.jobs });
  }
  static deserialize(text: string): ResearchStore {
    const store = new ResearchStore();
    try {
      const data = JSON.parse(text) as Record<string, unknown>;
      if (Array.isArray(data.projects)) {
        store.projects = (data.projects as ResearchProject[])
          .slice(0, RESEARCH_LIMITS.maxProjects)
          .filter((p) => p && typeof p.id === "string"
            && Array.isArray(p.rules) && Array.isArray(p.vulns));
        for (const project of store.projects) {
          project.rules = project.rules
            .filter((r) => validateRule(r).ok)
            .slice(0, RESEARCH_LIMITS.maxRulesPerProject);
        }
      }
      if (Array.isArray(data.jobs)) {
        store.jobs = (data.jobs as AutomationJob[])
          .slice(0, RESEARCH_LIMITS.maxJobs)
          .map((j) => j.status === "running" || j.status === "paused"
            ? { ...j, status: "cancelled" as const,
                progress: "interrupted by reload" } : j);
      }
    } catch { /* corrupt state degrades to empty */ }
    return store;
  }
}

/* ---------------- reports ---------------- */

export type ResearchReportKind = "research" | "detection-coverage"
  | "vuln-research" | "regression" | "intel-correlation"
  | "baseline-drift";
export const RESEARCH_REPORT_KINDS: ResearchReportKind[] = [
  "research", "detection-coverage", "vuln-research", "regression",
  "intel-correlation", "baseline-drift",
];
export const RESEARCH_LIMITATIONS =
  "Local research records only. Custom rules are structured data "
  + "interpreted by a bounded evaluator — never executed as code. "
  + "CVE ids are user-entered and unverified unless matched in the "
  + "imported intel dataset. Snapshot comparisons are evidence from "
  + "stored finding sets, not proof of a code fix. No scanning or "
  + "network activity was performed.";

export function researchReportData(
  store: ResearchStore, projectId: string, kind: ResearchReportKind,
  intel?: IntelStore | null,
): unknown {
  const project = store.project(projectId);
  const base = {
    report: kind, generatedAt: rsNow(), version: ENGINE_VERSION,
    project: { id: project.id, name: project.name },
    limitations: RESEARCH_LIMITATIONS,
  };
  if (kind === "detection-coverage") {
    const byCategory: Record<string, number> = {};
    for (const rule of project.rules) {
      byCategory[rule.category] = (byCategory[rule.category] ?? 0) + 1;
    }
    return { ...base, builtinFamilies: builtinRuleCatalog(),
      customRules: project.rules.length, byCategory,
      deprecated: project.rules.filter((r) => r.status === "deprecated").length,
      suppressions: project.suppressions };
  }
  if (kind === "vuln-research") {
    return { ...base, vulns: project.vulns,
      reproductions: project.reproductions };
  }
  if (kind === "regression") {
    const snaps = project.snapshots;
    const diff = snaps.length >= 2
      ? compareSnapshots(snaps[snaps.length - 2], snaps[snaps.length - 1],
          snaps[snaps.length - 3])
      : null;
    return { ...base, snapshots: snaps.map((s) => ({
        id: s.id, label: s.label, target: s.target, at: s.at,
        findings: s.findings.length })),
      diff, ruleRegression: runRuleRegression(project) };
  }
  if (kind === "intel-correlation") {
    const indicators: IndicatorInput[] = [
      ...project.evidence.map((e) => ({ type: "hash" as const, value: e.sha256 })),
      ...project.vulns.filter((v) => v.cveId)
        .map((v) => ({ type: "cve" as const, value: v.cveId as string })),
      ...project.vulns.map((v) => ({ type: "package" as const, value: v.product })),
    ];
    return { ...base, correlation: correlateIndicators(indicators, intel ?? null) };
  }
  if (kind === "baseline-drift") {
    return { ...base, baselines: project.baselines.map((b) => ({
      id: b.id, label: b.label, targetType: b.targetType,
      target: b.target, at: b.at, items: Object.keys(b.items).length,
      findings: b.findings.length })) };
  }
  return { ...base,
    experiments: project.experiments, notes: project.notes,
    evidence: project.evidence, testCases: project.testCases.length,
    reproductions: project.reproductions, vulns: project.vulns,
    rules: project.rules.map((r) => ({
      id: r.id, version: r.version, category: r.category,
      severity: r.severity, enabled: r.enabled, status: r.status })),
    history: project.history.slice(-100) };
}

export function researchReportMarkdown(
  store: ResearchStore, projectId: string, kind: ResearchReportKind,
  intel?: IntelStore | null,
): string {
  const project = store.project(projectId);
  const data = researchReportData(store, projectId, kind, intel) as
    Record<string, unknown>;
  const lines = [
    `# SafePhone BD — ${kind} report`,
    "",
    `Project: ${project.name} (${project.id}) · Generated: ${rsNow()}`
      + ` · Version: ${ENGINE_VERSION}`,
    "",
    `Limitations: ${RESEARCH_LIMITATIONS}`,
    "",
  ];
  if (kind === "detection-coverage") {
    lines.push("## Built-in rule families (real registry counts)", "");
    for (const family of builtinRuleCatalog()) {
      lines.push(`- ${family.family} (${family.category}): ${family.count}`
        + ` — ${family.note} [${family.source}]`);
    }
    lines.push("", `Custom rules in project: ${project.rules.length}`, "");
    for (const rule of project.rules) {
      lines.push(`- ${rule.id} v${rule.version} [${rule.severity}] `
        + `${rule.title} (${rule.status}${rule.enabled ? "" : ", disabled"})`);
    }
  } else if (kind === "vuln-research") {
    lines.push("## Vulnerability research records", "");
    if (!project.vulns.length) lines.push("No records.");
    for (const vuln of project.vulns) {
      lines.push(`- ${vuln.id}: ${vuln.product} ${vuln.affectedVersion}`
        + ` · ${vuln.category} · reproduction: ${vuln.reproductionStatus}`
        + ` · disclosure: ${vuln.disclosureStatus}`
        + (vuln.cveId ? ` · ${vuln.cveId} (${vuln.cveStatus})` : " · no CVE id")
        + (vuln.cwe ? ` · ${vuln.cwe}` : ""));
      lines.push(`  ${vuln.description}`);
    }
  } else if (kind === "regression") {
    const regression = runRuleRegression(project);
    lines.push("## Rule regression", "",
      `${regression.passed}/${regression.total} test cases passed.`, "");
    for (const result of regression.results) {
      lines.push(`- ${result.pass ? "PASS" : "FAIL"} ${result.ruleId} `
        + `${result.name}: expected ${result.expected}, got ${result.actual}`);
    }
    const diff = data.diff as RegressionResult | null;
    lines.push("", "## Snapshot comparison", "");
    if (diff) {
      lines.push(`- new: ${diff.newFindings.length}`,
        `- fixed (snapshot evidence): ${diff.fixedFindings.length}`,
        `- still open: ${diff.stillOpen.length}`,
        `- reintroduced: ${diff.reintroduced.length}`);
    } else {
      lines.push("Need at least two snapshots.");
    }
  } else if (kind === "intel-correlation") {
    const correlation = data.correlation as CorrelationResult;
    lines.push("## Intelligence correlation", "", correlation.note, "",
      `Datasets: ${correlation.datasetCount} · records: `
        + `${correlation.recordCount} · stale: ${correlation.stale}`, "");
    for (const hit of correlation.hits) {
      lines.push(`- ${hit.indicator.type} ${hit.indicator.value}: `
        + `${hit.status} — ${hit.detail}`);
    }
  } else if (kind === "baseline-drift") {
    lines.push("## Baselines", "");
    if (!project.baselines.length) lines.push("No baselines.");
    for (const baseline of project.baselines) {
      lines.push(`- ${baseline.label} (${baseline.targetType}: `
        + `${baseline.target}) at ${baseline.at} · `
        + `${Object.keys(baseline.items).length} items · `
        + `${baseline.findings.length} findings`);
    }
  } else {
    lines.push("## Research summary", "",
      `- experiments: ${project.experiments.length}`,
      `- notes: ${project.notes.length}`,
      `- evidence references: ${project.evidence.length}`,
      `- test cases: ${project.testCases.length}`,
      `- reproductions: ${project.reproductions.length}`,
      `- vulnerability records: ${project.vulns.length}`,
      `- custom rules: ${project.rules.length}`,
      `- snapshots: ${project.snapshots.length}`,
      `- baselines: ${project.baselines.length}`, "",
      "## History (latest)", "");
    for (const event of project.history.slice(-20)) {
      lines.push(`- ${event.at} [${event.actor}] ${event.action}: ${event.detail}`);
    }
  }
  lines.push("");
  return lines.join("\n");
}
