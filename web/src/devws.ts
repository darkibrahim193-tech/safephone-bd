/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { redact } from "./tools.js";
import {
  ALL_LANGUAGES, analyzeSource, detectLanguage, isManifest,
} from "./source.js";
import type { SourceLanguage } from "./source.js";
import { analyzeCloudText, cloudFindingsToResult, detectCloudFormat } from "./cloud.js";
import { analyzeApiSpec, parseApiSpec } from "./api.js";
import {
  analyzeDnsZone, analyzeNetworkConfig, analyzeResolverConfig,
  analyzeTlsCertificates, analyzeTlsConfig, netFindingsToResult,
  parseDnsRecords,
} from "./network.js";
import { analyzeSupplyChain, isLockfile } from "./supply.js";
import type { AnalysisResult, Finding, Severity } from "./types.js";

/** Phase 33 — Developer Security Workspace, SDK core, rule SDK,
 * reporting and quality gates (local-first, deterministic).
 *
 * Honest scope: this is a developer security *workspace*, not a
 * complete IDE. It provides a project/file explorer over files the
 * user imports, a source viewer with line numbers and basic syntax
 * highlighting, in-memory editing with incremental re-scan,
 * findings with severity filtering and finding-to-source
 * navigation, and dependency/API/cloud/network views — all reusing
 * the existing engines. Source analysis is the existing
 * token-aware pattern + taint-lite engine (16 languages), NOT
 * full AST/data-flow analysis, and is never claimed as such.
 * No project code is ever executed; custom rules are declarative
 * data validated by this module, never code. No network calls. */

export const DEVWS_VERSION = "2.0.0";
export const SDK_VERSION = "1.0.0";
export const DEVWS_LIMITS = {
  maxFiles: 500,
  maxFileBytes: 512 * 1024,
  maxTotalBytes: 20 * 1024 * 1024,
  maxFindings: 5000,
  maxRulePatternChars: 300,
  maxRules: 200,
};
export const DEVWS_LIMITATIONS: string[] = [
  "Developer workspace, not a complete IDE: no debugger, no build/run, no terminal, no refactoring engine.",
  "Source analysis is token-aware pattern matching plus taint-lite, not full AST or data-flow analysis; findings are suspicions to verify.",
  "Files live in memory (and the CLI reads from disk); nothing is uploaded and no project code is executed.",
  "The local API is an in-process SDK plus an OpenAPI contract document; there is no bundled HTTP server.",
  "Editor integration is a standard LSP server; only the scripted LSP client in the test suite is verified, no specific editor is claimed compatible.",
];

export const SEVERITY_ORDER: Severity[] =
  ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
export function severityRank(s: Severity): number {
  return SEVERITY_ORDER.indexOf(s);
}

/** FNV-1a 64-bit content hash (cache key / change detection only;
 * not a cryptographic hash and never presented as one). */
export function contentHash(text: string): string {
  let h = 0xcbf29ce484222325n;
  const prime = 0x100000001b3n;
  const mask = (1n << 64n) - 1n;
  for (let i = 0; i < text.length; i++) {
    h ^= BigInt(text.charCodeAt(i) & 0xff);
    h = (h * prime) & mask;
    h ^= BigInt((text.charCodeAt(i) >> 8) & 0xff);
    h = (h * prime) & mask;
  }
  return h.toString(16).padStart(16, "0");
}

export type DevFileKind =
  | "source" | "manifest" | "lockfile" | "docker" | "kubernetes"
  | "cloud" | "api" | "network" | "config" | "other";

export interface DevFile {
  name: string;
  text: string;
  kind: DevFileKind;
  language: SourceLanguage | "unknown";
  sizeBytes: number;
  lines: number;
  hash: string;
}

const CLOUD_KINDS: Record<string, DevFileKind> = {
  dockerfile: "docker", "docker-compose": "docker",
  kubernetes: "kubernetes", terraform: "cloud",
  "helm-values": "kubernetes", ansible: "cloud",
  "gitlab-ci": "cloud", jenkinsfile: "cloud",
  "github-actions": "cloud", "iam-policy": "cloud",
  "cloud-json": "cloud", "image-sbom": "manifest",
};

export function classifyFile(name: string, text: string): DevFileKind {
  const base = name.split("/").pop()?.toLowerCase() ?? "";
  if (isLockfile(name)) return "lockfile";
  if (isManifest(name)) return "manifest";
  if (/"openapi"\s*:|"swagger"\s*:|^openapi\s*:|^swagger\s*:/m.test(text)
    && /\.(json|ya?ml)$/.test(base)) return "api";
  const cloudFormat = detectCloudFormat(name, text);
  if (cloudFormat !== "unknown" && CLOUD_KINDS[cloudFormat]) {
    return CLOUD_KINDS[cloudFormat];
  }
  if (base.endsWith(".pem") || base.endsWith(".crt")
    || text.includes("BEGIN CERTIFICATE")) return "network";
  if (/\b(IN|SOA|MX|TXT|CNAME)\b/.test(text)
    && (base.endsWith(".zone") || base.includes("dns"))) return "network";
  if (/(ssl_|tls_|server\s*\{|listen\s+\d|resolver\s)/.test(text)
    && /\.(conf|config|txt)$/.test(base)) return "network";
  const lang = detectLanguage(text, name);
  if (lang !== "unknown") return "source";
  if (/\.(json|ya?ml|toml|ini|env|xml)$/.test(base)) return "config";
  return "other";
}

export function makeDevFile(name: string, text: string): DevFile {
  const safeName = name.replace(/\\/g, "/").slice(0, 300);
  return {
    name: safeName,
    text,
    kind: classifyFile(safeName, text),
    language: detectLanguage(text, safeName),
    sizeBytes: new TextEncoder().encode(text).length,
    lines: text ? text.split(/\r?\n/).length : 0,
    hash: contentHash(text),
  };
}

/** Analyze one file with the existing engine that matches its kind.
 * Returns shared-schema findings; evidence is already redacted by
 * the engines and re-redacted here for safety. */
export function analyzeDevFile(file: DevFile): Finding[] {
  let result: AnalysisResult | null = null;
  try {
    switch (file.kind) {
      case "source":
        if (file.language !== "unknown" && file.text.trim()) {
          result = analyzeSource(file.text, file.language, file.name, "deep");
        }
        break;
      case "manifest":
      case "lockfile":
        result = analyzeSupplyChain([{ name: file.name, text: file.text }]).result;
        break;
      case "docker":
      case "kubernetes":
      case "cloud":
        result = cloudFindingsToResult(analyzeCloudText(file.name, file.text));
        break;
      case "api":
        result = analyzeApiSpec(parseApiSpec(file.text));
        break;
      case "network": {
        const findings = file.text.includes("BEGIN CERTIFICATE")
          ? analyzeTlsCertificates(file.text).findings
          : /\b(IN|SOA|MX|TXT|CNAME)\b/.test(file.text)
            ? analyzeDnsZone(parseDnsRecords(file.text).records, "").findings
            : [...analyzeTlsConfig(file.text),
               ...analyzeResolverConfig(file.text),
               ...analyzeNetworkConfig(file.text)];
        result = netFindingsToResult("web-network", file.name, findings);
        break;
      }
      default:
        result = null;
    }
  } catch {
    return [];
  }
  if (!result) return [];
  return result.findings.map((f) => ({
    ...f,
    evidence: redact(f.evidence).slice(0, 512),
    reference: {
      ...f.reference,
      value: f.reference.value || file.name,
    },
  }));
}

/* ---------------- workspace with incremental cache ---------------- */

export interface Suppression {
  file: string;
  ruleId: string;
  line?: number;
  reason: string;
  at: string;
}

export interface ScanSummary {
  files: number;
  scannedFiles: number;
  cachedFiles: number;
  skippedFiles: string[];
  findings: number;
  suppressed: number;
  bySeverity: Record<Severity, number>;
  byKind: Record<string, number>;
}

export class DevWorkspace {
  projectName: string;
  files = new Map<string, DevFile>();
  private cache = new Map<string, { hash: string; findings: Finding[] }>();
  suppressions: Suppression[] = [];
  rules: CustomRule[] = [];
  lastScanAt = "";

  constructor(projectName = "Untitled project") {
    this.projectName = projectName.slice(0, 120) || "Untitled project";
  }

  addFile(name: string, text: string): DevFile {
    if (this.files.size >= DEVWS_LIMITS.maxFiles
      && !this.files.has(name)) {
      throw new Error("too-many-files");
    }
    const file = makeDevFile(name, text);
    if (file.sizeBytes > DEVWS_LIMITS.maxFileBytes) {
      throw new Error("file-too-large");
    }
    const total = [...this.files.values()]
      .reduce((n, f) => n + f.sizeBytes, 0) + file.sizeBytes;
    if (total > DEVWS_LIMITS.maxTotalBytes) throw new Error("project-too-large");
    this.files.set(file.name, file);
    return file;
  }

  /** In-memory edit: replaces content; cache invalidates by hash. */
  editFile(name: string, text: string): DevFile {
    if (!this.files.has(name)) throw new Error("unknown-file");
    return this.addFile(name, text);
  }

  removeFile(name: string): boolean {
    this.cache.delete(name);
    return this.files.delete(name);
  }

  searchFiles(query: string): DevFile[] {
    const q = query.trim().toLowerCase();
    const all = [...this.files.values()]
      .sort((a, b) => a.name.localeCompare(b.name));
    if (!q) return all;
    return all.filter((f) => f.name.toLowerCase().includes(q)
      || f.kind.includes(q) || f.language.includes(q));
  }

  suppress(file: string, ruleId: string, reason: string, line?: number): void {
    if (!reason.trim()) throw new Error("suppression-reason-required");
    this.suppressions.push({
      file, ruleId, line,
      reason: reason.trim().slice(0, 300),
      at: new Date().toISOString(),
    });
  }

  private isSuppressed(f: Finding): boolean {
    return this.suppressions.some((s) =>
      s.file === f.reference.value
      && s.ruleId === (f.ruleId ?? f.findingId)
      && (s.line === undefined || s.line === f.reference.line));
  }

  /** Scan all files; unchanged files (same content hash and same
   * rule set version) reuse cached findings — incremental analysis. */
  scan(onProgress?: (done: number, total: number) => void): {
    findings: Finding[]; summary: ScanSummary;
  } {
    const ruleKey = contentHash(JSON.stringify(this.rules));
    const all: Finding[] = [];
    const skipped: string[] = [];
    let scanned = 0;
    let cached = 0;
    let suppressed = 0;
    const files = [...this.files.values()];
    files.forEach((file, i) => {
      const key = `${file.name}|${ruleKey}`;
      const hit = this.cache.get(key);
      let findings: Finding[];
      if (hit && hit.hash === file.hash) {
        findings = hit.findings;
        cached++;
      } else if (file.kind === "other" || file.kind === "config") {
        findings = runCustomRules(this.rules, file);
        this.cache.set(key, { hash: file.hash, findings });
        scanned++;
        if (!findings.length) skipped.push(file.name);
      } else {
        findings = [...analyzeDevFile(file),
          ...runCustomRules(this.rules, file)];
        this.cache.set(key, { hash: file.hash, findings });
        scanned++;
      }
      for (const f of findings) {
        if (this.isSuppressed(f)) suppressed++;
        else if (all.length < DEVWS_LIMITS.maxFindings) all.push(f);
      }
      onProgress?.(i + 1, files.length);
    });
    this.lastScanAt = new Date().toISOString();
    const bySeverity: Record<Severity, number> = {
      INFO: 0, LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0,
    };
    const byKind: Record<string, number> = {};
    for (const f of all) bySeverity[f.severity]++;
    for (const file of files) byKind[file.kind] = (byKind[file.kind] ?? 0) + 1;
    all.sort((a, b) => severityRank(b.severity) - severityRank(a.severity)
      || a.reference.value.localeCompare(b.reference.value)
      || (a.reference.line ?? 0) - (b.reference.line ?? 0));
    return {
      findings: all,
      summary: {
        files: files.length, scannedFiles: scanned, cachedFiles: cached,
        skippedFiles: skipped, findings: all.length, suppressed,
        bySeverity, byKind,
      },
    };
  }

  findingsForFile(name: string): Finding[] {
    return this.scan().findings.filter((f) => f.reference.value === name);
  }

  dependencies(): Array<{ name: string; spec: string; manifest: string }> {
    const manifests = [...this.files.values()]
      .filter((f) => f.kind === "manifest" || f.kind === "lockfile");
    if (!manifests.length) return [];
    const analysis = analyzeSupplyChain(
      manifests.map((f) => ({ name: f.name, text: f.text })));
    return analysis.inventory.components.map((c) => ({
      name: c.sourceName,
      spec: c.pinnedVersion ?? c.versionSpec ?? "?",
      manifest: c.manifests[0] ?? c.sourceName,
    }));
  }
}

/* ---------------- basic syntax highlighting ---------------- */

export interface CodeToken { text: string; cls: string }

const KEYWORDS = new Set([
  "if", "else", "for", "while", "return", "function", "const", "let",
  "var", "class", "import", "from", "export", "new", "try", "catch",
  "def", "public", "private", "static", "void", "int", "string",
  "bool", "true", "false", "null", "None", "async", "await", "fn",
  "package", "func", "echo", "SELECT", "FROM", "WHERE",
]);

/** Tokenize one line for display highlighting. Purely presentational;
 * the UI renders tokens with textContent, never innerHTML. */
export function highlightLine(line: string): CodeToken[] {
  const tokens: CodeToken[] = [];
  const re = /(\/\/.*$|#.*$)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`)|\b(\d+(?:\.\d+)?)\b|([A-Za-z_$][\w$]*)/g;
  let last = 0;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line)) !== null) {
    if (m.index > last) tokens.push({ text: line.slice(last, m.index), cls: "" });
    if (m[1]) tokens.push({ text: m[1], cls: "tok-comment" });
    else if (m[2]) tokens.push({ text: m[2], cls: "tok-string" });
    else if (m[3]) tokens.push({ text: m[3], cls: "tok-number" });
    else if (m[4]) {
      tokens.push({
        text: m[4],
        cls: KEYWORDS.has(m[4]) ? "tok-keyword" : "",
      });
    }
    last = m.index + m[0].length;
  }
  if (last < line.length) tokens.push({ text: line.slice(last), cls: "" });
  return tokens.length ? tokens : [{ text: line, cls: "" }];
}

/* ---------------- custom rule SDK (declarative only) ---------------- */

export interface CustomRule {
  id: string;
  name: string;
  description: string;
  severity: Severity;
  confidence: number;
  languages: string[]; // SourceLanguage ids or ["all"]
  /** Declarative detection: literal substring or guarded regex. */
  match: { kind: "literal" | "regex"; pattern: string; caseInsensitive?: boolean };
  evidence: string;
  remediation: string;
  version: string;
  fixtures?: { positive: string[]; negative: string[] };
}

const FORBIDDEN_RULE_KEYS = [
  "code", "script", "command", "exec", "eval", "function",
  "handler", "callback", "shell", "url", "fetch",
];

export function validateCustomRule(input: unknown): {
  ok: boolean; errors: string[]; rule?: CustomRule;
} {
  const errors: string[] = [];
  if (typeof input !== "object" || input === null) {
    return { ok: false, errors: ["rule must be a JSON object"] };
  }
  const r = input as Record<string, unknown>;
  for (const key of Object.keys(r)) {
    if (FORBIDDEN_RULE_KEYS.includes(key.toLowerCase())) {
      errors.push(`forbidden field "${key}": rules are declarative data, never code`);
    }
  }
  const str = (k: string, max: number): string => {
    const v = r[k];
    if (typeof v !== "string" || !v.trim()) {
      errors.push(`${k} is required`);
      return "";
    }
    return v.trim().slice(0, max);
  };
  const id = str("id", 64);
  if (id && !/^[A-Z][A-Z0-9_-]{2,63}$/.test(id)) {
    errors.push("id must be UPPER-CASE letters/digits/-/_ (e.g. CUSTOM-001)");
  }
  const severity = str("severity", 16) as Severity;
  if (!SEVERITY_ORDER.includes(severity)) {
    errors.push("severity must be INFO|LOW|MEDIUM|HIGH|CRITICAL");
  }
  const confidence = typeof r.confidence === "number" ? r.confidence : NaN;
  if (!(confidence >= 0 && confidence <= 100)) {
    errors.push("confidence must be a number 0-100");
  }
  const languages = Array.isArray(r.languages)
    ? r.languages.filter((x): x is string => typeof x === "string")
    : [];
  if (!languages.length) errors.push("languages must be a non-empty array");
  for (const lang of languages) {
    if (lang !== "all" && !(ALL_LANGUAGES as string[]).includes(lang)) {
      errors.push(`unknown language "${lang}"`);
    }
  }
  const match = (typeof r.match === "object" && r.match !== null)
    ? r.match as Record<string, unknown> : {};
  for (const key of Object.keys(match)) {
    if (FORBIDDEN_RULE_KEYS.includes(key.toLowerCase())) {
      errors.push(`forbidden match field "${key}"`);
    }
  }
  const kind = match.kind === "regex" ? "regex" : "literal";
  const pattern = typeof match.pattern === "string" ? match.pattern : "";
  if (!pattern) errors.push("match.pattern is required");
  if (pattern.length > DEVWS_LIMITS.maxRulePatternChars) {
    errors.push(`match.pattern exceeds ${DEVWS_LIMITS.maxRulePatternChars} chars`);
  }
  if (kind === "regex" && pattern) {
    // ReDoS guard: reject nested quantifiers / backreferences.
    if (/(\([^)]*[+*][^)]*\))[+*]/.test(pattern) || /\\[1-9]/.test(pattern)) {
      errors.push("regex rejected: nested quantifier or backreference (ReDoS guard)");
    } else {
      try { new RegExp(pattern); } catch {
        errors.push("match.pattern is not a valid regular expression");
      }
    }
  }
  const version = str("version", 32) || "1.0.0";
  if (version && !/^\d+\.\d+\.\d+$/.test(version)) {
    errors.push("version must be semver x.y.z");
  }
  if (errors.length) return { ok: false, errors };
  const fixtures = (typeof r.fixtures === "object" && r.fixtures !== null)
    ? r.fixtures as Record<string, unknown> : undefined;
  const strArr = (v: unknown): string[] => Array.isArray(v)
    ? v.filter((x): x is string => typeof x === "string").slice(0, 20)
      .map((x) => x.slice(0, 500))
    : [];
  return {
    ok: true,
    errors: [],
    rule: {
      id,
      name: str("name", 120),
      description: str("description", 500),
      severity,
      confidence: Math.round(confidence),
      languages,
      match: {
        kind, pattern,
        caseInsensitive: match.caseInsensitive === true,
      },
      evidence: str("evidence", 300) || "Custom rule matched",
      remediation: str("remediation", 500) || "Review the matched code.",
      version,
      fixtures: fixtures
        ? { positive: strArr(fixtures.positive), negative: strArr(fixtures.negative) }
        : undefined,
    },
  };
}

export function ruleMatchesLine(rule: CustomRule, line: string): boolean {
  if (rule.match.kind === "literal") {
    return rule.match.caseInsensitive
      ? line.toLowerCase().includes(rule.match.pattern.toLowerCase())
      : line.includes(rule.match.pattern);
  }
  return new RegExp(rule.match.pattern,
    rule.match.caseInsensitive ? "i" : "").test(line.slice(0, 2000));
}

export function runCustomRules(rules: CustomRule[], file: DevFile): Finding[] {
  const out: Finding[] = [];
  for (const rule of rules.slice(0, DEVWS_LIMITS.maxRules)) {
    if (!rule.languages.includes("all")
      && !rule.languages.includes(file.language)) continue;
    file.text.split(/\r?\n/).forEach((line, idx) => {
      if (out.length >= 500 || !ruleMatchesLine(rule, line)) return;
      out.push({
        findingId: rule.id,
        scannerId: "web-devws-rules",
        category: "custom-rule",
        severity: rule.severity,
        confidence: rule.confidence,
        reference: { kind: "source", value: file.name, line: idx + 1 },
        evidence: redact(line.trim()).slice(0, 300),
        explanation: { bn: rule.description, en: rule.description },
        remediation: { bn: rule.remediation, en: rule.remediation },
        engineVersion: DEVWS_VERSION,
        ruleId: rule.id,
        language: file.language,
      });
    });
  }
  return out;
}

/** Test a rule against its fixtures (positive must match, negative
 * must not). Returns exact pass/fail counts. */
export function testCustomRule(rule: CustomRule): {
  passed: number; failed: number; failures: string[];
} {
  const failures: string[] = [];
  let passed = 0;
  for (const sample of rule.fixtures?.positive ?? []) {
    if (ruleMatchesLine(rule, sample)) passed++;
    else failures.push(`positive fixture did not match: ${sample.slice(0, 80)}`);
  }
  for (const sample of rule.fixtures?.negative ?? []) {
    if (!ruleMatchesLine(rule, sample)) passed++;
    else failures.push(`negative fixture matched: ${sample.slice(0, 80)}`);
  }
  return { passed, failed: failures.length, failures };
}

export function exampleCustomRule(): CustomRule {
  return {
    id: "CUSTOM-001",
    name: "Debug flag left enabled",
    description: "A debug flag is enabled in source code.",
    severity: "MEDIUM",
    confidence: 80,
    languages: ["all"],
    match: { kind: "regex", pattern: "DEBUG\\s*=\\s*true" },
    evidence: "DEBUG flag enabled",
    remediation: "Disable debug mode before release.",
    version: "1.0.0",
    fixtures: {
      positive: ["DEBUG = true;"],
      negative: ["DEBUG = false;"],
    },
  };
}

/* ---------------- configuration + quality gate ---------------- */

export interface DevConfig {
  failOn: Severity;
  maxFindings: number;
  exclude: string[];
  rulesFile?: string;
  allowlist: string[];
}

export const DEFAULT_CONFIG: DevConfig = {
  failOn: "HIGH", maxFindings: 5000, exclude: [], allowlist: [],
};

export function validateConfig(input: unknown): {
  ok: boolean; errors: string[]; config: DevConfig;
} {
  const errors: string[] = [];
  const config: DevConfig = { ...DEFAULT_CONFIG };
  if (typeof input !== "object" || input === null) {
    return { ok: false, errors: ["config must be a JSON object"], config };
  }
  const c = input as Record<string, unknown>;
  if (c.failOn !== undefined) {
    if (SEVERITY_ORDER.includes(c.failOn as Severity)) {
      config.failOn = c.failOn as Severity;
    } else errors.push("failOn must be INFO|LOW|MEDIUM|HIGH|CRITICAL");
  }
  if (c.maxFindings !== undefined) {
    if (typeof c.maxFindings === "number" && c.maxFindings > 0) {
      config.maxFindings = Math.min(c.maxFindings, DEVWS_LIMITS.maxFindings);
    } else errors.push("maxFindings must be a positive number");
  }
  for (const key of ["exclude", "allowlist"] as const) {
    if (c[key] !== undefined) {
      if (Array.isArray(c[key])
        && c[key].every((x) => typeof x === "string")) {
        config[key] = (c[key] as string[]).slice(0, 200);
      } else errors.push(`${key} must be an array of strings`);
    }
  }
  if (c.rulesFile !== undefined) {
    if (typeof c.rulesFile === "string") config.rulesFile = c.rulesFile;
    else errors.push("rulesFile must be a string path");
  }
  return { ok: errors.length === 0, errors, config };
}

export interface GateResult {
  passed: boolean;
  failOn: Severity;
  blocking: number;
  total: number;
  reason: string;
}

/** CI quality gate over real scan findings. */
export function evaluateGate(findings: Finding[], config: DevConfig): GateResult {
  const threshold = severityRank(config.failOn);
  const blocking = findings
    .filter((f) => severityRank(f.severity) >= threshold).length;
  const overLimit = findings.length > config.maxFindings;
  return {
    passed: blocking === 0 && !overLimit,
    failOn: config.failOn,
    blocking,
    total: findings.length,
    reason: blocking > 0
      ? `${blocking} finding(s) at or above ${config.failOn}`
      : overLimit
        ? `${findings.length} findings exceed maxFindings ${config.maxFindings}`
        : `no findings at or above ${config.failOn}`,
  };
}

/* ---------------- developer reporting ---------------- */

export interface DevReport {
  tool: string;
  toolVersion: string;
  sdkVersion: string;
  project: string;
  generatedAt: string;
  scope: string;
  summary: ScanSummary;
  findings: Finding[];
  limitations: string[];
}

export function buildDevReport(
  ws: DevWorkspace, findings: Finding[], summary: ScanSummary,
  scope = "imported project files",
): DevReport {
  return {
    tool: "SafePhone BD Developer Security Workspace",
    toolVersion: DEVWS_VERSION,
    sdkVersion: SDK_VERSION,
    project: ws.projectName,
    generatedAt: new Date().toISOString(),
    scope,
    summary,
    findings: findings.map((f) => ({
      ...f, evidence: redact(f.evidence).slice(0, 512),
    })),
    limitations: DEVWS_LIMITATIONS,
  };
}

function csvCell(value: string): string {
  return `"${value.replace(/"/g, '""').replace(/[\r\n]+/g, " ")}"`;
}

export function devReportCsv(report: DevReport): string {
  const rows = [[
    "ruleId", "severity", "confidence", "file", "line",
    "category", "evidence", "remediation",
  ].map(csvCell).join(",")];
  for (const f of report.findings) {
    rows.push([
      f.ruleId ?? f.findingId, f.severity, String(f.confidence),
      f.reference.value, String(f.reference.line ?? ""),
      f.category, f.evidence, f.remediation.en,
    ].map(csvCell).join(","));
  }
  return rows.join("\n") + "\n";
}

const SARIF_LEVEL: Record<Severity, string> = {
  CRITICAL: "error", HIGH: "error", MEDIUM: "warning",
  LOW: "note", INFO: "note",
};

/** SARIF 2.1.0 log (structure self-validated in tests; not run
 * through the official SARIF validator). */
export function devReportSarif(report: DevReport): Record<string, unknown> {
  const rules = new Map<string, Record<string, unknown>>();
  for (const f of report.findings) {
    const id = f.ruleId ?? f.findingId;
    if (!rules.has(id)) {
      rules.set(id, {
        id,
        name: id.replace(/[^A-Za-z0-9]/g, ""),
        shortDescription: { text: f.explanation.en.slice(0, 200) },
        fullDescription: { text: f.explanation.en.slice(0, 1000) },
        help: { text: f.remediation.en.slice(0, 1000) },
        defaultConfiguration: { level: SARIF_LEVEL[f.severity] },
        properties: { category: f.category, severity: f.severity },
      });
    }
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: {
        driver: {
          name: "SafePhone BD",
          version: report.toolVersion,
          informationUri: "https://darkibrahim193-tech.github.io/",
          rules: [...rules.values()],
        },
      },
      invocations: [{
        executionSuccessful: true,
        startTimeUtc: report.generatedAt,
      }],
      results: report.findings.map((f) => ({
        ruleId: f.ruleId ?? f.findingId,
        level: SARIF_LEVEL[f.severity],
        message: { text: f.explanation.en.slice(0, 1000) },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: f.reference.value },
            region: {
              startLine: Math.max(1, f.reference.line ?? 1),
              startColumn: Math.max(1, f.reference.column ?? 1),
              snippet: { text: redact(f.evidence).slice(0, 300) },
            },
          },
        }],
        properties: {
          confidence: f.confidence,
          category: f.category,
          severity: f.severity,
        },
      })),
      properties: {
        project: report.project,
        scope: report.scope,
        limitations: report.limitations,
      },
    }],
  };
}

function htmlEscape(text: string): string {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

export function devReportHtml(report: DevReport): string {
  const rows = report.findings.map((f) => `<tr><td>${htmlEscape(f.ruleId ?? f.findingId)}</td>`
    + `<td>${f.severity}</td><td>${htmlEscape(f.reference.value)}:${f.reference.line ?? ""}</td>`
    + `<td>${htmlEscape(redact(f.evidence))}</td>`
    + `<td>${htmlEscape(f.remediation.en)}</td></tr>`).join("\n");
  return `<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">`
    + `<title>SafePhone BD report — ${htmlEscape(report.project)}</title></head><body>`
    + `<h1>SafePhone BD Developer Security Report</h1>`
    + `<p>Project: ${htmlEscape(report.project)} · Tool v${report.toolVersion} · `
    + `${htmlEscape(report.generatedAt)} · Scope: ${htmlEscape(report.scope)}</p>`
    + `<p>Findings: ${report.summary.findings} `
    + `(CRITICAL ${report.summary.bySeverity.CRITICAL}, HIGH ${report.summary.bySeverity.HIGH}, `
    + `MEDIUM ${report.summary.bySeverity.MEDIUM}, LOW ${report.summary.bySeverity.LOW}, `
    + `INFO ${report.summary.bySeverity.INFO})</p>`
    + `<table border="1" cellspacing="0" cellpadding="4"><thead><tr>`
    + `<th>Rule</th><th>Severity</th><th>Location</th><th>Evidence</th><th>Remediation</th>`
    + `</tr></thead><tbody>\n${rows}\n</tbody></table>`
    + `<h2>Limitations</h2><ul>${report.limitations
      .map((l) => `<li>${htmlEscape(l)}</li>`).join("")}</ul>`
    + `</body></html>\n`;
}

export function devReportMarkdown(report: DevReport): string {
  const lines = [
    `# SafePhone BD Developer Security Report`,
    ``,
    `- Project: ${report.project}`,
    `- Tool: v${report.toolVersion} (SDK v${report.sdkVersion})`,
    `- Generated: ${report.generatedAt}`,
    `- Scope: ${report.scope}`,
    `- Findings: ${report.summary.findings} `
      + `(CRITICAL ${report.summary.bySeverity.CRITICAL}, `
      + `HIGH ${report.summary.bySeverity.HIGH}, `
      + `MEDIUM ${report.summary.bySeverity.MEDIUM}, `
      + `LOW ${report.summary.bySeverity.LOW}, `
      + `INFO ${report.summary.bySeverity.INFO})`,
    ``,
    `| Rule | Severity | Location | Evidence |`,
    `|---|---|---|---|`,
    ...report.findings.map((f) =>
      `| ${f.ruleId ?? f.findingId} | ${f.severity} | `
      + `${f.reference.value}:${f.reference.line ?? ""} | `
      + `${redact(f.evidence).replace(/\|/g, "\\|").slice(0, 160)} |`),
    ``,
    `## Limitations`,
    ...report.limitations.map((l) => `- ${l}`),
    ``,
  ];
  return lines.join("\n");
}

/* ---------------- TypeScript SDK (in-process local API) ---------------- */

export interface AnalyzeFileRequest { name: string; text: string }
export interface AnalyzeProjectRequest {
  project: string;
  files: AnalyzeFileRequest[];
  rules?: CustomRule[];
  config?: Partial<DevConfig>;
}
export interface AnalyzeProjectResponse {
  sdkVersion: string;
  project: string;
  findings: Finding[];
  summary: ScanSummary;
  gate: GateResult;
  report: DevReport;
}

/** Typed SDK over the real engines. Versioned (SDK_VERSION);
 * breaking changes bump the major version. This is the local API:
 * in-process calls, no server, no network. */
export class SafePhoneSdk {
  readonly version = SDK_VERSION;
  readonly toolVersion = DEVWS_VERSION;

  analyzeFile(request: AnalyzeFileRequest): Finding[] {
    if (!request?.name || typeof request.text !== "string") {
      throw new Error("invalid-request: name and text are required");
    }
    return analyzeDevFile(makeDevFile(request.name, request.text));
  }

  analyzeProject(request: AnalyzeProjectRequest): AnalyzeProjectResponse {
    if (!request?.project || !Array.isArray(request.files)) {
      throw new Error("invalid-request: project and files[] are required");
    }
    const ws = new DevWorkspace(request.project);
    for (const rule of request.rules ?? []) {
      const checked = validateCustomRule(rule);
      if (!checked.ok || !checked.rule) {
        throw new Error(`invalid-rule: ${checked.errors.join("; ")}`);
      }
      ws.rules.push(checked.rule);
    }
    for (const file of request.files) ws.addFile(file.name, file.text);
    const { findings, summary } = ws.scan();
    const { config } = validateConfig(request.config ?? {});
    return {
      sdkVersion: SDK_VERSION,
      project: ws.projectName,
      findings,
      summary,
      gate: evaluateGate(findings, config),
      report: buildDevReport(ws, findings, summary),
    };
  }

  validateRule(input: unknown): ReturnType<typeof validateCustomRule> {
    return validateCustomRule(input);
  }

  testRule(rule: CustomRule): ReturnType<typeof testCustomRule> {
    return testCustomRule(rule);
  }

  validateConfig(input: unknown): ReturnType<typeof validateConfig> {
    return validateConfig(input);
  }

  report(
    response: AnalyzeProjectResponse,
    format: "json" | "csv" | "sarif" | "html" | "markdown",
  ): string {
    switch (format) {
      case "json": return JSON.stringify(response.report, null, 2);
      case "csv": return devReportCsv(response.report);
      case "sarif": return JSON.stringify(devReportSarif(response.report), null, 2);
      case "html": return devReportHtml(response.report);
      case "markdown": return devReportMarkdown(response.report);
    }
  }
}

/** OpenAPI 3.0 contract describing the local SDK operations. This
 * documents the in-process API surface for integrators; SafePhone
 * BD does not bundle an HTTP server, so there is no live endpoint,
 * authentication or rate limiting to claim. */
export function localApiOpenApi(): Record<string, unknown> {
  const finding = {
    type: "object",
    properties: {
      findingId: { type: "string" },
      ruleId: { type: "string" },
      severity: { enum: SEVERITY_ORDER },
      confidence: { type: "number" },
      evidence: { type: "string" },
      reference: {
        type: "object",
        properties: {
          kind: { type: "string" }, value: { type: "string" },
          line: { type: "integer" }, column: { type: "integer" },
        },
      },
    },
  };
  const op = (summary: string, request: unknown, response: unknown) => ({
    post: {
      summary,
      requestBody: {
        required: true,
        content: { "application/json": { schema: request } },
      },
      responses: {
        200: {
          description: "Result",
          content: { "application/json": { schema: response } },
        },
        400: { description: "Invalid request (validation error)" },
      },
    },
  });
  return {
    openapi: "3.0.3",
    info: {
      title: "SafePhone BD Local Developer API",
      version: SDK_VERSION,
      description: "In-process SDK contract. No HTTP server is bundled; "
        + "operations map 1:1 to SafePhoneSdk methods and CLI commands. "
        + "All analysis is local; no data leaves the device.",
    },
    paths: {
      "/analyze/file": op("Analyze one file",
        { type: "object", required: ["name", "text"],
          properties: { name: { type: "string" }, text: { type: "string" } } },
        { type: "array", items: finding }),
      "/analyze/project": op("Analyze a project (files[])",
        { type: "object", required: ["project", "files"],
          properties: {
            project: { type: "string" },
            files: { type: "array", items: {
              type: "object",
              properties: { name: { type: "string" }, text: { type: "string" } },
            } },
          } },
        { type: "object", properties: {
          findings: { type: "array", items: finding },
          gate: { type: "object" },
        } }),
      "/rules/validate": op("Validate a declarative custom rule",
        { type: "object" },
        { type: "object", properties: {
          ok: { type: "boolean" },
          errors: { type: "array", items: { type: "string" } },
        } }),
      "/config/validate": op("Validate developer configuration",
        { type: "object" },
        { type: "object", properties: { ok: { type: "boolean" } } }),
      "/report": op("Render a report (json|csv|sarif|html|markdown)",
        { type: "object", properties: {
          format: { enum: ["json", "csv", "sarif", "html", "markdown"] },
        } },
        { type: "string" }),
    },
    components: { schemas: { Finding: finding } },
  };
}
