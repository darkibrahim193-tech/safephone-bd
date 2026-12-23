/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import {
  analyzeProject, analyzeDependencies, detectLanguage, isManifest,
  ANALYZER_REGISTRY, ALL_LANGUAGES, BUILTIN_VULN_DB,
} from "./source.js";
import type {
  SourceFileInput, SourceLanguage, VulnDb,
} from "./source.js";
import {
  analyzeInfraProject, analyzeInfraText, detectInfraFormat,
  INFRA_RULES, INFRA_RULE_MAP,
} from "./infra.js";
import type { InfraFormat } from "./infra.js";
import type { CloudFinding } from "./cloud.js";
import { contentHash } from "./devws.js";
import { redact } from "./tools.js";
import type {
  AnalysisResult, Finding, LocalizedText, Severity,
} from "./types.js";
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

/** Phase 57 — Universal Code Analysis Integration & Unified
 * Scanning Engine.
 *
 * This module is an ORCHESTRATOR, not another analyzer: it routes
 * each supplied file to exactly the existing engine that owns it
 * (16 AST language engines via source.ts project analysis, the
 * Phase 29+56 infrastructure engine via infra.ts, and the shared
 * dependency audit), normalizes every finding into one schema,
 * correlates duplicates across engines, and computes a transparent
 * risk score. No engine is rewritten and no rule is duplicated.
 *
 * Honest limits: all parsers are the project's own bounded parsers
 * (not upstream compilers); cancellation and timeouts are
 * cooperative (checked between files/buckets — synchronous JS
 * parsing cannot be preempted); there is no Web Worker, desktop or
 * remote execution in this phase; shipped threat intel is empty,
 * so dependency vulnerability correlation only uses intel the user
 * imported. Scanned code/scripts/containers are NEVER executed,
 * nothing is deployed and no live cloud/cluster is contacted.
 * Evidence secrets are redacted by the engines and re-redacted
 * here defensively. Progress counts are real completed
 * files/analyzers only — never fabricated percentages. */

export const UNIVERSAL_VERSION = "2.0.0";
export const UNIVERSAL_RULESET_VERSION = "phase57-1";

export const UNIVERSAL_LIMITATIONS: string[] = [
  "Own bounded parsers for every language (not upstream compilers); no full semantic/type resolution is claimed.",
  "Cancellation/timeout is cooperative: checked between files and analyzer buckets; a synchronous parse already running cannot be preempted in JavaScript.",
  "No Web Worker, desktop or remote execution in this phase; analysis runs locally in the PWA (ARM64-compatible JavaScript, no compiler toolchains bundled).",
  "Shipped threat intelligence is empty: dependency findings correlate only against intel/vuln data the user imported; absence of a match is not proof of safety.",
  "Incremental mode caches per-file findings; cross-file engine summaries are recomputed in full mode, while duplicate correlation and risk are always recomputed on the merged set.",
  "Unsupported or oversized files are listed as skipped, never fake-scanned. Malformed files are labelled by their engine diagnostics where available.",
  "Nothing scanned is executed, deployed or connected to; secrets are redacted in findings, cache and reports.",
];

/* ================= types ================= */

export type UniversalScanMode =
  | "full" | "directory" | "files" | "language"
  | "config-only" | "dependency-only" | "incremental";

export type RouteKind =
  | "source" | "config" | "dependency" | "infra" | "unsupported";

export type ValidationStatus =
  | "CONFIRMED" | "POTENTIAL" | "OBSERVATION" | "NOT_ASSESSED";

export interface UniversalFile { name: string; text: string }

export interface DetectedFile {
  name: string;
  language: string;
  kind: RouteKind;
  analyzerId: string;
  evidence: string;
  loc: number;
  bytes: number;
  hash: string;
  skippedReason?: string;
  cached?: boolean;
}

export interface ProjectDetection {
  type: string;
  evidenceFiles: string[];
  languages: string[];
}

export interface UniversalFinding {
  findingId: string;
  ruleId: string;
  analyzer: string;
  language: string;
  kind: RouteKind;
  file: string;
  line: number | null;
  column: number | null;
  evidence: string;
  severity: Severity;
  confidence: number;
  cwe: string | null;
  owasp: string | null;
  category: string;
  description: LocalizedText;
  impact: LocalizedText;
  remediation: LocalizedText;
  references: string[];
  detectionMethod: string;
  validationStatus: ValidationStatus;
  affectedResource: string | null;
  intel: { source: string | null; freshness: string | null;
    id?: string; cvssScore?: number; knownExploited?: boolean } | null;
  contributingAnalyzers: string[];
  mergedFrom: string[];
  mergeExplanation: string | null;
  relatedFindingIds: string[];
  cached: boolean;
  original: Record<string, unknown>;
}

export interface AnalyzerStatus {
  id: string;
  name: string;
  status: "pending" | "running" | "done" | "failed" | "skipped";
  files: number;
  findings: number;
  ms: number;
  reason?: string;
}

export interface RiskFactor {
  factor: string;
  points: number;
  detail: string;
}

export interface UniversalRisk {
  score: number;
  level: Severity;
  factors: RiskFactor[];
  chains: string[];
  priorities: Array<{
    findingId: string; ruleId: string; file: string;
    line: number | null; severity: Severity; confidence: number;
    priorityScore: number; rationale: string;
  }>;
  notAssessed: string[];
}

export interface UniversalScanResult {
  version: string;
  rulesetVersion: string;
  mode: UniversalScanMode;
  cancelled: boolean;
  startedAt: string;
  durationMs: number;
  files: DetectedFile[];
  projects: ProjectDetection[];
  languageCoverage: Array<{
    language: string; files: number; loc: number; findings: number;
  }>;
  analyzers: AnalyzerStatus[];
  findings: UniversalFinding[];
  duplicates: {
    beforeMerge: number; afterMerge: number; merged: number;
    explanations: string[];
  };
  risk: UniversalRisk;
  severityCounts: Record<Severity, number>;
  skipped: Array<{ name: string; reason: string }>;
  unsupported: string[];
  cacheStats: { hits: number; misses: number; stored: number };
  intelNote: string;
  limitations: string[];
}

export interface UniversalProgress {
  filesDone: number;
  totalFiles: number;
  analyzersDone: number;
  totalAnalyzers: number;
  current: string;
}

export interface ExtraAnalyzer {
  id: string;
  name: string;
  match: (file: UniversalFile) => boolean;
  run: (files: UniversalFile[]) =>
    UniversalFinding[] | Promise<UniversalFinding[]>;
}

export interface UniversalScanOptions {
  mode?: UniversalScanMode;
  directory?: string;
  selectedFiles?: string[];
  languages?: string[];
  cache?: UniversalScanCache;
  rulesetVersion?: string;
  vulnDb?: VulnDb;
  shouldCancel?: () => boolean;
  onProgress?: (progress: UniversalProgress) => void;
  maxFiles?: number;
  maxFileBytes?: number;
  maxTotalBytes?: number;
  extraAnalyzers?: ExtraAnalyzer[];
}

/* ================= analyzer registry ================= */

export interface UniversalAnalyzerInfo {
  id: string;
  name: string;
  languages: string[];
  capabilities: Array<"source" | "config" | "dependency" | "infra">;
  ruleCount: number | null;
  method: string;
  sharedEngineWith?: string[];
}

const SHARED: Record<string, string[]> = {
  javascript: ["typescript"], typescript: ["javascript"],
  c: ["cpp"], cpp: ["c"],
};

export const UNIVERSAL_ANALYZERS: UniversalAnalyzerInfo[] = [
  ...ANALYZER_REGISTRY.map((entry) => ({
    id: `lang-${entry.languageId}`,
    name: `${entry.languageId} AST analyzer`,
    languages: [entry.languageId],
    capabilities: (entry.languageId === "sql"
      ? ["source", "config"]
      : ["source", "config", "dependency"]) as
      UniversalAnalyzerInfo["capabilities"],
    ruleCount: entry.ruleCount,
    method: entry.method,
    ...(SHARED[entry.languageId]
      ? { sharedEngineWith: SHARED[entry.languageId] } : {}),
  })),
  {
    id: "infra",
    name: "Infrastructure & configuration analyzer (Phase 29 CLD + Phase 56 INFRA)",
    languages: ["dockerfile", "compose", "kubernetes", "terraform",
      "cloudformation", "bicep", "ansible", "helm",
      "github-actions", "gitlab-ci", "jenkins", "iam-json", "sbom"],
    capabilities: ["config", "infra", "dependency"],
    // 85 CLD rules (Phase 29, verified in cloud.ts) + INFRA rules.
    ruleCount: 85 + INFRA_RULES.length,
    method: "Bounded YAML/HCL/Dockerfile parsers + static config rules; Helm templates not rendered; nothing deployed or connected to",
  },
  {
    id: "dependency",
    name: "Dependency & SBOM audit (shared)",
    languages: ["manifests", "lockfiles", "sbom"],
    capabilities: ["dependency"],
    ruleCount: null,
    method: "Static manifest/lockfile parsing per ecosystem; vulnerability correlation only against user-imported intel (shipped dataset empty)",
  },
];

/** Capability matrix from live registries (evidence, not claims
 * copied from phase prompts). JS/TS share one 66-rule engine and
 * C/C++ share one 71-rule engine, so per-language counts repeat
 * the shared engine count and are labelled as shared. */
export function universalCapabilityMatrix(): Array<{
  analyzer: string; languages: string; rules: number | null;
  capabilities: string; method: string; label: string;
}> {
  return UNIVERSAL_ANALYZERS.map((a) => ({
    analyzer: a.id,
    languages: a.languages.join(", ")
      + (a.sharedEngineWith
        ? ` (shared engine with ${a.sharedEngineWith.join(", ")})` : ""),
    rules: a.ruleCount,
    capabilities: a.capabilities.join(", "),
    method: a.method,
    label: "PARTIALLY SUPPORTED",
  }));
}

/* ================= rule metadata index (CWE/OWASP) ================= */

interface RuleMetaLite {
  cwe?: string; owasp?: string; references?: string[];
}
const RULE_META = new Map<string, RuleMetaLite>();
const RULE_META_BY_LANG = new Map<string, RuleMetaLite>();
function indexRules(
  languages: string[],
  rules: Array<{ id: string; cwe?: string; owasp?: string;
    references?: string | string[] }>,
): void {
  for (const rule of rules) {
    const lite: RuleMetaLite = {
      cwe: rule.cwe, owasp: rule.owasp,
      references: rule.references === undefined ? undefined
        : Array.isArray(rule.references) ? rule.references
        : [rule.references],
    };
    if (!RULE_META.has(rule.id)) RULE_META.set(rule.id, lite);
    for (const lang of languages) {
      RULE_META_BY_LANG.set(`${lang}|${rule.id}`, lite);
    }
  }
}
indexRules(["java"], JAVA_RULES);
indexRules(["kotlin"], KOTLIN_RULES);
indexRules(["javascript", "typescript"], JSTS_RULES);
indexRules(["python"], PYTHON_RULES);
indexRules(["php"], PHP_RULES);
indexRules(["go"], GO_RULES);
indexRules(["c", "cpp"], CXX_RULES);
indexRules(["rust"], RUST_RULES);
indexRules(["csharp"], CSHARP_RULES);
indexRules(["swift"], SWIFT_RULES);
indexRules(["dart"], DART_RULES);
indexRules(["ruby"], RUBY_RULES);
indexRules(["sql"], SQL_RULES);
indexRules(["bash"], BASH_RULES);

/* ================= file detection / routing ================= */

const SOURCE_CONFIG_NAMES =
  /(^|\/)(androidmanifest\.xml|info\.plist|[^/]+\.entitlements|appsettings(\.[^/]+)?\.json|database\.yml|pg_hba\.conf|postgresql\.conf|my\.cnf|mariadb\.cnf|schema\.prisma|network_security_config\.xml|file_paths\.xml|proguard[^/]*|consumer-rules\.pro|web\.config|application\.(properties|ya?ml)|settings\.py)$/i;

const MANIFEST_PROJECT: Array<[RegExp, string, string[]]> = [
  [/(^|\/)pom\.xml$/i, "Java/Maven", ["java"]],
  [/(^|\/)build\.gradle(\.kts)?$/i, "Java/Kotlin Gradle", ["java", "kotlin"]],
  [/(^|\/)package\.json$/i, "JavaScript/TypeScript (npm)", ["javascript", "typescript"]],
  [/(^|\/)tsconfig\.json$/i, "TypeScript", ["typescript"]],
  [/(^|\/)(pyproject\.toml|requirements[^/]*\.txt|setup\.py|pipfile)$/i, "Python", ["python"]],
  [/(^|\/)composer\.json$/i, "PHP/Composer", ["php"]],
  [/(^|\/)go\.mod$/i, "Go module", ["go"]],
  [/(^|\/)cargo\.toml$/i, "Rust/Cargo", ["rust"]],
  [/\.(csproj|sln)$/i, "C#/.NET", ["csharp"]],
  [/(^|\/)package\.swift$/i, "Swift Package", ["swift"]],
  [/(^|\/)podfile$/i, "iOS/CocoaPods", ["swift"]],
  [/(^|\/)pubspec\.ya?ml$/i, "Dart/Flutter", ["dart"]],
  [/(^|\/)gemfile$/i, "Ruby/Bundler", ["ruby"]],
  [/(^|\/)dockerfile(\.[^/]+)?$/i, "Docker", ["dockerfile"]],
  [/(^|\/)(docker-)?compose\.ya?ml$/i, "Docker Compose", ["compose"]],
  [/\.tf$/i, "Terraform/OpenTofu", ["terraform"]],
  [/(^|\/)chart\.ya?ml$/i, "Helm chart", ["helm"]],
  [/(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i, "GitHub Actions", ["github-actions"]],
  [/(^|\/)\.gitlab-ci\.ya?ml$/i, "GitLab CI", ["gitlab-ci"]],
  [/(^|\/)jenkinsfile$/i, "Jenkins", ["jenkins"]],
  [/\.sql$/i, "SQL/database", ["sql"]],
  [/(^|\/)cmakelists\.txt$/i, "C/C++ CMake", ["c", "cpp"]],
  [/(^|\/)makefile$/i, "C/C++ Make", ["c", "cpp"]],
];

export function detectProjects(
  files: UniversalFile[],
): ProjectDetection[] {
  const byType = new Map<string, ProjectDetection>();
  for (const file of files) {
    const name = file.name.replace(/\\/g, "/");
    for (const [pattern, type, languages] of MANIFEST_PROJECT) {
      if (pattern.test(name)) {
        const existing = byType.get(type)
          ?? { type, evidenceFiles: [], languages };
        if (!existing.evidenceFiles.includes(name)) {
          existing.evidenceFiles.push(name);
        }
        byType.set(type, existing);
      }
    }
    // Kubernetes evidence is content-based (apiVersion+kind),
    // never inferred from a folder name alone.
    if (/\.ya?ml$/i.test(name)
      && /apiVersion\s*:/.test(file.text.slice(0, 4000))
      && /(^|\n)kind\s*:/.test(file.text.slice(0, 4000))) {
      const existing = byType.get("Kubernetes")
        ?? { type: "Kubernetes", evidenceFiles: [],
          languages: ["kubernetes"] };
      if (!existing.evidenceFiles.includes(name)) {
        existing.evidenceFiles.push(name);
      }
      byType.set("Kubernetes", existing);
    }
    if (/(^|\/)config\.ru$/.test(name.toLowerCase())
      || /(^|\/)gemfile\.lock$/i.test(name)) {
      const existing = byType.get("Ruby/Rails")
        ?? { type: "Ruby/Rails", evidenceFiles: [],
          languages: ["ruby"] };
      if (!existing.evidenceFiles.includes(name)) {
        existing.evidenceFiles.push(name);
      }
      byType.set("Ruby/Rails", existing);
    }
  }
  return [...byType.values()]
    .sort((a, b) => a.type.localeCompare(b.type));
}

export function routeFile(file: UniversalFile): DetectedFile {
  const name = file.name.replace(/\\/g, "/").slice(0, 300);
  const base = name.split("/").pop()?.toLowerCase() ?? "";
  const bytes = new TextEncoder().encode(file.text).length;
  const loc = file.text ? file.text.split(/\r?\n/).length : 0;
  const hash = contentHash(file.text);
  const make = (
    language: string, kind: RouteKind, analyzerId: string,
    evidence: string,
  ): DetectedFile => ({
    name, language, kind, analyzerId, evidence, loc, bytes, hash,
  });
  if (file.text.includes("\0")) {
    return { ...make("binary", "unsupported", "none",
      "NUL bytes present (binary content)"),
      skippedReason: "binary file — not text-analyzed" };
  }
  const infraFormat: InfraFormat = detectInfraFormat(name, file.text);
  const infraByName =
    base === "dockerfile" || base.startsWith("dockerfile.")
    || base.endsWith(".dockerfile") || base === ".dockerignore"
    || base === "jenkinsfile" || base.endsWith(".jenkinsfile")
    || base === ".gitlab-ci.yml" || base === ".gitlab-ci.yaml"
    || /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(name.toLowerCase())
    || /^(docker-)?compose\.(ya?ml|json)$/.test(base)
    || /\.compose\.ya?ml$/.test(base)
    || /\.tf(vars)?(\.json)?$/.test(base) || base.endsWith(".bicep")
    || base === "chart.yaml" || base === "chart.yml";
  if (infraByName && infraFormat !== "unknown") {
    return make(infraFormat, "infra", "infra",
      `infrastructure filename (${base})`);
  }
  if (isManifest(name)) {
    return make("manifest", "dependency", "dependency",
      "dependency manifest/lockfile/build file");
  }
  if (SOURCE_CONFIG_NAMES.test(name)) {
    const lang = /androidmanifest|network_security|file_paths|proguard|consumer-rules/i
      .test(base) ? "kotlin"
      : /info\.plist|entitlements|podfile/i.test(base) ? "swift"
      : /appsettings|web\.config/i.test(base) ? "csharp"
      : /pg_hba|postgresql|my\.cnf|mariadb|schema\.prisma/i.test(base)
        ? "sql"
      : /database\.yml/i.test(base) ? "ruby"
      : /settings\.py/i.test(base) ? "python" : "java";
    return make(lang, "config", `lang-${lang}`,
      "platform/database configuration owned by language engine");
  }
  let language = detectLanguage(file.text, name);
  if (language === "unknown"
    && /^\s*(?:import|from)\s+[\w.]+/m.test(file.text)
    && /\b(?:print|os\.system|subprocess|def\s+\w+\s*\()/.test(file.text)
    && !/[;{}]\s*$/m.test(file.text.slice(0, 2000))) {
    language = "python";
  }
  // CDK/Pulumi programs are source files first; the infra engine
  // also pattern-checks them (correlation, deduped downstream).
  if ((infraFormat === "aws-cdk" || infraFormat === "pulumi")
    && language !== "unknown") {
    return make(language, "source", `lang-${language}`,
      `source file with ${infraFormat} constructs (also infra-checked)`);
  }
  if (language !== "unknown" && ALL_LANGUAGES.includes(language)) {
    const shebang = file.text.startsWith("#!");
    return make(language, "source", `lang-${language}`,
      shebang && !base.includes(".")
        ? "shebang line" : `extension/content detection (${base})`);
  }
  if (infraFormat !== "unknown") {
    return make(infraFormat, "infra", "infra",
      `infrastructure content detection (${infraFormat})`);
  }
  if (/\.(json|ya?ml|toml|ini|env|xml|conf|cfg)$/.test(base)
    || base === ".env" || base.startsWith(".env.")) {
    return make("config", "config", "infra",
      "generic configuration file (secret/config checks)");
  }
  return { ...make("unknown", "unsupported", "none",
    "no supported language/config evidence"),
    skippedReason: "unsupported language/format — listed, not scanned" };
}

/* ================= normalization ================= */

function fingerprint(parts: string[]): string {
  return contentHash(parts.join("|")).slice(0, 16);
}

function validationFrom(
  verification: string | undefined, severity: Severity,
  confidence: number,
): ValidationStatus {
  if (verification === "CONFIRMED") return "CONFIRMED";
  if (verification === "POTENTIAL") return "POTENTIAL";
  if (severity === "INFO") return "OBSERVATION";
  // Never upgrade: without engine verification the finding stays
  // POTENTIAL regardless of confidence score.
  void confidence;
  return "POTENTIAL";
}

const IMPACT: Record<Severity, LocalizedText> = {
  CRITICAL: { bn: "সম্পূর্ণ দখল বা বড় data ফাঁসের ঝুঁকি।",
    en: "Risk of full compromise or major data exposure." },
  HIGH: { bn: "গুরুত্বপূর্ণ নিরাপত্তা ভাঙনের ঝুঁকি।",
    en: "Risk of a serious security breach." },
  MEDIUM: { bn: "শর্তসাপেক্ষে কাজে লাগানো যেতে পারে।",
    en: "May be exploitable under the right conditions." },
  LOW: { bn: "সীমিত প্রভাব, তবে ঠিক করা ভালো।",
    en: "Limited impact, but worth fixing." },
  INFO: { bn: "পর্যবেক্ষণ — সরাসরি দুর্বলতা নয়।",
    en: "Observation — not directly a vulnerability." },
};

export function normalizeSourceFinding(
  finding: Finding, detected: DetectedFile | undefined,
  cached = false,
): UniversalFinding {
  const ruleId = finding.ruleId ?? finding.findingId;
  const language = finding.language ?? detected?.language ?? "unknown";
  const file = finding.reference.value;
  const line = finding.reference.line ?? null;
  const meta = RULE_META_BY_LANG.get(`${language}|${ruleId}`)
    ?? RULE_META.get(ruleId);
  const evidence = redact(finding.evidence).slice(0, 512);
  return {
    findingId: `UF-${fingerprint([`lang-${language}`, ruleId, file,
      String(line ?? ""), evidence])}`,
    ruleId,
    analyzer: `lang-${language}`,
    language,
    kind: detected?.kind ?? "source",
    file,
    line,
    column: finding.reference.column ?? null,
    evidence,
    severity: finding.severity,
    confidence: finding.confidence,
    cwe: finding.cwe ?? meta?.cwe ?? null,
    owasp: meta?.owasp ?? null,
    category: finding.category,
    description: finding.explanation,
    impact: IMPACT[finding.severity],
    remediation: finding.remediation,
    references: meta?.references ?? [],
    detectionMethod: "AST/taint static analysis (own parser)",
    validationStatus: validationFrom(
      finding.verification, finding.severity, finding.confidence),
    affectedResource: null,
    intel: finding.intel
      ? { source: finding.intel.dataset ?? "imported intel",
          freshness: null, id: finding.intel.cveId,
          cvssScore: finding.intel.cvssScore,
          knownExploited: finding.intel.knownExploited }
      : null,
    contributingAnalyzers: [`lang-${language}`],
    mergedFrom: [],
    mergeExplanation: null,
    relatedFindingIds: [],
    cached,
    original: {
      findingId: finding.findingId, scannerId: finding.scannerId,
      category: finding.category, engineVersion: finding.engineVersion,
      analyzerVersion: finding.analyzerVersion ?? null,
      source: finding.source ?? null,
    },
  };
}

export function normalizeCloudFinding(
  finding: CloudFinding, file: string, format: string,
  cached = false,
): UniversalFinding {
  const rule = INFRA_RULE_MAP.get(finding.id);
  const evidence = redact(finding.evidence).slice(0, 512);
  return {
    findingId: `UF-${fingerprint(["infra", finding.id, file,
      String(finding.line ?? ""), evidence])}`,
    ruleId: finding.id,
    analyzer: "infra",
    language: format,
    kind: "infra",
    file,
    line: finding.line ?? null,
    column: null,
    evidence,
    severity: finding.severity,
    confidence: finding.confidence,
    cwe: finding.cwe ?? rule?.cwe ?? null,
    owasp: (rule?.framework ?? finding.framework)
      .find((f) => /OWASP/i.test(f)) ?? null,
    category: finding.category,
    description: finding.explanation,
    impact: IMPACT[finding.severity],
    remediation: finding.remediation,
    references: rule?.framework ?? finding.framework,
    detectionMethod: "infrastructure/configuration static analysis",
    validationStatus: validationFrom(
      finding.verification, finding.severity, finding.confidence),
    affectedResource: redact(finding.resource).slice(0, 256),
    intel: null,
    contributingAnalyzers: ["infra"],
    mergedFrom: [],
    mergeExplanation: null,
    relatedFindingIds: [],
    cached,
    original: {
      name: finding.name, resource: redact(finding.resource),
      framework: finding.framework,
      verification: finding.verification,
    },
  };
}

/* ================= duplicate correlation ================= */

function evidenceTokens(evidence: string): Set<string> {
  return new Set(evidence.toLowerCase()
    .replace(/\[redacted[^\]]*\]/g, " redacted ")
    .split(/[^a-z0-9_./-]+/)
    .filter((t) => t.length >= 4));
}

const SECRET_CATEGORY = /secret|credential|hardcoded/i;

export function correlateDuplicates(
  input: UniversalFinding[],
): { findings: UniversalFinding[]; explanations: string[] } {
  const sorted = [...input].sort((a, b) =>
    a.file.localeCompare(b.file)
    || (a.line ?? 0) - (b.line ?? 0)
    || a.ruleId.localeCompare(b.ruleId));
  const kept: UniversalFinding[] = [];
  const explanations: string[] = [];
  // Phase 59 optimization, semantics identical to the previous
  // O(n^2) scan: a merge requires same file AND (same line, or
  // lines within 1), and a related link requires same file+line.
  // Candidates outside that window can never match, so only the
  // same-file bucket is scanned, evidence is tokenized once per
  // finding (WeakMap), and overlap is computed only when the
  // cheaper conditions already hold. Bucket order equals kept
  // order filtered by file, so first-match choice is unchanged.
  const byFile = new Map<string, UniversalFinding[]>();
  const keptIndex = new Map<UniversalFinding, number>();
  const tokenCache = new WeakMap<UniversalFinding, Set<string>>();
  const secretCache = new WeakMap<UniversalFinding, boolean>();
  const tokensOf = (f: UniversalFinding): Set<string> => {
    let t = tokenCache.get(f);
    if (!t) { t = evidenceTokens(f.evidence); tokenCache.set(f, t); }
    return t;
  };
  const isSecret = (f: UniversalFinding): boolean => {
    let v = secretCache.get(f);
    if (v === undefined) {
      v = SECRET_CATEGORY.test(f.category);
      secretCache.set(f, v);
    }
    return v;
  };
  const overlapOf = (a: UniversalFinding, b: UniversalFinding): number => {
    const ta = tokensOf(a);
    const tb = tokensOf(b);
    if (!ta.size || !tb.size) return 0;
    let shared = 0;
    for (const t of ta) if (tb.has(t)) shared++;
    return shared / Math.min(ta.size, tb.size);
  };
  for (const finding of sorted) {
    let mergedInto: UniversalFinding | null = null;
    let reason = "";
    const bucket = byFile.get(finding.file) ?? [];
    if (finding.line !== null) {
      for (const existing of bucket) {
        if (existing.line === null
          || Math.abs(existing.line - finding.line) > 1) continue;
        const sameLine = existing.line === finding.line;
        if (sameLine && existing.ruleId === finding.ruleId) {
          mergedInto = existing;
          reason = `exact duplicate: same file, line ${finding.line} and rule ${finding.ruleId} reported by ${existing.analyzer} and ${finding.analyzer}`;
          break;
        }
        const sameCwe = existing.cwe !== null
          && existing.cwe === finding.cwe;
        const bothSecret = isSecret(existing) && isSecret(finding);
        if ((sameCwe || bothSecret)
          && existing.analyzer !== finding.analyzer) {
          const overlap = overlapOf(existing, finding);
          if (overlap >= 0.34) {
            mergedInto = existing;
            reason = `same underlying issue at ${finding.file}:${finding.line} `
              + `(${sameCwe ? `shared ${finding.cwe}` : "both secret findings"}, `
              + `evidence overlap ${Math.round(overlap * 100)}%) reported by `
              + `${existing.analyzer} (${existing.ruleId}) and `
              + `${finding.analyzer} (${finding.ruleId})`;
            break;
          }
        }
      }
    }
    if (mergedInto) {
      // Keep the stronger-evidence record as primary; never lose
      // the contributing analyzer or its rule.
      const primary = mergedInto.confidence >= finding.confidence
        ? mergedInto : finding;
      const secondary = primary === mergedInto ? finding : mergedInto;
      primary.contributingAnalyzers = [...new Set([
        ...primary.contributingAnalyzers,
        ...secondary.contributingAnalyzers])];
      primary.mergedFrom = [...new Set([
        ...primary.mergedFrom, secondary.findingId,
        ...secondary.mergedFrom])];
      primary.mergeExplanation = reason;
      if (primary !== mergedInto) {
        const idx = keptIndex.get(mergedInto);
        if (idx !== undefined) {
          kept[idx] = primary;
          keptIndex.delete(mergedInto);
          keptIndex.set(primary, idx);
        }
        const bIdx = bucket.indexOf(mergedInto);
        if (bIdx >= 0) bucket[bIdx] = primary;
      }
      explanations.push(reason);
    } else {
      // Related (not merged): same file+line, different issue.
      if (finding.line !== null) {
        for (const existing of bucket) {
          if (existing.line === finding.line
            && existing.ruleId !== finding.ruleId) {
            finding.relatedFindingIds.push(existing.findingId);
            existing.relatedFindingIds.push(finding.findingId);
          }
        }
      }
      keptIndex.set(finding, kept.length);
      kept.push(finding);
      bucket.push(finding);
      byFile.set(finding.file, bucket);
    }
  }
  return { findings: kept, explanations };
}

/* ================= risk correlation ================= */

const SEVERITY_WEIGHT: Record<Severity, number> = {
  CRITICAL: 25, HIGH: 14, MEDIUM: 6, LOW: 2, INFO: 0.5,
};
const VALIDATION_MULTIPLIER: Record<ValidationStatus, number> = {
  CONFIRMED: 1, POTENTIAL: 0.65, OBSERVATION: 0.25, NOT_ASSESSED: 0,
};

export function computeUniversalRisk(
  findings: UniversalFinding[], notAssessed: string[] = [],
): UniversalRisk {
  const factors: RiskFactor[] = [];
  const bySeverity = new Map<Severity, UniversalFinding[]>();
  for (const f of findings) {
    const list = bySeverity.get(f.severity) ?? [];
    list.push(f);
    bySeverity.set(f.severity, list);
  }
  let total = 0;
  for (const severity of
    ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as Severity[]) {
    const list = bySeverity.get(severity) ?? [];
    if (!list.length) continue;
    // Diminishing returns: sorted by confidence, each next finding
    // of the same severity counts less; duplicates already merged.
    const sorted = [...list].sort((a, b) => b.confidence - a.confidence);
    let points = 0;
    sorted.forEach((f, i) => {
      points += SEVERITY_WEIGHT[severity]
        * VALIDATION_MULTIPLIER[f.validationStatus]
        * (f.confidence / 100)
        * (1 / (1 + i * 0.55));
    });
    points = Math.round(points * 10) / 10;
    total += points;
    factors.push({
      factor: `${severity} findings (${list.length})`,
      points,
      detail: `weight ${SEVERITY_WEIGHT[severity]} × validation `
        + `multiplier × confidence, diminishing per extra finding; `
        + `severity and confidence kept separate`,
    });
  }
  // Evidence-based chains only (co-occurrence, not exploit proof).
  const chains: string[] = [];
  const hasSecret = findings.some((f) =>
    SECRET_CATEGORY.test(f.category) && f.severity !== "INFO");
  const publicExposure = findings.filter((f) =>
    f.kind === "infra"
    && /public|0\.0\.0\.0|world|anonymous|unauthenticated/i
      .test(`${f.evidence} ${f.description.en}`));
  const injection = findings.some((f) =>
    /injection/i.test(f.category) && f.severity !== "INFO");
  const privileged = findings.some((f) =>
    f.kind === "infra"
    && /privileged|root|cluster-admin|administrator|owner/i
      .test(`${f.evidence} ${f.description.en}`));
  let chainPoints = 0;
  if (hasSecret && publicExposure.length) {
    chainPoints += 8;
    chains.push("Hardcoded/embedded secret co-occurs with a public-exposure "
      + "infrastructure finding — rotate the secret and close the exposure "
      + "(co-occurrence evidence, not proof of exploitation).");
  }
  if (injection && privileged) {
    chainPoints += 6;
    chains.push("Injection-class source finding co-occurs with privileged/root "
      + "infrastructure configuration — impact would be amplified if reached "
      + "(co-occurrence evidence, not proof of exploitation).");
  }
  if (chainPoints) {
    total += chainPoints;
    factors.push({
      factor: "Cross-domain chain correlation",
      points: chainPoints,
      detail: chains.join(" "),
    });
  }
  const score = Math.min(100, Math.round(total));
  if (total > 100) {
    factors.push({
      factor: "Cap",
      points: 100 - Math.round(total),
      detail: "Score capped at 100; factor points above sum past the cap.",
    });
  }
  const level: Severity = score >= 70 ? "CRITICAL"
    : score >= 45 ? "HIGH" : score >= 22 ? "MEDIUM"
    : score >= 8 ? "LOW" : "INFO";
  const priorities = [...findings]
    .filter((f) => f.validationStatus !== "NOT_ASSESSED")
    .map((f) => {
      const exposure = f.kind === "infra"
        && /public|0\.0\.0\.0|world/i
          .test(`${f.evidence} ${f.description.en}`) ? 1.4 : 1;
      const priorityScore = Math.round(
        SEVERITY_WEIGHT[f.severity]
        * VALIDATION_MULTIPLIER[f.validationStatus]
        * (f.confidence / 100) * exposure * 10) / 10;
      return {
        findingId: f.findingId, ruleId: f.ruleId, file: f.file,
        line: f.line, severity: f.severity, confidence: f.confidence,
        priorityScore,
        rationale: `${f.severity} × ${f.validationStatus} × `
          + `confidence ${f.confidence}%`
          + (exposure > 1 ? " × public-exposure evidence" : ""),
      };
    })
    .sort((a, b) => b.priorityScore - a.priorityScore)
    .slice(0, 20);
  return { score, level, factors, chains, priorities, notAssessed };
}

/* ================= incremental cache ================= */

interface CacheEntry {
  hash: string;
  findings: UniversalFinding[];
  storedAt?: number;
}

/** Phase 59 privacy: cached findings (redacted evidence only)
 * expire after 30 days; entries without a timestamp (written by
 * older builds) are dropped on load rather than kept forever. */
export const UNIVERSAL_CACHE_TTL_MS = 30 * 24 * 60 * 60 * 1000;

export class UniversalScanCache {
  private entries = new Map<string, CacheEntry>();
  readonly maxEntries: number;
  constructor(maxEntries = 1000) { this.maxEntries = maxEntries; }
  get size(): number { return this.entries.size; }
  key(path: string, analyzerId: string, rulesetVersion: string): string {
    return `${rulesetVersion}|${analyzerId}|${path}`;
  }
  lookup(
    path: string, analyzerId: string, rulesetVersion: string,
    hash: string,
  ): UniversalFinding[] | null {
    const entry = this.entries.get(
      this.key(path, analyzerId, rulesetVersion));
    if (!entry || entry.hash !== hash) return null;
    return entry.findings.map((f) => ({
      ...f, cached: true,
      contributingAnalyzers: [...f.contributingAnalyzers],
      mergedFrom: [...f.mergedFrom],
      relatedFindingIds: [...f.relatedFindingIds],
    }));
  }
  store(
    path: string, analyzerId: string, rulesetVersion: string,
    hash: string, findings: UniversalFinding[],
    nowMs: number = Date.now(),
  ): void {
    const key = this.key(path, analyzerId, rulesetVersion);
    if (!this.entries.has(key)
      && this.entries.size >= this.maxEntries) {
      const oldest = this.entries.keys().next().value;
      if (oldest !== undefined) this.entries.delete(oldest);
    }
    this.entries.set(key, {
      hash,
      storedAt: nowMs,
      findings: findings.map((f) => ({ ...f, cached: false })),
    });
  }
  /** Drop entries for files no longer in the project. */
  retain(paths: Set<string>): number {
    let dropped = 0;
    for (const key of [...this.entries.keys()]) {
      const path = key.split("|").slice(2).join("|");
      if (!paths.has(path)) { this.entries.delete(key); dropped++; }
    }
    return dropped;
  }
  serialize(maxBytes = 2 * 1024 * 1024): string {
    const text = JSON.stringify([...this.entries.entries()]);
    return text.length <= maxBytes ? text : "[]";
  }
  static deserialize(
    text: string, nowMs: number = Date.now(),
  ): UniversalScanCache {
    const cache = new UniversalScanCache();
    try {
      const parsed = JSON.parse(text) as Array<[string, CacheEntry]>;
      if (Array.isArray(parsed)) {
        for (const [key, entry] of parsed.slice(0, cache.maxEntries)) {
          if (typeof key !== "string" || !entry
            || typeof entry.hash !== "string"
            || !Array.isArray(entry.findings)) continue;
          // Expired or pre-Phase-59 (untimestamped) entries drop.
          if (typeof entry.storedAt !== "number"
            || nowMs - entry.storedAt > UNIVERSAL_CACHE_TTL_MS
            || entry.storedAt > nowMs) continue;
          // Tamper/corruption guard: keep only well-formed
          // findings and re-redact evidence on load, so a
          // modified localStorage cache cannot inject a secret
          // into findings, DOM or reports.
          const findings = entry.findings.filter((f) => f
            && typeof f.findingId === "string"
            && typeof f.ruleId === "string"
            && typeof f.file === "string"
            && typeof f.evidence === "string").map((f) => ({
            ...f,
            evidence: redact(f.evidence).slice(0, 512),
            contributingAnalyzers:
              Array.isArray(f.contributingAnalyzers)
                ? f.contributingAnalyzers : [],
            mergedFrom: Array.isArray(f.mergedFrom) ? f.mergedFrom : [],
            relatedFindingIds: Array.isArray(f.relatedFindingIds)
              ? f.relatedFindingIds : [],
          }));
          cache.entries.set(key, { ...entry, findings });
        }
      }
    } catch { /* corrupted cache = empty cache, rescan */ }
    return cache;
  }
}

/* ================= orchestrator ================= */

const yieldUi = (): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, 0));

function chunk<T>(items: T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) {
    out.push(items.slice(i, i + size));
  }
  return out;
}

export async function runUniversalScan(
  inputFiles: UniversalFile[],
  options: UniversalScanOptions = {},
): Promise<UniversalScanResult> {
  const started = Date.now();
  const mode: UniversalScanMode = options.mode ?? "full";
  const rulesetVersion = options.rulesetVersion
    ?? UNIVERSAL_RULESET_VERSION;
  const maxFiles = options.maxFiles ?? 1000;
  const maxFileBytes = options.maxFileBytes ?? 512 * 1024;
  const maxTotalBytes = options.maxTotalBytes ?? 20 * 1024 * 1024;
  const cache = options.cache ?? new UniversalScanCache();
  const cancelled = (): boolean => options.shouldCancel?.() ?? false;

  // --- selection by mode (before routing) ---
  let selected = inputFiles.map((f) => ({
    name: f.name.replace(/\\/g, "/"), text: f.text,
  }));
  if (mode === "directory" && options.directory) {
    const prefix = options.directory.replace(/\\/g, "/")
      .replace(/\/?$/, "/");
    selected = selected.filter((f) =>
      f.name.startsWith(prefix) || f.name === options.directory);
  }
  if (mode === "files" && options.selectedFiles?.length) {
    const wanted = new Set(options.selectedFiles
      .map((n) => n.replace(/\\/g, "/")));
    selected = selected.filter((f) => wanted.has(f.name));
  }

  // --- routing + limits ---
  const detected: DetectedFile[] = [];
  const skipped: Array<{ name: string; reason: string }> = [];
  const unsupported: string[] = [];
  const routable: Array<{ file: UniversalFile; det: DetectedFile }> = [];
  let totalBytes = 0;
  selected.forEach((file, index) => {
    const det = routeFile(file);
    if (index >= maxFiles) {
      det.skippedReason = `file-count limit (${maxFiles}) reached`;
    } else if (det.bytes > maxFileBytes) {
      det.skippedReason =
        `oversized file (${det.bytes} bytes > ${maxFileBytes} limit)`;
    } else if (totalBytes + det.bytes > maxTotalBytes) {
      det.skippedReason = "total size limit reached";
    }
    if (mode === "language" && options.languages?.length
      && !options.languages.includes(det.language)) {
      det.skippedReason =
        `language filter (${options.languages.join(", ")})`;
    }
    if (mode === "config-only"
      && det.kind !== "config" && det.kind !== "infra") {
      det.skippedReason = "config-only mode";
    }
    if (mode === "dependency-only" && det.kind !== "dependency") {
      det.skippedReason = "dependency-only mode";
    }
    detected.push(det);
    if (det.skippedReason) {
      skipped.push({ name: det.name, reason: det.skippedReason });
      if (det.kind === "unsupported") unsupported.push(det.name);
    } else {
      totalBytes += det.bytes;
      routable.push({ file, det });
    }
  });

  const projects = detectProjects(selected);
  const rawFindings: UniversalFinding[] = [];
  const notAssessed: string[] = [];
  const statuses = new Map<string, AnalyzerStatus>();
  const statusFor = (id: string, name: string): AnalyzerStatus => {
    let status = statuses.get(id);
    if (!status) {
      status = { id, name, status: "pending", files: 0,
        findings: 0, ms: 0 };
      statuses.set(id, status);
    }
    return status;
  };
  for (const { det } of routable) {
    statusFor(det.analyzerId, det.analyzerId).files++;
  }
  for (const extra of options.extraAnalyzers ?? []) {
    statusFor(extra.id, extra.name);
  }
  const totalAnalyzers = statuses.size;
  let filesDone = skipped.length;
  const totalFiles = detected.length;
  const progress = (current: string): void => {
    options.onProgress?.({
      filesDone, totalFiles,
      analyzersDone: [...statuses.values()]
        .filter((s) => s.status === "done" || s.status === "failed"
          || s.status === "skipped").length,
      totalAnalyzers, current,
    });
  };
  progress("routing complete");

  const detByName = new Map(detected.map((d) => [d.name, d]));
  let cacheHits = 0;
  let cacheMisses = 0;
  let wasCancelled = false;

  const sourceBucket = routable.filter(({ det }) =>
    det.analyzerId.startsWith("lang-"));
  const infraBucket = routable.filter(({ det }) =>
    det.analyzerId === "infra");
  const depBucket = routable.filter(({ det }) =>
    det.analyzerId === "dependency");
  // CDK/Pulumi source files also get the infra pattern check.
  const cdkFiles = sourceBucket.filter(({ file }) => {
    const format = detectInfraFormat(file.name, file.text);
    return format === "aws-cdk" || format === "pulumi";
  });

  const recordBucket = (
    ids: string[], findings: UniversalFinding[], ms: number,
  ): void => {
    for (const id of ids) {
      const status = statusFor(id, id);
      status.status = "done";
      status.ms += ms;
      status.findings += findings
        .filter((f) => f.analyzer === id).length;
    }
  };
  const failBucket = (ids: string[], err: unknown): void => {
    for (const id of ids) {
      const status = statusFor(id, id);
      status.status = "failed";
      status.reason = err instanceof Error ? err.message : String(err);
    }
  };
  const storeCache = (
    items: Array<{ file: UniversalFile; det: DetectedFile }>,
    findings: UniversalFinding[],
  ): void => {
    for (const { det } of items) {
      cache.store(det.name, det.analyzerId, rulesetVersion, det.hash,
        findings.filter((f) => f.file === det.name));
    }
  };

  if (mode === "incremental") {
    // Per-file cache path: unchanged files reuse findings, changed
    // files are re-analyzed individually; correlation/risk below
    // always recompute on the merged set.
    for (const { file, det } of routable) {
      if (cancelled()) { wasCancelled = true; break; }
      const hit = cache.lookup(
        det.name, det.analyzerId, rulesetVersion, det.hash);
      if (hit) {
        cacheHits++;
        det.cached = true;
        rawFindings.push(...hit);
        const status = statusFor(det.analyzerId, det.analyzerId);
        status.status = "done";
        status.findings += hit.length;
      } else {
        cacheMisses++;
        const t0 = Date.now();
        try {
          const findings = await analyzeSingleFile(
            file, det, options.vulnDb);
          rawFindings.push(...findings);
          cache.store(det.name, det.analyzerId, rulesetVersion,
            det.hash, findings);
          const status = statusFor(det.analyzerId, det.analyzerId);
          status.status = "done";
          status.ms += Date.now() - t0;
          status.findings += findings.length;
        } catch (err) {
          failBucket([det.analyzerId], err);
        }
      }
      filesDone++;
      progress(det.name);
      if (filesDone % 8 === 0) await yieldUi();
    }
    // Project-level correlation that per-file cache cannot hold:
    // Dockerfile without .dockerignore (same INFRA-DKR-201 rule
    // the infra project scan emits; recomputed every scan).
    if (!wasCancelled) {
      const hasDockerfile = routable.some(({ det }) =>
        det.language === "dockerfile");
      const hasDockerignore = routable.some(({ det }) =>
        det.language === "dockerignore");
      if (hasDockerfile && !hasDockerignore) {
        const rule = INFRA_RULE_MAP.get("INFRA-DKR-201");
        if (rule) {
          rawFindings.push(normalizeCloudFinding({
            id: rule.id, name: rule.name.en, category: rule.category,
            severity: rule.severity, confidence: 70,
            evidence: "project contains a Dockerfile but no .dockerignore",
            resource: "project", explanation: rule.explanation,
            remediation: rule.remediation, framework: rule.framework,
            verification: "POTENTIAL", cwe: rule.cwe,
          }, "(project)", "infrastructure-project"));
        }
      }
    }
    // Phase 58 defect fix: cross-file same-secret correlation
    // (SRC-XFILE) is project-level and cannot live in the per-file
    // cache; incremental scans previously dropped it. Recompute
    // only that correlation (cheap secret-pattern pre-check first,
    // exact source engine, only SRC-XFILE findings taken).
    if (!wasCancelled) {
      const secretish = routable.filter(({ file }) =>
        /\b(?:password|secret|api[_-]?key|token)\b/i.test(file.text));
      if (secretish.length >= 2) {
        try {
          const result: AnalysisResult = await analyzeProject(
            secretish.map(({ file }) => file) as SourceFileInput[],
            { mode: "deep", vulnDb: options.vulnDb });
          for (const finding of result.findings) {
            if (finding.ruleId === "SRC-XFILE") {
              rawFindings.push(normalizeSourceFinding(
                finding, detByName.get(finding.reference.value)));
            }
          }
        } catch { /* per-file findings already collected */ }
      }
    }
    cache.retain(new Set(detected.map((d) => d.name)));
  } else {
    // --- source/config bucket: existing project analysis ---
    if (sourceBucket.length && !wasCancelled) {
      const ids = [...new Set(sourceBucket.map(({ det }) =>
        det.analyzerId))];
      for (const id of ids) statusFor(id, id).status = "running";
      const t0 = Date.now();
      try {
        const bucketFindings: UniversalFinding[] = [];
        for (const part of chunk(sourceBucket, 200)) {
          if (cancelled()) { wasCancelled = true; break; }
          const result: AnalysisResult = await analyzeProject(
            part.map(({ file }) => file) as SourceFileInput[],
            { mode: "deep", vulnDb: options.vulnDb,
              shouldCancel: options.shouldCancel });
          for (const finding of result.findings) {
            bucketFindings.push(normalizeSourceFinding(
              finding, detByName.get(finding.reference.value)));
          }
          filesDone += part.length;
          progress(part[part.length - 1]?.det.name ?? "source");
          await yieldUi();
        }
        rawFindings.push(...bucketFindings);
        storeCache(sourceBucket, bucketFindings);
        if (!wasCancelled) {
          recordBucket(ids, bucketFindings, Date.now() - t0);
        }
      } catch (err) {
        if (err instanceof Error && err.message === "cancelled") {
          wasCancelled = true;
        } else {
          failBucket(ids, err);
          filesDone += sourceBucket.length;
        }
      }
    }
    // --- infra bucket (+ CDK/Pulumi correlation files) ---
    const infraItems = [...infraBucket, ...cdkFiles];
    if (infraItems.length && !wasCancelled) {
      if (cancelled()) {
        wasCancelled = true;
      } else {
        statusFor("infra", "infra").status = "running";
        const t0 = Date.now();
        try {
          const project = analyzeInfraProject(
            infraItems.map(({ file }) => file));
          const bucketFindings: UniversalFinding[] = [];
          for (const entry of project.files) {
            for (const finding of entry.assessment.findings) {
              bucketFindings.push(normalizeCloudFinding(
                finding, entry.name, entry.format));
            }
            notAssessed.push(...entry.assessment.notAssessed
              .map((n) => `${entry.name}: ${n}`));
          }
          // Project-level findings not tied to one file entry.
          const seen = new Set(bucketFindings.map((f) =>
            `${f.ruleId}|${f.evidence}`));
          for (const finding of project.findings) {
            const key = `${finding.id}|${redact(finding.evidence)}`;
            if (!seen.has(key)) {
              bucketFindings.push(normalizeCloudFinding(
                finding, "(project)", "infrastructure-project"));
            }
          }
          rawFindings.push(...bucketFindings);
          storeCache(infraBucket, bucketFindings);
          recordBucket(["infra"], bucketFindings, Date.now() - t0);
          filesDone += infraBucket.length;
          progress("infrastructure");
          await yieldUi();
        } catch (err) {
          failBucket(["infra"], err);
          filesDone += infraBucket.length;
        }
      }
    }
    // --- dependency bucket ---
    if (depBucket.length && !wasCancelled) {
      if (cancelled()) {
        wasCancelled = true;
      } else {
        statusFor("dependency", "dependency").status = "running";
        const t0 = Date.now();
        try {
          const result = analyzeDependencies(
            depBucket.map(({ file }) => file) as SourceFileInput[],
            options.vulnDb ?? BUILTIN_VULN_DB);
          const bucketFindings = result.findings.map((finding) => {
            const normalized = normalizeSourceFinding(
              finding, detByName.get(finding.reference.value));
            normalized.analyzer = "dependency";
            normalized.kind = "dependency";
            normalized.detectionMethod =
              "dependency manifest static analysis + imported-intel correlation";
            normalized.contributingAnalyzers = ["dependency"];
            if (!normalized.intel) {
              normalized.intel = {
                source: options.vulnDb?.entries.length
                  ? "user-imported vuln DB" : "none (shipped intel empty)",
                freshness: options.vulnDb?.updatedAt ?? null,
              };
            }
            return normalized;
          });
          rawFindings.push(...bucketFindings);
          storeCache(depBucket, bucketFindings);
          recordBucket(["dependency"], bucketFindings,
            Date.now() - t0);
          filesDone += depBucket.length;
          progress("dependencies");
          await yieldUi();
        } catch (err) {
          if (err instanceof Error && err.message === "no-manifest") {
            const status = statusFor("dependency", "dependency");
            status.status = "skipped";
            status.reason = "no recognized dependency manifest";
            filesDone += depBucket.length;
          } else {
            failBucket(["dependency"], err);
            filesDone += depBucket.length;
          }
        }
      }
    }
    // --- extra analyzers (isolated; failure never blocks others) ---
    for (const extra of options.extraAnalyzers ?? []) {
      if (cancelled()) { wasCancelled = true; break; }
      const matched = routable
        .filter(({ file }) => extra.match(file))
        .map(({ file }) => file);
      const status = statusFor(extra.id, extra.name);
      if (!matched.length) {
        status.status = "skipped";
        status.reason = "no matching files";
        continue;
      }
      status.status = "running";
      status.files = matched.length;
      const t0 = Date.now();
      try {
        const findings = await extra.run(matched);
        rawFindings.push(...findings);
        status.status = "done";
        status.ms = Date.now() - t0;
        status.findings = findings.length;
      } catch (err) {
        status.status = "failed";
        status.reason = err instanceof Error ? err.message : String(err);
      }
      progress(extra.name);
      await yieldUi();
    }
  }

  if (wasCancelled) {
    for (const status of statuses.values()) {
      if (status.status === "pending" || status.status === "running") {
        status.status = "skipped";
        status.reason = "scan cancelled before this analyzer completed";
      }
    }
    notAssessed.push(
      "scan was cancelled — results are partial and labelled as such");
  }
  progress(wasCancelled ? "cancelled" : "complete");

  const { findings, explanations } = correlateDuplicates(rawFindings);
  const severityCounts: Record<Severity, number> = {
    CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0,
  };
  for (const f of findings) severityCounts[f.severity]++;
  const coverageMap = new Map<string, {
    language: string; files: number; loc: number; findings: number;
  }>();
  for (const det of detected) {
    if (det.skippedReason) continue;
    const entry = coverageMap.get(det.language)
      ?? { language: det.language, files: 0, loc: 0, findings: 0 };
    entry.files++;
    entry.loc += det.loc;
    coverageMap.set(det.language, entry);
  }
  for (const f of findings) {
    // Count by the file's detected language so coverage rows
    // match the file inventory (dependency findings on a
    // manifest count under "manifest", not the ecosystem).
    const fileLanguage = detByName.get(f.file)?.language ?? f.language;
    const entry = coverageMap.get(fileLanguage)
      ?? coverageMap.get(f.language);
    if (entry) entry.findings++;
  }
  const risk = computeUniversalRisk(findings,
    [...new Set(notAssessed)].slice(0, 50));
  return {
    version: UNIVERSAL_VERSION,
    rulesetVersion,
    mode,
    cancelled: wasCancelled,
    startedAt: new Date(started).toISOString(),
    durationMs: Date.now() - started,
    files: detected,
    projects,
    languageCoverage: [...coverageMap.values()]
      .sort((a, b) => b.loc - a.loc),
    analyzers: [...statuses.values()],
    findings,
    duplicates: {
      beforeMerge: rawFindings.length,
      afterMerge: findings.length,
      merged: rawFindings.length - findings.length,
      explanations,
    },
    risk,
    severityCounts,
    skipped,
    unsupported,
    cacheStats: { hits: cacheHits, misses: cacheMisses,
      stored: cache.size },
    intelNote: options.vulnDb?.entries.length
      ? `dependency correlation used user-imported vuln DB `
        + `(${options.vulnDb.entries.length} entries, updated `
        + `${options.vulnDb.updatedAt ?? "unknown"})`
      : "shipped threat intel is empty — no dependency vulnerability "
        + "correlation was possible; unmatched dependencies are NOT "
        + "confirmed safe or vulnerable",
    limitations: UNIVERSAL_LIMITATIONS,
  };
}

async function analyzeSingleFile(
  file: UniversalFile, det: DetectedFile, vulnDb?: VulnDb,
): Promise<UniversalFinding[]> {
  if (det.analyzerId === "infra") {
    const assessment = analyzeInfraText(file.name, file.text);
    return assessment.findings.map((finding) =>
      normalizeCloudFinding(finding, file.name, assessment.format));
  }
  if (det.analyzerId === "dependency") {
    try {
      const result = analyzeDependencies(
        [file as SourceFileInput], vulnDb ?? BUILTIN_VULN_DB);
      return result.findings.map((finding) => {
        const normalized = normalizeSourceFinding(finding, det);
        normalized.analyzer = "dependency";
        normalized.kind = "dependency";
        normalized.contributingAnalyzers = ["dependency"];
        return normalized;
      });
    } catch (err) {
      if (err instanceof Error && err.message === "no-manifest") {
        return [];
      }
      throw err;
    }
  }
  const result = await analyzeProject(
    [file as SourceFileInput],
    { mode: "deep", vulnDb });
  const findings = result.findings.map((finding) =>
    normalizeSourceFinding(finding, det));
  const format = detectInfraFormat(file.name, file.text);
  if (format === "aws-cdk" || format === "pulumi") {
    const assessment = analyzeInfraText(file.name, file.text);
    findings.push(...assessment.findings.map((finding) =>
      normalizeCloudFinding(finding, file.name, assessment.format)));
  }
  return findings;
}

export async function benchmarkUniversal(
  files: UniversalFile[],
): Promise<{
  files: number; loc: number; findings: number;
  fullMs: number; incrementalMs: number; cacheHits: number;
}> {
  const cache = new UniversalScanCache();
  const t0 = Date.now();
  const full = await runUniversalScan(files, { cache });
  const fullMs = Date.now() - t0;
  const t1 = Date.now();
  const incremental = await runUniversalScan(files,
    { mode: "incremental", cache });
  return {
    files: files.length,
    loc: files.reduce((n, f) => n + f.text.split("\n").length, 0),
    findings: full.findings.length,
    fullMs,
    incrementalMs: Date.now() - t1,
    cacheHits: incremental.cacheStats.hits,
  };
}
