/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { sha256Bytes } from "./forensics.js";
import { matchDependencies } from "./intel.js";
import type { IntelStore } from "./intel.js";
import {
  analyzeWorkflow, classifyLicense, tryParseSbomImport,
} from "./supply.js";
import { makeResult, redact } from "./tools.js";
import type { AnalysisResult, LocalizedText, Severity } from "./types.js";

/** Phase 29 — Cloud, Container & Kubernetes Security Platform.
 * OFFLINE static configuration analysis only. No cloud credentials
 * are requested or stored, no live cloud/cluster is contacted, no
 * resource is changed, and containers/workloads are NEVER executed
 * or launched. Secret values are always redacted and never stored.
 * Data that is absent from the supplied configuration is labelled
 * NOT_ASSESSED — unavailable data is not a failed check. MFA/IAM
 * conclusions come only from supplied configuration evidence.
 * Parsers are bounded subsets, labelled honestly: a YAML subset
 * (block/flow, multi-document, anchors/aliases/merge keys/tags
 * with bounded alias expansion — Phase 56), an HCL block/attribute
 * subset (expressions are not evaluated here; see infra.ts for the
 * Phase 56 expression subset), a Dockerfile parser and
 * a ustar reader for `docker save` archives. This is not a
 * complete IaC/YAML implementation and is never presented as one.
 * Framework references (CIS, NIST SP 800-190, OWASP Kubernetes
 * Top 10, MITRE ATT&CK Cloud) are mappings for orientation only —
 * mapping is not certification or compliance validation. */

export const CLOUD_LIMITS = {
  maxTextBytes: 4 * 1024 * 1024,
  maxImageBytes: 128 * 1024 * 1024,
  maxYamlLines: 20000,
  maxYamlNodes: 50000,
  maxYamlDepth: 40,
  maxDocs: 200,
  maxFindings: 500,
  maxTarEntries: 2000,
  maxAssessments: 200,
};

export const CLOUD_LIMITATIONS: string[] = [
  "Offline static analysis of supplied configuration only: no cloud credentials are requested or stored, no live cloud account or cluster is contacted, and nothing is changed.",
  "Containers and workloads are never executed or launched; image archives are read as data (manifest/config/layer inventory and digest checks).",
  "Absent data is labelled NOT_ASSESSED, not failed: a check that needs configuration you did not supply makes no claim either way.",
  "Parsers are bounded subsets: YAML block/flow multi-document with bounded anchors/aliases/merge keys/tags (alias-expansion cap; duplicate keys reported), HCL resource blocks and attributes (Phase 56 infra engine evaluates a literal/variable expression subset), Helm values and template indicators (charts are not rendered).",
  "Secret values are redacted in every finding, report and stored assessment; raw configuration text is not persisted.",
  "Framework references (CIS, NIST SP 800-190, OWASP Kubernetes Top 10, MITRE ATT&CK Cloud) are orientation mappings, not certification or compliance validation.",
  "No vulnerability found in an image SBOM does not mean the image is secure; correlation uses only intel datasets you imported (shipped intel is empty).",
];

const CL = (bn: string, en: string): LocalizedText => ({ bn, en });

export interface CloudFinding {
  id: string;
  name: string;
  category: string;
  severity: Severity;
  confidence: number;
  evidence: string;
  resource: string;
  explanation: LocalizedText;
  remediation: LocalizedText;
  framework: string[];
  verification: "CONFIRMED" | "POTENTIAL";
  /** Phase 56: CWE id where applicable (mapping, not certification). */
  cwe?: string;
  /** Phase 56: 1-based source line where the parser can prove it. */
  line?: number;
}

export interface CloudAssessment {
  name: string;
  format: string;
  findings: CloudFinding[];
  inventory: string[];
  notAssessed: string[];
  notes: string[];
  riskCounts: Record<Severity, number>;
}

type CloudObj = Record<string, unknown>;
const clIsObj = (v: unknown): v is CloudObj =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const clStr = (v: unknown): string => (typeof v === "string" ? v : "");
const clArr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const clAsList = (v: unknown): unknown[] =>
  v === undefined || v === null ? [] : Array.isArray(v) ? v : [v];

function clFinding(
  id: string, name: string, category: string, severity: Severity,
  confidence: number, evidence: string, resource: string,
  explanation: LocalizedText, remediation: LocalizedText,
  framework: string[] = [],
  verification: "CONFIRMED" | "POTENTIAL" = "CONFIRMED",
): CloudFinding {
  return {
    id, name, category, severity, confidence,
    evidence: redact(evidence).slice(0, 512),
    resource: redact(resource).slice(0, 256),
    explanation, remediation, framework, verification,
  };
}

const CLOUD_SEVERITIES: Severity[] =
  ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
function clRiskCounts(findings: CloudFinding[]): Record<Severity, number> {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of findings) counts[f.severity]++;
  return counts;
}
function clFinish(
  name: string, format: string, findings: CloudFinding[],
  inventory: string[], notAssessed: string[], notes: string[],
): CloudAssessment {
  const capped = findings.slice(0, CLOUD_LIMITS.maxFindings);
  return {
    name, format, findings: capped, inventory, notAssessed, notes,
    riskCounts: clRiskCounts(capped),
  };
}

/* ================= secret scanning (redacted) ================= */

const CLOUD_SECRET_PATTERNS: Array<{ label: string; re: RegExp }> = [
  { label: "AWS access key id", re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { label: "private key material", re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/ },
  { label: "GitHub token", re: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/ },
  { label: "GitLab token", re: /\bglpat-[A-Za-z0-9_-]{16,}\b/ },
  { label: "Slack token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { label: "Google API key", re: /\bAIza[0-9A-Za-z_-]{30,}\b/ },
  { label: "Azure storage key shape",
    re: /\b[A-Za-z0-9+/]{86}==\b/ },
  { label: "JWT", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\b/ },
  { label: "credential in URL",
    re: /\b[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:[^/\s:@]{4,}@/i },
];

export interface SecretHit { label: string; line: number }
export function scanSecrets(text: string): SecretHit[] {
  const hits: SecretHit[] = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length && hits.length < 100; i++) {
    for (const p of CLOUD_SECRET_PATTERNS) {
      if (p.re.test(lines[i])) hits.push({ label: p.label, line: i + 1 });
    }
    const assign =
      /(password|passwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|private[_-]?key|client[_-]?secret)\s*[:=]\s*['"]?([^\s'"]{8,})/i
        .exec(lines[i]);
    if (assign && !/^\$\{|^<|^\*+$|example|changeme|placeholder|redacted/i
      .test(assign[2])) {
      hits.push({ label: `hardcoded ${assign[1].toLowerCase()} value`,
        line: i + 1 });
    }
  }
  return hits;
}

export function secretFindings(
  name: string, text: string, category: string,
): CloudFinding[] {
  return scanSecrets(text).map((h) => clFinding(
    "CLD-SEC-001", "Hardcoded secret in configuration", category,
    "HIGH", 85,
    `${name}:${h.line} contains ${h.label} (value redacted)`,
    name,
    CL("Configuration-এ সরাসরি secret লেখা আছে — যার হাতে ফাইল, তার হাতে secret।",
      "A secret value is written directly in configuration — anyone with the file has the secret."),
    CL("Secret manager ব্যবহার করুন, ফাঁস হওয়া secret rotate করুন।",
      "Move secrets to a secret manager and rotate the exposed value."),
    ["CIS Controls v8 3.11", "MITRE ATT&CK Cloud T1552"],
  ));
}

/* ================= YAML subset parser =================
 * Block mappings/sequences, flow collections (quoted or plain),
 * quoted/plain scalars, block scalars, multi-document, and since
 * Phase 56: anchors (&name), aliases (*name), merge keys (<<)
 * and tags (!Ref / !!str …). Alias expansion is BOUNDED: every
 * cloned node spends from a per-document budget, so billion-
 * laughs style nested aliases fail with an explicit error
 * instead of expanding. Duplicate mapping keys are recorded
 * (last value wins, as most parsers do) and surfaced through
 * parseYamlDocumentsDetailed. CloudFormation intrinsic tags
 * (!Ref, !Sub, !GetAtt, …) become single-key objects
 * ({ Ref: value }); other tags are applied where the type is
 * obvious (!!str/!!int/!!bool) and otherwise ignored with the
 * value kept. Still a bounded subset, not full YAML 1.2:
 * complex keys, directives beyond ---/... and multi-line plain
 * scalars are not supported. */

interface YLine { indent: number; text: string; no: number }

export interface YamlParseDetail {
  docs: unknown[];
  duplicateKeys: string[];
  aliasExpansions: number;
}

interface YamlCtx {
  anchors: Map<string, unknown>;
  budget: { remaining: number; expansions: number };
  duplicates: string[];
}

const YAML_ALIAS_BUDGET = 20000;
const CFN_INTRINSIC_TAGS = new Set([
  "Ref", "Sub", "GetAtt", "Join", "Select", "Split", "ImportValue",
  "GetAZs", "FindInMap", "If", "Equals", "And", "Or", "Not",
  "Condition", "Base64", "Cidr", "Transform",
]);

function newYamlCtx(): YamlCtx {
  return {
    anchors: new Map(),
    budget: { remaining: YAML_ALIAS_BUDGET, expansions: 0 },
    duplicates: [],
  };
}

function cloneYaml(value: unknown, ctx: YamlCtx): unknown {
  if (--ctx.budget.remaining < 0) {
    throw new Error("yaml-alias-expansion-limit");
  }
  ctx.budget.expansions++;
  if (Array.isArray(value)) return value.map((v) => cloneYaml(v, ctx));
  if (clIsObj(value)) {
    const out: CloudObj = {};
    for (const [k, v] of Object.entries(value)) out[k] = cloneYaml(v, ctx);
    return out;
  }
  return value;
}

function applyYamlTag(tag: string, value: unknown): unknown {
  if (tag.startsWith("!!")) {
    const kind = tag.slice(2);
    if (kind === "str") return value === null ? "" : String(value);
    if (kind === "int") return Number(value);
    if (kind === "float") return Number(value);
    if (kind === "bool") return value === true || value === "true";
    if (kind === "null") return null;
    return value;
  }
  const name = tag.slice(1);
  if (CFN_INTRINSIC_TAGS.has(name)) return { [name]: value };
  return value;
}

function stripYamlComment(s: string): string {
  let quote = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quote) { if (c === quote && s[i - 1] !== "\\") quote = ""; }
    else if (c === '"' || c === "'") quote = c;
    else if (c === "#" && (i === 0 || /\s/.test(s[i - 1]))) {
      return s.slice(0, i).trimEnd();
    }
  }
  return s;
}

function yamlPlainScalar(s: string): unknown {
  const t = s.trim();
  if (t === "" || t === "~" || /^(null|Null|NULL)$/.test(t)) return null;
  if (/^(true|True|TRUE)$/.test(t)) return true;
  if (/^(false|False|FALSE)$/.test(t)) return false;
  if (/^-?\d+$/.test(t)) return Number(t);
  if (/^-?(\d+\.\d*|\.\d+)([eE][-+]?\d+)?$/.test(t)) return Number(t);
  return t;
}

function parseFlow(s: string, depth: number, ctx: YamlCtx): unknown {
  if (depth > CLOUD_LIMITS.maxYamlDepth) throw new Error("yaml-too-deep");
  let i = 0;
  const skip = () => { while (i < s.length && /\s/.test(s[i])) i++; };
  function value(): unknown {
    skip();
    if (i >= s.length) return null;
    // Anchor / tag prefixes, possibly combined: &a !!str x, !Ref y
    let anchor = "";
    let tag = "";
    for (;;) {
      skip();
      const rest = s.slice(i);
      const am = /^&([A-Za-z0-9_-]+)(\s+|$)/.exec(rest);
      if (am && !anchor) { anchor = am[1]; i += am[0].length; continue; }
      const tm = /^(!{1,2}[A-Za-z][A-Za-z0-9_-]*)(\s+|$)/.exec(rest);
      if (tm && !tag) { tag = tm[1]; i += tm[0].length; continue; }
      break;
    }
    skip();
    let result: unknown;
    const c = s[i];
    if (c === "*") {
      const am = /^\*([A-Za-z0-9_-]+)/.exec(s.slice(i));
      if (!am) throw new Error("yaml-flow-syntax");
      i += am[0].length;
      if (!ctx.anchors.has(am[1])) throw new Error("yaml-unknown-alias");
      result = cloneYaml(ctx.anchors.get(am[1]), ctx);
    } else if (c === "{") {
      i++;
      const out: CloudObj = {};
      const merges: unknown[] = [];
      skip();
      if (s[i] === "}") { i++; result = out; }
      else {
        for (;;) {
          skip();
          const key = value();
          skip();
          if (s[i] !== ":") throw new Error("yaml-flow-syntax");
          i++;
          const val = value();
          if (String(key) === "<<") merges.push(val);
          else {
            if (String(key) in out) {
              ctx.duplicates.push(`duplicate key "${String(key)}" (flow)`);
            }
            out[String(key)] = val;
          }
          skip();
          if (s[i] === ",") { i++; continue; }
          if (s[i] === "}") { i++; break; }
          throw new Error("yaml-flow-syntax");
        }
        applyYamlMerges(out, merges);
        result = out;
      }
    } else if (c === "[") {
      i++;
      const out: unknown[] = [];
      skip();
      if (s[i] === "]") { i++; result = out; }
      else {
        for (;;) {
          out.push(value());
          skip();
          if (s[i] === ",") { i++; continue; }
          if (s[i] === "]") { i++; break; }
          throw new Error("yaml-flow-syntax");
        }
        result = out;
      }
    } else if (c === '"' || c === "'") {
      const q = c;
      let j = i + 1;
      while (j < s.length && s[j] !== q) { if (s[j] === "\\") j++; j++; }
      const raw = s.slice(i, Math.min(j + 1, s.length));
      i = j + 1;
      if (q === '"') {
        try { result = JSON.parse(raw) as unknown; }
        catch { result = raw.slice(1, -1); }
      } else {
        result = raw.slice(1, -1).replace(/''/g, "'");
      }
    } else {
      let j = i;
      while (j < s.length && !",}]".includes(s[j])) {
        if (s[j] === ":" && (j + 1 >= s.length || /[\s,}]/.test(s[j + 1]))) {
          break;
        }
        j++;
      }
      const raw = s.slice(i, j).trim();
      i = j;
      result = yamlPlainScalar(raw);
    }
    if (tag) result = applyYamlTag(tag, result);
    if (anchor) ctx.anchors.set(anchor, result);
    return result;
  }
  const result = value();
  skip();
  if (i < s.length) throw new Error("yaml-flow-trailing");
  return result;
}

function applyYamlMerges(out: CloudObj, merges: unknown[]): void {
  // Merge sources in order; earlier sources win over later ones,
  // explicit keys always win over merged keys.
  const sources: CloudObj[] = [];
  for (const m of merges) {
    if (Array.isArray(m)) {
      for (const item of m) if (clIsObj(item)) sources.push(item);
    } else if (clIsObj(m)) sources.push(m);
    else throw new Error("yaml-merge-key-non-mapping");
  }
  for (const src of sources) {
    for (const [k, v] of Object.entries(src)) {
      if (!(k in out)) out[k] = v;
    }
  }
}

function clYamlScalar(raw: string, ctx: YamlCtx): unknown {
  const s = raw.trim();
  // Anchor/tag prefix on a block scalar value.
  const pm = /^(&[A-Za-z0-9_-]+|!{1,2}[A-Za-z][A-Za-z0-9_-]*)\s+(.+)$/s
    .exec(s);
  if (pm && !s.startsWith("{") && !s.startsWith("[")) {
    const inner = clYamlScalar(pm[2], ctx);
    if (pm[1].startsWith("&")) {
      ctx.anchors.set(pm[1].slice(1), inner);
      return inner;
    }
    return applyYamlTag(pm[1], inner);
  }
  if (/^\*[A-Za-z0-9_-]+$/.test(s)) {
    const name = s.slice(1);
    if (!ctx.anchors.has(name)) throw new Error("yaml-unknown-alias");
    return cloneYaml(ctx.anchors.get(name), ctx);
  }
  if (s.startsWith("{") || s.startsWith("[")) return parseFlow(s, 0, ctx);
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    try { return JSON.parse(s) as unknown; } catch { return s.slice(1, -1); }
  }
  if (s.startsWith("'") && s.endsWith("'") && s.length >= 2) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  return yamlPlainScalar(s);
}

export function parseYamlDocumentsDetailed(
  text: string,
): YamlParseDetail {
  if (text.length > CLOUD_LIMITS.maxTextBytes) {
    throw new Error("input-too-large");
  }
  const docs: YLine[][] = [[]];
  const rawLines = text.split(/\r?\n/);
  if (rawLines.length > CLOUD_LIMITS.maxYamlLines) {
    throw new Error("input-too-large");
  }
  rawLines.forEach((raw, idx) => {
    if (/^---(\s|$)/.test(raw)) {
      if (docs[docs.length - 1].length) docs.push([]);
      return;
    }
    if (/^\.\.\.(\s|$)/.test(raw)) { docs.push([]); return; }
    if (!raw.trim()) return;
    if (raw.includes("\t")) throw new Error("yaml-tab-unsupported");
    const indent = raw.length - raw.trimStart().length;
    const content = stripYamlComment(raw.trim());
    if (!content) return;
    docs[docs.length - 1].push({ indent, text: content, no: idx + 1 });
  });
  const nonEmpty = docs.filter((d) => d.length);
  if (nonEmpty.length > CLOUD_LIMITS.maxDocs) {
    throw new Error("too-many-documents");
  }
  const duplicateKeys: string[] = [];
  let aliasExpansions = 0;
  const parsed = nonEmpty.map((lines) => {
    const ctx = newYamlCtx();
    const doc = parseYamlBlock(lines, ctx);
    duplicateKeys.push(...ctx.duplicates);
    aliasExpansions += ctx.budget.expansions;
    return doc;
  });
  return { docs: parsed, duplicateKeys, aliasExpansions };
}

export function parseYamlDocuments(text: string): unknown[] {
  return parseYamlDocumentsDetailed(text).docs;
}

function parseYamlBlock(lines: YLine[], ctx: YamlCtx): unknown {
  let pos = 0;
  let nodes = 0;
  const count = () => {
    if (++nodes > CLOUD_LIMITS.maxYamlNodes) throw new Error("input-too-large");
  };
  const isSeq = (l: YLine) => l.text === "-" || l.text.startsWith("- ");
  const PREFIX_RE =
    /^(&[A-Za-z0-9_-]+|!{1,2}[A-Za-z][A-Za-z0-9_-]*)(\s+(.*))?$/s;

  function wrapPrefix(prefix: string, value: unknown): unknown {
    if (prefix.startsWith("&")) {
      ctx.anchors.set(prefix.slice(1), value);
      return value;
    }
    return applyYamlTag(prefix, value);
  }

  function parseNode(indent: number, depth: number): unknown {
    if (depth > CLOUD_LIMITS.maxYamlDepth) throw new Error("yaml-too-deep");
    if (pos >= lines.length) return null;
    return isSeq(lines[pos])
      ? parseSeq(indent, depth) : parseMap(indent, depth);
  }

  /** Value after `key:` — handles anchor/tag-only prefixes whose
   *  real value is the nested block that follows. */
  function parseBlockValue(
    value: string, indent: number, depth: number,
  ): unknown {
    const pm = PREFIX_RE.exec(value);
    if (pm && !pm[3]) {
      // e.g. `key: &anchor` then indented block, or `key: !Tag`
      let inner: unknown = null;
      if (pos < lines.length && lines[pos].indent > indent) {
        inner = parseNode(lines[pos].indent, depth + 1);
      } else if (pos < lines.length && lines[pos].indent === indent
        && isSeq(lines[pos])) {
        inner = parseSeq(indent, depth + 1);
      }
      return wrapPrefix(pm[1], inner);
    }
    if (/^[|>][+-]?$/.test(value)
      || /^(&[A-Za-z0-9_-]+|!{1,2}[A-Za-z][A-Za-z0-9_-]*)\s+[|>][+-]?$/
        .test(value)) {
      const parts: string[] = [];
      while (pos < lines.length && lines[pos].indent > indent) {
        parts.push(lines[pos].text); pos++;
      }
      const joined = parts.join(value.includes(">") ? " " : "\n");
      const pm2 = PREFIX_RE.exec(value.replace(/\s*[|>][+-]?$/, ""));
      return pm2 ? wrapPrefix(pm2[1], joined) : joined;
    }
    if (value === "") {
      if (pos < lines.length && lines[pos].indent > indent) {
        return parseNode(lines[pos].indent, depth + 1);
      }
      if (pos < lines.length && lines[pos].indent === indent
        && isSeq(lines[pos])) {
        return parseSeq(indent, depth + 1);
      }
      return null;
    }
    return clYamlScalar(value, ctx);
  }

  function parseSeq(indent: number, depth: number): unknown[] {
    const out: unknown[] = [];
    while (pos < lines.length && lines[pos].indent === indent
      && isSeq(lines[pos])) {
      count();
      const rest = lines[pos].text === "-" ? "" : lines[pos].text.slice(2);
      const pm = PREFIX_RE.exec(rest);
      if (!rest) {
        pos++;
        out.push(pos < lines.length && lines[pos].indent > indent
          ? parseNode(lines[pos].indent, depth + 1) : null);
      } else if (pm && !pm[3]) {
        pos++;
        const inner = pos < lines.length && lines[pos].indent > indent
          ? parseNode(lines[pos].indent, depth + 1) : null;
        out.push(wrapPrefix(pm[1], inner));
      } else if (/^[^:\s{[][^:]*:(\s|$)/.test(rest)
        && !/^!{1,2}[A-Za-z]/.test(rest)) {
        lines[pos] = { indent: indent + 2, text: rest, no: lines[pos].no };
        out.push(parseMap(indent + 2, depth + 1));
      } else {
        pos++;
        out.push(clYamlScalar(rest, ctx));
      }
    }
    return out;
  }

  function parseMap(indent: number, depth: number): CloudObj {
    const out: CloudObj = {};
    const merges: unknown[] = [];
    while (pos < lines.length && lines[pos].indent === indent
      && !isSeq(lines[pos])) {
      count();
      const line = lines[pos];
      const m = /^("(?:[^"\\]|\\.)*"|'[^']*'|[^:]+?):(?:\s+(.*))?$/
        .exec(line.text);
      if (!m) throw new Error(`yaml-syntax line ${line.no}`);
      let key = m[1].trim();
      if (key.startsWith('"')) {
        try { key = JSON.parse(key) as string; } catch { /* keep */ }
      } else if (key.startsWith("'")) key = key.slice(1, -1);
      const value = (m[2] ?? "").trim();
      pos++;
      const parsed = parseBlockValue(value, indent, depth);
      if (key === "<<") {
        merges.push(parsed);
      } else {
        if (key in out) {
          ctx.duplicates.push(
            `duplicate key "${key}" at line ${line.no}`);
        }
        out[key] = parsed;
      }
    }
    if (merges.length) applyYamlMerges(out, merges);
    return out;
  }

  if (!lines.length) return null;
  const first = lines[0];
  if (!isSeq(first) && !/^[^:]+:(\s|$)/.test(first.text)) {
    return clYamlScalar(first.text, ctx);
  }
  return parseNode(first.indent, 0);
}

/* ================= image reference ================= */

export interface ImageRef {
  ref: string; name: string; tag: string | null; digest: string | null;
  pinned: boolean;
}
export function parseImageRef(ref: string): ImageRef {
  const clean = ref.trim();
  const at = clean.indexOf("@");
  const digest = at > 0 ? clean.slice(at + 1) : null;
  const before = at > 0 ? clean.slice(0, at) : clean;
  const lastSlash = before.lastIndexOf("/");
  const lastColon = before.lastIndexOf(":");
  const tag = lastColon > lastSlash ? before.slice(lastColon + 1) : null;
  const name = tag ? before.slice(0, lastColon) : before;
  return {
    ref: clean, name, tag, digest,
    pinned: !!digest || (!!tag && tag !== "latest"),
  };
}

const SENSITIVE_PORTS = new Set([
  21, 22, 23, 2375, 2376, 3306, 3389, 5432, 5900, 6379, 9200,
  11211, 27017,
]);

/* ================= Dockerfile ================= */

export interface DockerStage {
  base: string; alias: string; user: string | null;
  instructions: Array<{ op: string; args: string; line: number }>;
}
export function parseDockerfile(text: string): DockerStage[] {
  const logical: Array<{ text: string; line: number }> = [];
  let buf = "";
  let startLine = 1;
  text.split(/\r?\n/).forEach((raw, idx) => {
    const line = raw.replace(/\s+$/, "");
    if (!buf) startLine = idx + 1;
    if (/\\\s*$/.test(line)) { buf += line.replace(/\\\s*$/, " "); return; }
    buf += line;
    logical.push({ text: buf, line: startLine });
    buf = "";
  });
  if (buf) logical.push({ text: buf, line: startLine });

  const stages: DockerStage[] = [];
  let current: DockerStage | null = null;
  for (const { text: rawText, line } of logical) {
    const trimmed = rawText.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const m = /^([A-Za-z]+)\s+(.*)$/.exec(trimmed);
    if (!m) continue;
    const op = m[1].toUpperCase();
    const args = m[2].trim();
    if (op === "FROM") {
      const parts = args.split(/\s+/).filter((p) => !p.startsWith("--"));
      const asIdx = parts.findIndex((p) => p.toLowerCase() === "as");
      current = {
        base: parts[0] ?? "",
        alias: asIdx >= 0 ? (parts[asIdx + 1] ?? "") : "",
        user: null, instructions: [],
      };
      stages.push(current);
    }
    if (!current) {
      current = { base: "", alias: "", user: null, instructions: [] };
      stages.push(current);
    }
    current.instructions.push({ op, args, line });
    if (op === "USER") current.user = args.split(/\s+/)[0];
  }
  return stages;
}

export function analyzeDockerfile(
  name: string, text: string,
): CloudAssessment {
  const findings: CloudFinding[] = [...secretFindings(name, text, "docker")];
  const inventory: string[] = [];
  const stages = parseDockerfile(text);
  const aliases = new Set(stages.map((s) => s.alias).filter(Boolean));
  stages.forEach((stage, si) => {
    const isFinal = si === stages.length - 1;
    if (stage.base && !aliases.has(stage.base)
      && stage.base !== "scratch") {
      const ref = parseImageRef(stage.base);
      inventory.push(`stage ${si + 1}: base ${stage.base}`
        + (stage.alias ? ` as ${stage.alias}` : ""));
      if (!ref.tag && !ref.digest) {
        findings.push(clFinding("CLD-DKR-003", "Base image has no tag",
          "docker", "MEDIUM", 90,
          `${name}: FROM ${stage.base} (implicit :latest)`, stage.base,
          CL("Tag ছাড়া base image মানে প্রতিবার build-এ আলাদা image আসতে পারে।",
            "An untagged base image implicitly uses :latest, so builds are not reproducible."),
          CL("নির্দিষ্ট version tag, ভালো হয় digest দিয়ে pin করুন।",
            "Pin a specific version tag, preferably by digest."),
          ["CIS Docker Benchmark 4.2", "NIST SP 800-190"]));
      } else if (ref.tag === "latest" && !ref.digest) {
        findings.push(clFinding("CLD-DKR-003", "Base image uses :latest",
          "docker", "MEDIUM", 90,
          `${name}: FROM ${stage.base}`, stage.base,
          CL(":latest tag বদলে যায় — build reproducible নয়, অজানা পরিবর্তন ঢুকতে পারে।",
            "The :latest tag moves over time — builds are not reproducible and unknown changes can enter."),
          CL("নির্দিষ্ট version tag বা digest pin করুন।",
            "Pin a specific version tag or digest."),
          ["CIS Docker Benchmark 4.2", "NIST SP 800-190"]));
      } else if (!ref.digest) {
        findings.push(clFinding("CLD-DKR-004",
          "Base image pinned by tag, not digest", "docker", "INFO", 80,
          `${name}: FROM ${stage.base}`, stage.base,
          CL("Tag আবার push করে বদলানো যায়; digest বদলানো যায় না।",
            "A tag can be re-pushed with different content; a digest cannot."),
          CL("সম্ভব হলে image@sha256:… digest দিয়ে pin করুন।",
            "Pin by image@sha256:… digest where practical."),
          ["NIST SP 800-190"], "POTENTIAL"));
      }
    }
    for (const ins of stage.instructions) {
      if ((ins.op === "ENV" || ins.op === "ARG")
        && /(password|passwd|secret|api[_-]?key|access[_-]?key|token|private[_-]?key)\s*[= ]\s*\S+/i
          .test(ins.args)
        && !/=\s*(\$\{|$)/.test(ins.args)) {
        findings.push(clFinding("CLD-DKR-005",
          "Secret baked into image ENV/ARG", "docker", "HIGH", 85,
          `${name}:${ins.line} ${ins.op} sets a secret-like variable (value redacted)`,
          stage.base || name,
          CL("ENV/ARG-তে secret থাকলে image history থেকে যে কেউ পড়তে পারে।",
            "Secrets in ENV/ARG are readable from image history by anyone with the image."),
          CL("BuildKit secret mount ব্যবহার করুন; secret rotate করুন।",
            "Use BuildKit secret mounts and rotate the exposed secret."),
          ["CIS Docker Benchmark 4.10", "MITRE ATT&CK Cloud T1552"]));
      }
      if (ins.op === "RUN"
        && /\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z)?sh\b/.test(ins.args)) {
        findings.push(clFinding("CLD-DKR-006",
          "Download piped into shell in build", "docker", "HIGH", 90,
          `${name}:${ins.line} RUN downloads and pipes into a shell`,
          stage.base || name,
          CL("যাচাই ছাড়া internet থেকে code build-এ চলছে।",
            "Unverified code from the internet runs during the build."),
          CL("নামিয়ে checksum যাচাই করে চালান।",
            "Download, verify the checksum, then execute."),
          ["NIST SP 800-190"]));
      }
      if (ins.op === "ADD" && /^https?:\/\//.test(ins.args)) {
        findings.push(clFinding("CLD-DKR-007",
          "ADD fetches remote URL without checksum", "docker",
          "MEDIUM", 80, `${name}:${ins.line} ADD ${ins.args.split(/\s+/)[0]}`,
          stage.base || name,
          CL("Remote ADD-এ checksum যাচাই হয় না।",
            "Remote ADD does not verify a checksum of the fetched file."),
          CL("COPY ব্যবহার করুন অথবা checksumসহ যাচাই করুন।",
            "Prefer COPY, or verify a checksum after download."),
          ["CIS Docker Benchmark 4.9"], "POTENTIAL"));
      }
      if (ins.op === "RUN" && /\bchmod\s+(-R\s+)?(777|a\+rwx)\b/.test(ins.args)) {
        findings.push(clFinding("CLD-DKR-008", "chmod 777 in image",
          "docker", "MEDIUM", 85, `${name}:${ins.line} RUN chmod 777`,
          stage.base || name,
          CL("সবার জন্য লেখার অনুমতি — container-এর ভিতরে যেকোনো process বদলাতে পারে।",
            "World-writable permissions let any process in the container modify the files."),
          CL("সবচেয়ে কম প্রয়োজনীয় permission দিন।",
            "Grant the least permissions actually needed."),
          ["CIS Docker Benchmark 4"]));
      }
      if (ins.op === "RUN" && /\b(sudo|su\s+-)\b/.test(ins.args)) {
        findings.push(clFinding("CLD-DKR-010", "sudo used in image build",
          "docker", "LOW", 70, `${name}:${ins.line} RUN uses sudo`,
          stage.base || name,
          CL("Image-এ sudo থাকলে privilege বাড়ানোর পথ খোলে।",
            "sudo inside the image provides a privilege-escalation path."),
          CL("sudo ছাড়া নির্দিষ্ট user-এ চালান।",
            "Run as a specific user without sudo."),
          ["NIST SP 800-190"], "POTENTIAL"));
      }
      if (ins.op === "EXPOSE") {
        for (const p of ins.args.split(/\s+/)) {
          const port = Number(p.split("/")[0]);
          if (SENSITIVE_PORTS.has(port)) {
            findings.push(clFinding("CLD-DKR-012",
              "Sensitive port exposed in image", "docker", "MEDIUM", 80,
              `${name}:${ins.line} EXPOSE ${port}`, stage.base || name,
              CL("সংবেদনশীল service port image-এ ঘোষণা করা — publish হলে ঝুঁকি।",
                "A sensitive service port is declared in the image; publishing it would expose the service."),
              CL("দরকার না হলে port বন্ধ রাখুন, network সীমিত করুন।",
                "Do not publish the port unless required; restrict network access."),
              ["CIS Docker Benchmark 5"], "POTENTIAL"));
          }
        }
      }
    }
    if (isFinal) {
      if (!stage.user) {
        findings.push(clFinding("CLD-DKR-001",
          "No USER instruction — container runs as root", "docker",
          "HIGH", 90, `${name}: final stage has no USER`, stage.base,
          CL("USER না থাকলে container root হিসেবে চলে — ভাঙলে host-এর ঝুঁকি বাড়ে।",
            "Without USER the container runs as root, increasing host impact if compromised."),
          CL("Non-root user তৈরি করে USER নির্দেশ দিন।",
            "Create a non-root user and add a USER instruction."),
          ["CIS Docker Benchmark 4.1", "OWASP Kubernetes Top 10 K01"]));
      } else if (/^(root|0)(:.*)?$/.test(stage.user)) {
        findings.push(clFinding("CLD-DKR-002",
          "Container explicitly runs as root", "docker", "HIGH", 95,
          `${name}: USER ${stage.user}`, stage.base,
          CL("USER root স্পষ্টভাবে দেওয়া আছে।",
            "USER root is set explicitly."),
          CL("Non-root user ব্যবহার করুন।", "Use a non-root user."),
          ["CIS Docker Benchmark 4.1", "OWASP Kubernetes Top 10 K01"]));
      }
      if (!stage.instructions.some((i) => i.op === "HEALTHCHECK")) {
        findings.push(clFinding("CLD-DKR-009", "No HEALTHCHECK",
          "docker", "INFO", 70, `${name}: final stage has no HEALTHCHECK`,
          stage.base,
          CL("Healthcheck না থাকলে orchestrator অসুস্থ container ধরতে পারে না।",
            "Without a healthcheck, orchestrators cannot detect an unhealthy container."),
          CL("HEALTHCHECK যোগ করুন।", "Add a HEALTHCHECK instruction."),
          ["CIS Docker Benchmark 4.6"], "POTENTIAL"));
      }
    }
  });
  return clFinish(name, "dockerfile", findings, inventory,
    ["image contents and layers (supply a docker save archive to assess)",
     "base image vulnerabilities (supply an SBOM to correlate)"],
    [`${stages.length} stage(s) parsed`]);
}

/* ================= Docker Compose ================= */

const DANGEROUS_CAPS = new Set([
  "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "DAC_OVERRIDE",
  "DAC_READ_SEARCH", "SYS_MODULE", "SYS_RAWIO", "MKNOD", "ALL",
]);

function composeServiceFindings(
  name: string, svcName: string, svc: CloudObj,
): CloudFinding[] {
  const findings: CloudFinding[] = [];
  const res = `service ${svcName}`;
  const fw = ["CIS Docker Benchmark 5", "NIST SP 800-190"];
  if (svc.privileged === true) {
    findings.push(clFinding("CLD-DKR-101", "Privileged container",
      "compose", "CRITICAL", 95, `${name}: ${res} privileged: true`, res,
      CL("Privileged container প্রায় host-এর সমান ক্ষমতা পায়।",
        "A privileged container has near-host capabilities."),
      CL("privileged বাদ দিন, নির্দিষ্ট capability দিন।",
        "Remove privileged; grant only specific capabilities."), fw));
  }
  if (clStr(svc.network_mode) === "host") {
    findings.push(clFinding("CLD-DKR-102", "Host network namespace",
      "compose", "HIGH", 95, `${name}: ${res} network_mode: host`, res,
      CL("Host network মানে container host-এর সব interface দেখতে পায়।",
        "Host networking exposes all host interfaces to the container."),
      CL("Bridge network ও নির্দিষ্ট port ব্যবহার করুন।",
        "Use bridge networking with explicit ports."), fw));
  }
  if (clStr(svc.pid) === "host" || clStr(svc.ipc) === "host") {
    findings.push(clFinding("CLD-DKR-103", "Host PID/IPC namespace",
      "compose", "HIGH", 95,
      `${name}: ${res} pid/ipc: host`, res,
      CL("Host namespace ভাগ করলে অন্য process দেখা/প্রভাবিত করা যায়।",
        "Sharing host PID/IPC namespaces exposes other processes."),
      CL("Namespace আলাদা রাখুন।", "Keep namespaces isolated."), fw));
  }
  for (const cap of clArr(svc.cap_add).map(clStr)) {
    if (DANGEROUS_CAPS.has(cap.toUpperCase())) {
      findings.push(clFinding("CLD-DKR-104", "Dangerous capability added",
        "compose", "HIGH", 90, `${name}: ${res} cap_add ${cap}`, res,
        CL("এই capability container থেকে বেরোনোর পথ দিতে পারে।",
          "This capability can provide a container-escape path."),
        CL("Capability বাদ দিন বা সীমিত করুন।",
          "Drop the capability or scope it narrowly."), fw));
    }
  }
  const volumes = [
    ...clArr(svc.volumes).map((v) => clIsObj(v) ? clStr(v.source) : clStr(v)),
  ];
  for (const vol of volumes) {
    const src = vol.split(":")[0];
    if (src.includes("docker.sock")) {
      findings.push(clFinding("CLD-DKR-105", "Docker socket mounted",
        "compose", "CRITICAL", 95,
        `${name}: ${res} mounts the Docker socket`, res,
        CL("Docker socket পেলে container host-এ যেকোনো container চালাতে পারে — কার্যত root।",
          "Access to the Docker socket lets the container control the host daemon — effectively root."),
        CL("Socket mount বাদ দিন; দরকার হলে সীমিত proxy ব্যবহার করুন।",
          "Remove the socket mount; use a restricted proxy if unavoidable."),
        fw));
    } else if (src === "/" || src === "/etc" || src === "/root"
      || src === "/proc" || src === "/sys") {
      findings.push(clFinding("CLD-DKR-106", "Sensitive host path mounted",
        "compose", "HIGH", 90, `${name}: ${res} mounts ${src}`, res,
        CL("সংবেদনশীল host path container-এ খোলা আছে।",
          "A sensitive host path is mounted into the container."),
        CL("শুধু প্রয়োজনীয় directory, read-only mount করুন।",
          "Mount only the needed directory, read-only where possible."), fw));
    }
  }
  const env = svc.environment;
  const envEntries: Array<[string, string]> = clIsObj(env)
    ? Object.entries(env).map(([k, v]) => [k, clStr(v)])
    : clArr(env).map((e) => {
      const s = clStr(e);
      const eq = s.indexOf("=");
      return eq > 0 ? [s.slice(0, eq), s.slice(eq + 1)] : [s, ""];
    });
  for (const [k, v] of envEntries) {
    if (/(password|passwd|secret|api[_-]?key|token|private[_-]?key)/i.test(k)
      && v && !v.startsWith("${")) {
      findings.push(clFinding("CLD-DKR-107",
        "Plaintext secret in compose environment", "compose", "HIGH", 85,
        `${name}: ${res} environment ${k} has a plaintext value (redacted)`,
        res,
        CL("Compose ফাইলে সরাসরি secret লেখা আছে।",
          "A secret value is written directly in the compose file."),
        CL("Docker secrets বা বাইরের secret manager ব্যবহার করুন; rotate করুন।",
          "Use Docker secrets or an external secret manager; rotate the value."),
        fw));
    }
  }
  const image = clStr(svc.image);
  if (image) {
    const ref = parseImageRef(image);
    if (!ref.pinned) {
      findings.push(clFinding("CLD-DKR-108", "Unpinned service image",
        "compose", "MEDIUM", 90, `${name}: ${res} image ${image}`, res,
        CL("Image tag pin করা নেই (:latest বা tag নেই)।",
          "The service image is not pinned (latest or no tag)."),
        CL("Version tag বা digest pin করুন।",
          "Pin a version tag or digest."), fw));
    }
  }
  for (const p of clArr(svc.ports)) {
    const text = clIsObj(p)
      ? `${clStr(p.host_ip)}:${String(p.published ?? "")}:${String(p.target ?? "")}`
      : clStr(p);
    const parts = text.split(":");
    const hostPort = Number(parts[parts.length - 2] ?? parts[0]);
    const boundAll = parts.length < 3
      || parts[0] === "0.0.0.0" || parts[0] === "";
    if (boundAll && SENSITIVE_PORTS.has(hostPort)) {
      findings.push(clFinding("CLD-DKR-109",
        "Sensitive port published on all interfaces", "compose",
        "HIGH", 85, `${name}: ${res} publishes port ${hostPort}`, res,
        CL("সংবেদনশীল port সব interface-এ খোলা — network থেকে সরাসরি পৌঁছানো যায়।",
          "A sensitive port is published on all interfaces, reachable from the network."),
        CL("127.0.0.1-এ bind করুন বা port বন্ধ রাখুন।",
          "Bind to 127.0.0.1 or do not publish the port."), fw));
    }
  }
  if (clArr(svc.devices).length) {
    findings.push(clFinding("CLD-DKR-111", "Host devices passed through",
      "compose", "MEDIUM", 80,
      `${name}: ${res} devices: ${clArr(svc.devices).map(clStr).join(", ")}`,
      res,
      CL("Host device container-এ দেওয়া হয়েছে।",
        "Host devices are passed into the container."),
      CL("শুধু অপরিহার্য device দিন।",
        "Pass only devices that are strictly required."), fw,
      "POTENTIAL"));
  }
  for (const opt of clArr(svc.security_opt).map(clStr)) {
    if (/unconfined/.test(opt)) {
      findings.push(clFinding("CLD-DKR-112",
        "Security profile set to unconfined", "compose", "HIGH", 90,
        `${name}: ${res} security_opt ${opt}`, res,
        CL("Seccomp/AppArmor বন্ধ করা হয়েছে।",
          "Seccomp/AppArmor confinement is disabled."),
        CL("Default profile রাখুন।", "Keep the default profile."), fw));
    }
  }
  const user = clStr(svc.user);
  if (/^(root|0)(:.*)?$/.test(user)) {
    findings.push(clFinding("CLD-DKR-002", "Service runs as root",
      "compose", "HIGH", 90, `${name}: ${res} user: ${user}`, res,
      CL("Service root হিসেবে চলছে।", "The service runs as root."),
      CL("Non-root user নির্দিষ্ট করুন।", "Specify a non-root user."), fw));
  }
  return findings;
}

export function analyzeCompose(name: string, text: string): CloudAssessment {
  const findings: CloudFinding[] = [...secretFindings(name, text, "compose")];
  const inventory: string[] = [];
  const notes: string[] = [];
  let docs: unknown[];
  try {
    docs = parseYamlDocuments(text);
  } catch (err) {
    return clFinish(name, "docker-compose", findings, inventory,
      ["compose structure (YAML subset parser rejected the input)"],
      [`parse error: ${err instanceof Error ? err.message : "unknown"}`]);
  }
  const root = clIsObj(docs[0]) ? docs[0] : {};
  const services = clIsObj(root.services) ? root.services : {};
  for (const [svcName, svc] of Object.entries(services)) {
    if (!clIsObj(svc)) continue;
    inventory.push(`service ${svcName}`
      + (clStr(svc.image) ? ` image ${clStr(svc.image)}` : ""));
    findings.push(...composeServiceFindings(name, svcName, svc));
  }
  if (!Object.keys(services).length) {
    notes.push("no services section found in supplied compose file");
  }
  return clFinish(name, "docker-compose", findings, inventory,
    ["image contents/vulnerabilities (supply SBOM or image archive)",
     "runtime state of containers"], notes);
}

/* ================= Kubernetes ================= */

const K8S_FW = ["OWASP Kubernetes Top 10", "CIS Kubernetes Benchmark"];

function podSpecOf(doc: CloudObj): CloudObj | null {
  const kind = clStr(doc.kind);
  if (kind === "Pod") return clIsObj(doc.spec) ? doc.spec : null;
  const spec = clIsObj(doc.spec) ? doc.spec : {};
  const template = clIsObj(spec.template) ? spec.template : {};
  if (clIsObj(template.spec)) return template.spec;
  if (kind === "CronJob") {
    const jobTemplate = clIsObj(spec.jobTemplate) ? spec.jobTemplate : {};
    const jobSpec = clIsObj(jobTemplate.spec) ? jobTemplate.spec : {};
    const jobTpl = clIsObj(jobSpec.template) ? jobSpec.template : {};
    if (clIsObj(jobTpl.spec)) return jobTpl.spec;
  }
  return null;
}

function k8sContainerFindings(
  name: string, res: string, container: CloudObj, podSec: CloudObj,
): CloudFinding[] {
  const findings: CloudFinding[] = [];
  const cname = clStr(container.name) || "container";
  const where = `${res} container ${cname}`;
  const sec = clIsObj(container.securityContext)
    ? container.securityContext : {};
  const image = clStr(container.image);
  if (image && !parseImageRef(image).pinned) {
    findings.push(clFinding("CLD-K8S-014", "Unpinned container image",
      "kubernetes", "MEDIUM", 90, `${name}: ${where} image ${image}`, res,
      CL("Image pin করা নেই — অজানা version চলতে পারে।",
        "The image is not pinned to a specific version/digest."),
      CL("Version tag বা digest pin করুন।", "Pin a version tag or digest."),
      K8S_FW));
  }
  if (sec.privileged === true) {
    findings.push(clFinding("CLD-K8S-001", "Privileged container",
      "kubernetes", "CRITICAL", 95,
      `${name}: ${where} privileged: true`, res,
      CL("Privileged container node-এর প্রায় সব ক্ষমতা পায়।",
        "A privileged container has almost all node capabilities."),
      CL("privileged: false করুন।", "Set privileged: false."), K8S_FW));
  }
  const runAsUser = sec.runAsUser ?? podSec.runAsUser;
  const runAsNonRoot = sec.runAsNonRoot ?? podSec.runAsNonRoot;
  if (runAsUser === 0 || runAsNonRoot === false) {
    findings.push(clFinding("CLD-K8S-002", "Container may run as root",
      "kubernetes", "HIGH", 90,
      `${name}: ${where} runAsUser/runAsNonRoot allows root`, res,
      CL("Root হিসেবে চললে container ভাঙলে ক্ষতি বেশি।",
        "Running as root increases impact if the container is compromised."),
      CL("runAsNonRoot: true ও non-zero runAsUser দিন।",
        "Set runAsNonRoot: true and a non-zero runAsUser."), K8S_FW));
  } else if (runAsNonRoot === undefined && runAsUser === undefined) {
    findings.push(clFinding("CLD-K8S-002",
      "runAsNonRoot not declared", "kubernetes", "MEDIUM", 70,
      `${name}: ${where} declares neither runAsNonRoot nor runAsUser`, res,
      CL("ঘোষণা না থাকলে image-এর default (প্রায়ই root) চলবে।",
        "Without a declaration the image default (often root) applies."),
      CL("runAsNonRoot: true ঘোষণা করুন।",
        "Declare runAsNonRoot: true."), K8S_FW, "POTENTIAL"));
  }
  if (sec.allowPrivilegeEscalation === true) {
    findings.push(clFinding("CLD-K8S-003",
      "Privilege escalation allowed", "kubernetes", "HIGH", 90,
      `${name}: ${where} allowPrivilegeEscalation: true`, res,
      CL("Process setuid দিয়ে privilege বাড়াতে পারে।",
        "Processes can gain privileges via setuid binaries."),
      CL("allowPrivilegeEscalation: false করুন।",
        "Set allowPrivilegeEscalation: false."), K8S_FW));
  } else if (sec.allowPrivilegeEscalation === undefined) {
    findings.push(clFinding("CLD-K8S-003",
      "allowPrivilegeEscalation not set to false", "kubernetes",
      "LOW", 65, `${name}: ${where} does not set allowPrivilegeEscalation`,
      res,
      CL("Default-এ privilege escalation সম্ভব থাকতে পারে।",
        "Privilege escalation may be possible by default."),
      CL("allowPrivilegeEscalation: false স্পষ্ট করুন।",
        "Explicitly set allowPrivilegeEscalation: false."), K8S_FW,
      "POTENTIAL"));
  }
  const caps = clIsObj(sec.capabilities) ? sec.capabilities : {};
  for (const cap of clArr(caps.add).map(clStr)) {
    if (DANGEROUS_CAPS.has(cap.toUpperCase())) {
      findings.push(clFinding("CLD-K8S-007", "Dangerous capability added",
        "kubernetes", "HIGH", 90, `${name}: ${where} capabilities.add ${cap}`,
        res,
        CL("এই capability container escape-এর পথ দিতে পারে।",
          "This capability can provide a container-escape path."),
        CL("Capability বাদ দিন; drop: [ALL] দিয়ে শুরু করুন।",
          "Remove the capability; start from drop: [ALL]."), K8S_FW));
    }
  }
  const resources = clIsObj(container.resources) ? container.resources : {};
  const limits = clIsObj(resources.limits) ? resources.limits : {};
  if (!limits.cpu && !limits.memory) {
    findings.push(clFinding("CLD-K8S-008", "No resource limits",
      "kubernetes", "MEDIUM", 85,
      `${name}: ${where} has no cpu/memory limits`, res,
      CL("Limit না থাকলে এক container পুরো node-এর resource খেয়ে ফেলতে পারে।",
        "Without limits one container can exhaust node resources."),
      CL("cpu ও memory limit দিন।", "Set cpu and memory limits."), K8S_FW));
  }
  if (sec.readOnlyRootFilesystem !== true) {
    findings.push(clFinding("CLD-K8S-015",
      "Root filesystem not read-only", "kubernetes", "LOW", 65,
      `${name}: ${where} readOnlyRootFilesystem is not true`, res,
      CL("লেখা যায় এমন root filesystem-এ আক্রমণকারী tool বসাতে পারে।",
        "A writable root filesystem lets an attacker drop tools."),
      CL("readOnlyRootFilesystem: true করুন।",
        "Set readOnlyRootFilesystem: true."), K8S_FW, "POTENTIAL"));
  }
  for (const env of clArr(container.env)) {
    if (!clIsObj(env)) continue;
    const envName = clStr(env.name);
    if (/(password|passwd|secret|api[_-]?key|token)/i.test(envName)
      && clStr(env.value)) {
      findings.push(clFinding("CLD-K8S-013",
        "Plaintext secret in container env", "kubernetes", "HIGH", 85,
        `${name}: ${where} env ${envName} has a plaintext value (redacted)`,
        res,
        CL("Manifest-এ সরাসরি secret লেখা আছে।",
          "A secret value is written directly in the manifest."),
        CL("Secret reference (valueFrom.secretKeyRef) ব্যবহার করুন; rotate করুন।",
          "Use a Secret reference (valueFrom.secretKeyRef) and rotate."),
        K8S_FW));
    }
  }
  return findings;
}

function rbacFindings(name: string, doc: CloudObj, res: string): CloudFinding[] {
  const findings: CloudFinding[] = [];
  const kind = clStr(doc.kind);
  if (kind === "Role" || kind === "ClusterRole") {
    for (const rule of clArr(doc.rules)) {
      if (!clIsObj(rule)) continue;
      const verbs = clArr(rule.verbs).map(clStr);
      const resources = clArr(rule.resources).map(clStr);
      const apiGroups = clArr(rule.apiGroups).map(clStr);
      if (verbs.includes("*") || resources.includes("*")
        || apiGroups.includes("*")) {
        findings.push(clFinding("CLD-RBAC-001", "Wildcard RBAC permission",
          "kubernetes-rbac", "CRITICAL", 95,
          `${name}: ${res} grants wildcard verbs/resources/apiGroups`, res,
          CL("Wildcard মানে প্রায় সব ক্ষমতা — least privilege ভাঙে।",
            "Wildcard permissions grant almost everything, breaking least privilege."),
          CL("শুধু প্রয়োজনীয় verb/resource নির্দিষ্ট করুন।",
            "Scope to only the verbs and resources actually needed."),
          [...K8S_FW, "MITRE ATT&CK Cloud T1078"]));
      }
      if (resources.includes("secrets")
        && verbs.some((v) => ["get", "list", "watch", "*"].includes(v))) {
        findings.push(clFinding("CLD-RBAC-003", "Access to Secrets granted",
          "kubernetes-rbac", "HIGH", 90,
          `${name}: ${res} can read secrets (${verbs.join(",")})`, res,
          CL("Secret পড়ার ক্ষমতা মানে সব credential হাতে পাওয়া।",
            "Reading Secrets exposes every credential in scope."),
          CL("Secret access শুধু নির্দিষ্ট resourceName-এ সীমিত করুন।",
            "Limit Secret access to specific resourceNames."), K8S_FW));
      }
      const escalation = verbs.filter((v) =>
        ["escalate", "bind", "impersonate"].includes(v));
      if (escalation.length) {
        findings.push(clFinding("CLD-RBAC-004",
          "Privilege-escalation verb granted", "kubernetes-rbac",
          "CRITICAL", 95,
          `${name}: ${res} grants ${escalation.join(", ")}`, res,
          CL("এই verb দিয়ে নিজের ক্ষমতা বাড়ানো যায়।",
            "These verbs let the subject expand its own permissions."),
          CL("Escalation verb বাদ দিন।", "Remove escalation verbs."),
          [...K8S_FW, "MITRE ATT&CK Cloud T1548"]));
      }
      if (resources.some((r) => r === "pods/exec" || r === "pods/attach")
        && verbs.some((v) => ["create", "get", "*"].includes(v))) {
        findings.push(clFinding("CLD-RBAC-005", "Pod exec access granted",
          "kubernetes-rbac", "HIGH", 90,
          `${name}: ${res} can exec into pods`, res,
          CL("Pod exec মানে চলমান container-এর ভিতরে command চালানো।",
            "Pod exec allows running commands inside running containers."),
          CL("Exec access শুধু জরুরি ক্ষেত্রে, সীমিত namespace-এ দিন।",
            "Grant exec only for emergencies, scoped by namespace."),
          K8S_FW));
      }
      const nonResource = clArr(rule.nonResourceURLs).map(clStr);
      if (nonResource.includes("*") || nonResource.includes("/*")) {
        findings.push(clFinding("CLD-RBAC-006",
          "Wildcard non-resource URL access", "kubernetes-rbac",
          "HIGH", 85, `${name}: ${res} nonResourceURLs wildcard`, res,
          CL("API-এর সব non-resource endpoint খোলা।",
            "All API non-resource endpoints are accessible."),
          CL("নির্দিষ্ট URL-এ সীমিত করুন।", "Scope to specific URLs."),
          K8S_FW));
      }
    }
  }
  if (kind === "RoleBinding" || kind === "ClusterRoleBinding") {
    const roleRef = clIsObj(doc.roleRef) ? doc.roleRef : {};
    if (clStr(roleRef.name) === "cluster-admin") {
      findings.push(clFinding("CLD-RBAC-002", "cluster-admin binding",
        "kubernetes-rbac", "CRITICAL", 95,
        `${name}: ${res} binds cluster-admin`, res,
        CL("cluster-admin মানে পুরো cluster-এর পূর্ণ নিয়ন্ত্রণ।",
          "cluster-admin is full control of the entire cluster."),
        CL("সীমিত Role তৈরি করে bind করুন।",
          "Create and bind a scoped Role instead."),
        [...K8S_FW, "MITRE ATT&CK Cloud T1078"]));
    }
    for (const subject of clArr(doc.subjects)) {
      if (!clIsObj(subject)) continue;
      const sName = clStr(subject.name);
      if (sName === "system:unauthenticated"
        || sName === "system:anonymous"
        || sName === "system:masters") {
        findings.push(clFinding("CLD-RBAC-007",
          "Binding to highly privileged/anonymous group",
          "kubernetes-rbac", "CRITICAL", 95,
          `${name}: ${res} binds ${sName}`, res,
          CL("এই group-কে ক্ষমতা দেওয়া অত্যন্ত ঝুঁকিপূর্ণ।",
            "Granting permissions to this group is extremely risky."),
          CL("Binding বাদ দিন।", "Remove the binding."), K8S_FW));
      }
    }
  }
  return findings;
}

export function analyzeKubernetes(
  name: string, text: string,
): CloudAssessment {
  const findings: CloudFinding[] = [...secretFindings(name, text, "kubernetes")];
  const inventory: string[] = [];
  const notes: string[] = [];
  let docs: unknown[];
  try {
    docs = parseYamlDocuments(text);
  } catch (err) {
    return clFinish(name, "kubernetes", findings, inventory,
      ["kubernetes structure (YAML subset parser rejected the input)"],
      [`parse error: ${err instanceof Error ? err.message : "unknown"}`]);
  }
  const namespacesWithWorkloads = new Set<string>();
  const namespacesWithPolicy = new Set<string>();
  for (const raw of docs) {
    if (!clIsObj(raw)) continue;
    const kind = clStr(raw.kind) || "Unknown";
    const meta = clIsObj(raw.metadata) ? raw.metadata : {};
    const ns = clStr(meta.namespace) || "default";
    const res = `${kind} ${ns}/${clStr(meta.name) || "(unnamed)"}`;
    inventory.push(res);
    findings.push(...rbacFindings(name, raw, res));

    const podSpec = podSpecOf(raw);
    if (podSpec) {
      namespacesWithWorkloads.add(ns);
      const podSec = clIsObj(podSpec.securityContext)
        ? podSpec.securityContext : {};
      if (podSpec.hostNetwork === true) {
        findings.push(clFinding("CLD-K8S-004", "hostNetwork enabled",
          "kubernetes", "HIGH", 95, `${name}: ${res} hostNetwork: true`,
          res,
          CL("Pod node-এর network namespace ব্যবহার করছে।",
            "The pod uses the node's network namespace."),
          CL("hostNetwork বন্ধ করুন।", "Disable hostNetwork."), K8S_FW));
      }
      if (podSpec.hostPID === true || podSpec.hostIPC === true) {
        findings.push(clFinding("CLD-K8S-005", "hostPID/hostIPC enabled",
          "kubernetes", "HIGH", 95, `${name}: ${res} hostPID/hostIPC: true`,
          res,
          CL("Node-এর process/IPC দেখা যাচ্ছে।",
            "Node processes/IPC are visible to the pod."),
          CL("hostPID/hostIPC বন্ধ করুন।",
            "Disable hostPID/hostIPC."), K8S_FW));
      }
      for (const vol of clArr(podSpec.volumes)) {
        if (clIsObj(vol) && clIsObj(vol.hostPath)) {
          const path = clStr((vol.hostPath as CloudObj).path);
          const sensitive = ["/", "/etc", "/root", "/proc", "/sys",
            "/var/run/docker.sock", "/run/containerd"].some(
            (p) => path === p || path.startsWith(`${p}/`));
          findings.push(clFinding("CLD-K8S-006", "hostPath volume",
            "kubernetes", sensitive ? "CRITICAL" : "HIGH", 90,
            `${name}: ${res} hostPath ${path}`, res,
            CL("Node-এর filesystem pod-এ খোলা — escape-এর পথ।",
              "The node filesystem is exposed to the pod — an escape path."),
            CL("hostPath বাদ দিন; PVC/ConfigMap ব্যবহার করুন।",
              "Remove hostPath; use PVCs/ConfigMaps."), K8S_FW));
        }
      }
      if (podSpec.automountServiceAccountToken !== false
        && clStr(podSpec.serviceAccountName)) {
        findings.push(clFinding("CLD-K8S-012",
          "ServiceAccount token automounted", "kubernetes", "MEDIUM", 75,
          `${name}: ${res} automounts its ServiceAccount token`, res,
          CL("Token pod-এ থাকলে আক্রমণকারী API-তে ব্যবহার করতে পারে।",
            "An automounted token can be used against the API if the pod is compromised."),
          CL("automountServiceAccountToken: false করুন (দরকার না হলে)।",
            "Set automountServiceAccountToken: false unless required."),
          K8S_FW, "POTENTIAL"));
      }
      const containers = [
        ...clArr(podSpec.containers), ...clArr(podSpec.initContainers),
      ].filter(clIsObj);
      for (const container of containers) {
        findings.push(...k8sContainerFindings(name, res, container, podSec));
      }
      const seccomp = clIsObj(podSec.seccompProfile)
        ? clStr((podSec.seccompProfile as CloudObj).type) : "";
      if (seccomp !== "RuntimeDefault" && seccomp !== "Localhost") {
        findings.push(clFinding("CLD-K8S-016",
          "Seccomp profile not RuntimeDefault", "kubernetes", "LOW", 60,
          `${name}: ${res} seccompProfile is ${seccomp || "unset"}`, res,
          CL("Seccomp ছাড়া syscall surface বড় থাকে।",
            "Without seccomp the syscall surface stays large."),
          CL("seccompProfile type: RuntimeDefault দিন।",
            "Set seccompProfile type: RuntimeDefault."), K8S_FW,
          "POTENTIAL"));
      }
    }
    if (kind === "Service") {
      const spec = clIsObj(raw.spec) ? raw.spec : {};
      const type = clStr(spec.type) || "ClusterIP";
      if (type === "LoadBalancer") {
        findings.push(clFinding("CLD-K8S-009", "LoadBalancer service",
          "kubernetes", "MEDIUM", 80,
          `${name}: ${res} type LoadBalancer`, res,
          CL("Service বাইরের network-এ প্রকাশিত হতে পারে।",
            "The service may be exposed to external networks."),
          CL("দরকার না হলে ClusterIP/Ingress ব্যবহার করুন, source range সীমিত করুন।",
            "Prefer ClusterIP/Ingress; restrict source ranges."), K8S_FW,
          "POTENTIAL"));
      }
      if (type === "NodePort") {
        findings.push(clFinding("CLD-K8S-010", "NodePort service",
          "kubernetes", "MEDIUM", 80, `${name}: ${res} type NodePort`, res,
          CL("প্রতিটি node-এ port খোলা থাকে।",
            "A port is opened on every node."),
          CL("NodePort-এর বদলে Ingress/LoadBalancer বিবেচনা করুন।",
            "Consider Ingress/LoadBalancer instead of NodePort."), K8S_FW,
          "POTENTIAL"));
      }
    }
    if (kind === "Ingress") {
      const spec = clIsObj(raw.spec) ? raw.spec : {};
      if (!clArr(spec.tls).length) {
        findings.push(clFinding("CLD-K8S-018", "Ingress without TLS",
          "kubernetes", "MEDIUM", 75,
          `${name}: ${res} declares no tls section`, res,
          CL("TLS ছাড়া traffic plaintext যেতে পারে।",
            "Without TLS, traffic may travel in plaintext."),
          CL("Ingress-এ TLS certificate যোগ করুন।",
            "Add a TLS certificate to the Ingress."), K8S_FW, "POTENTIAL"));
      }
    }
    if (kind === "NetworkPolicy") namespacesWithPolicy.add(ns);
    if (kind === "Secret" && clStr(raw.type) !== "kubernetes.io/tls") {
      const data = clIsObj(raw.data) ? Object.keys(raw.data) : [];
      const stringData = clIsObj(raw.stringData)
        ? Object.keys(raw.stringData) : [];
      if (stringData.length) {
        findings.push(clFinding("CLD-K8S-013",
          "Secret with plaintext stringData in manifest", "kubernetes",
          "HIGH", 85,
          `${name}: ${res} stringData keys: ${stringData.join(", ")} (values redacted)`,
          res,
          CL("Manifest-এ plaintext secret — git-এ গেলে ফাঁস।",
            "Plaintext secrets in the manifest leak if committed."),
          CL("External secret manager ব্যবহার করুন; rotate করুন।",
            "Use an external secret manager; rotate the values."), K8S_FW));
      } else if (data.length) {
        notes.push(`${res}: Secret data is base64 in the manifest `
          + "(encoding, not encryption); values were not decoded or stored");
      }
    }
  }
  for (const ns of namespacesWithWorkloads) {
    if (!namespacesWithPolicy.has(ns)) {
      findings.push(clFinding("CLD-K8S-011",
        "No NetworkPolicy in supplied manifests", "kubernetes",
        "MEDIUM", 65,
        `${name}: namespace ${ns} has workloads but no NetworkPolicy `
        + "in the supplied files",
        `namespace ${ns}`,
        CL("NetworkPolicy না থাকলে pod-গুলো অবাধে যোগাযোগ করতে পারে (cluster-এ থাকতে পারে — সরবরাহ করা ফাইলে নেই)।",
          "Without NetworkPolicy, pods can talk freely (one may exist in the cluster; none was supplied)."),
        CL("Default-deny NetworkPolicy দিয়ে শুরু করুন।",
          "Start with a default-deny NetworkPolicy."), K8S_FW,
        "POTENTIAL"));
    }
  }
  return clFinish(name, "kubernetes", findings, inventory,
    ["live cluster state, admission controllers and runtime behavior",
     "whether NetworkPolicies/RBAC exist beyond the supplied files",
     "image vulnerabilities (supply an SBOM to correlate)"], notes);
}

/* ================= IAM policy ================= */

const IAM_FW = ["CIS AWS Foundations Benchmark", "MITRE ATT&CK Cloud T1078"];

export function analyzeIamPolicy(
  name: string, policy: CloudObj,
): CloudFinding[] {
  const findings: CloudFinding[] = [];
  const statements = clAsList(policy.Statement).filter(clIsObj);
  statements.forEach((st, idx) => {
    const where = `${name} statement ${idx + 1}`;
    const effect = clStr(st.Effect) || "Allow";
    if (effect !== "Allow") return;
    const actions = clAsList(st.Action).map(clStr);
    const resources = clAsList(st.Resource).map(clStr);
    const notActions = clAsList(st.NotAction).map(clStr);
    const condition = clIsObj(st.Condition) ? st.Condition : {};
    const conditionText = JSON.stringify(condition);
    const hasMfa = /MultiFactorAuthPresent/i.test(conditionText);

    if (actions.includes("*") && resources.includes("*")) {
      findings.push(clFinding("CLD-IAM-001",
        "Full administrator policy (Action * on Resource *)", "cloud-iam",
        "CRITICAL", 98, `${where}: Action * , Resource *`, name,
        CL("এই policy পূর্ণ admin ক্ষমতা দেয়।",
          "This policy grants full administrator access."),
        CL("শুধু প্রয়োজনীয় action/resource-এ সীমিত করুন।",
          "Scope to only the actions and resources required."), IAM_FW));
    } else {
      for (const action of actions) {
        if (/^[a-z0-9-]+:\*$/i.test(action) && resources.includes("*")) {
          findings.push(clFinding("CLD-IAM-002",
            "Full service access on all resources", "cloud-iam", "HIGH", 90,
            `${where}: ${action} on Resource *`, name,
            CL("একটি service-এর সব ক্ষমতা সব resource-এ দেওয়া।",
              "Full access to one service on every resource."),
            CL("Action ও resource দুটোই সীমিত করুন।",
              "Scope both actions and resources."), IAM_FW));
        }
        if (action.toLowerCase() === "iam:passrole"
          && resources.includes("*")) {
          findings.push(clFinding("CLD-IAM-007",
            "iam:PassRole on all resources", "cloud-iam", "HIGH", 90,
            `${where}: iam:PassRole Resource *`, name,
            CL("PassRole দিয়ে শক্তিশালী role অন্য service-কে দিয়ে privilege বাড়ানো যায়।",
              "PassRole can hand a powerful role to another service, escalating privilege."),
            CL("নির্দিষ্ট role ARN-এ সীমিত করুন।",
              "Scope to specific role ARNs."), IAM_FW));
        }
      }
    }
    if (notActions.length) {
      findings.push(clFinding("CLD-IAM-006", "Allow with NotAction",
        "cloud-iam", "MEDIUM", 75,
        `${where}: Allow NotAction ${notActions.join(", ")}`, name,
        CL("NotAction দিয়ে Allow প্রায় সবকিছু খুলে দেয় — ভুল করা সহজ।",
          "Allow with NotAction grants almost everything and is easy to get wrong."),
        CL("স্পষ্ট Action তালিকা ব্যবহার করুন।",
          "Use an explicit Action list."), IAM_FW, "POTENTIAL"));
    }
    const principal = st.Principal;
    const principalText = typeof principal === "string"
      ? principal : JSON.stringify(principal ?? "");
    if (principal === "*" || /"\*"/.test(principalText)
      && /AWS/.test(principalText)) {
      findings.push(clFinding("CLD-IAM-003", "Public principal",
        "cloud-iam", "CRITICAL", 95,
        `${where}: Principal allows everyone`, name,
        CL("যে কেউ এই resource/policy ব্যবহার করতে পারে।",
          "Anyone can use this resource/policy."),
        CL("নির্দিষ্ট principal-এ সীমিত করুন।",
          "Scope to specific principals."), IAM_FW));
    }
    const accountIds = [...principalText.matchAll(/arn:aws[^:]*:[^:]*:[^:]*:(\d{12}):/g)]
      .map((m) => m[1]);
    if (accountIds.length) {
      const hasExternalId = /ExternalId/i.test(conditionText);
      findings.push(clFinding("CLD-IAM-004",
        "Cross-account principal in trust/resource policy", "cloud-iam",
        "MEDIUM", 70,
        `${where}: principal account(s) ${[...new Set(accountIds)].join(", ")}`,
        name,
        CL("অন্য account-কে access দেওয়া আছে — উদ্দেশ্য যাচাই করুন (নিজের account হলে ঠিক আছে)।",
          "Another account is granted access — verify intent (fine if it is your own account)."),
        CL("অচেনা account হলে বাদ দিন; ExternalId condition যোগ করুন।",
          "Remove unknown accounts; add an ExternalId condition."), IAM_FW,
        "POTENTIAL"));
      if (!hasExternalId && actions.some((a) =>
        /sts:assumerole/i.test(a))) {
        findings.push(clFinding("CLD-IAM-009",
          "Cross-account AssumeRole without ExternalId", "cloud-iam",
          "MEDIUM", 75, `${where}: sts:AssumeRole trust without ExternalId`,
          name,
          CL("ExternalId ছাড়া confused-deputy ঝুঁকি থাকে।",
            "Without ExternalId there is a confused-deputy risk."),
          CL("sts:ExternalId condition যোগ করুন।",
            "Add an sts:ExternalId condition."), IAM_FW, "POTENTIAL"));
      }
    }
    const sensitive = actions.some((a) =>
      /^(iam:|organizations:|account:)/i.test(a) || a === "*");
    if (sensitive && !hasMfa && statements.length) {
      findings.push(clFinding("CLD-IAM-005",
        "Sensitive actions without MFA condition in supplied policy",
        "cloud-iam", "MEDIUM", 60,
        `${where}: sensitive actions, no aws:MultiFactorAuthPresent condition in this policy`,
        name,
        CL("এই policy-তে MFA condition নেই (অন্য policy-তে থাকতে পারে — সরবরাহ করা তথ্যে নেই)।",
          "This policy has no MFA condition (another policy may add one; not in supplied data)."),
        CL("সংবেদনশীল action-এ MFA condition যোগ করুন।",
          "Add an MFA condition for sensitive actions."), IAM_FW,
        "POTENTIAL"));
    }
  });
  return findings;
}

/* ================= generic cloud config JSON ================= */

function walkJson(
  node: unknown, path: string,
  visit: (key: string, value: unknown, path: string) => void,
  depth = 0,
): void {
  if (depth > 30) return;
  if (Array.isArray(node)) {
    node.slice(0, 500).forEach((item, i) =>
      walkJson(item, `${path}[${i}]`, visit, depth + 1));
  } else if (clIsObj(node)) {
    for (const [key, value] of Object.entries(node)) {
      visit(key, value, path ? `${path}.${key}` : key);
      walkJson(value, path ? `${path}.${key}` : key, visit, depth + 1);
    }
  }
}

export function analyzeCloudJson(
  name: string, text: string,
): CloudAssessment {
  const findings: CloudFinding[] = [...secretFindings(name, text, "cloud")];
  const inventory: string[] = [];
  const notes: string[] = [];
  let root: unknown;
  try {
    root = JSON.parse(text) as unknown;
  } catch {
    return clFinish(name, "cloud-json", findings, inventory,
      ["cloud configuration structure (invalid JSON)"], ["parse error"]);
  }
  const rootObj = clIsObj(root) ? root : {};
  let format = "cloud-json";
  // IAM policy document?
  if (rootObj.Statement !== undefined) {
    format = "iam-policy";
    findings.push(...analyzeIamPolicy(name, rootObj));
    inventory.push("IAM policy document");
  }
  // CloudFormation?
  if (clIsObj(rootObj.Resources)
    && (clStr(rootObj.AWSTemplateFormatVersion)
      || Object.values(rootObj.Resources).some(
        (r) => clIsObj(r) && clStr(r.Type).startsWith("AWS::")))) {
    return analyzeCloudFormation(name, rootObj, findings);
  }
  // Azure ARM?
  if (clStr(rootObj.$schema).includes("deploymentTemplate")
    || (Array.isArray(rootObj.resources)
      && (rootObj.resources as unknown[]).some(
        (r) => clIsObj(r) && clStr(r.type).includes("Microsoft.")))) {
    inventory.push("Azure ARM template (generic checks)");
  }
  let sawPublic = false;
  walkJson(root, "", (key, value, path) => {
    const lk = key.toLowerCase();
    if ((lk === "publiclyaccessible" || lk === "publicly_accessible")
      && value === true) {
      findings.push(clFinding("CLD-NET-003", "Publicly accessible database",
        "cloud-network", "CRITICAL", 95, `${name}: ${path} = true`, path,
        CL("Database সরাসরি internet থেকে পৌঁছানো যায়।",
          "The database is directly reachable from the internet."),
        CL("Public access বন্ধ করুন, private subnet ব্যবহার করুন।",
          "Disable public access; use private subnets."),
        ["CIS AWS Foundations Benchmark",
         "MITRE ATT&CK Cloud T1190"]));
    }
    if ((lk === "acl" || lk === "accesscontrol" || lk === "publicaccess")
      && typeof value === "string"
      && /public-read|public-read-write|allusers|blob|container/i.test(value)
      && !/private|none/i.test(value)) {
      sawPublic = true;
      findings.push(clFinding("CLD-STO-001", "Public storage access",
        "cloud-storage", "HIGH", 85, `${name}: ${path} = ${value}`, path,
        CL("Storage সবার জন্য খোলা থাকতে পারে।",
          "Storage may be publicly readable."),
        CL("Public access block করুন।", "Block public access."),
        ["CIS AWS Foundations Benchmark",
         "MITRE ATT&CK Cloud T1530"]));
    }
    if ((lk === "encrypted" || lk === "storageencrypted"
      || lk === "encryptionenabled") && value === false) {
      findings.push(clFinding("CLD-STO-002", "Storage encryption disabled",
        "cloud-storage", "HIGH", 90, `${name}: ${path} = false`, path,
        CL("Encryption বন্ধ — data at rest অরক্ষিত।",
          "Encryption at rest is disabled."),
        CL("Encryption চালু করুন।", "Enable encryption at rest."),
        ["CIS AWS Foundations Benchmark"]));
    }
    if (lk === "cidrip" || lk === "cidr_ip" || lk === "sourceaddressprefix"
      || lk === "sourceranges") {
      const cidrs = clAsList(value).map(clStr);
      if (cidrs.some((c) => c === "0.0.0.0/0" || c === "::/0" || c === "*")) {
        findings.push(clFinding("CLD-NET-002",
          "Ingress open to the whole internet", "cloud-network",
          "HIGH", 80, `${name}: ${path} allows 0.0.0.0/0`, path,
          CL("সারা internet থেকে ingress খোলা (port যাচাই করুন)।",
            "Ingress is open to the whole internet (verify the ports)."),
          CL("Source CIDR সীমিত করুন।", "Restrict source CIDRs."),
          ["CIS AWS Foundations Benchmark"], "POTENTIAL"));
      }
    }
    if (lk === "accesskeyid" || lk === "aws_access_key_id") {
      findings.push(clFinding("CLD-IAM-008",
        "Long-lived access key present in export", "cloud-iam",
        "MEDIUM", 75, `${name}: ${path} present (value redacted)`, path,
        CL("দীর্ঘমেয়াদি access key config export-এ আছে।",
          "A long-lived access key appears in the configuration export."),
        CL("Role/temporary credential ব্যবহার করুন; key rotate করুন।",
          "Prefer roles/temporary credentials; rotate the key."), IAM_FW,
        "POTENTIAL"));
    }
  });
  if (!inventory.length) inventory.push("generic cloud configuration JSON");
  if (!sawPublic) {
    notes.push("no public-storage indicator found in supplied JSON "
      + "(absence in an export is not proof of private configuration)");
  }
  return clFinish(name, format, findings, inventory,
    ["live cloud state beyond the supplied export",
     "MFA status unless present in the export",
     "logging/backup unless present in the export"], notes);
}

/* ================= CloudFormation ================= */

export function analyzeCloudFormation(
  name: string, root: CloudObj, prior: CloudFinding[],
): CloudAssessment {
  const findings = [...prior];
  const inventory: string[] = [];
  const resources = clIsObj(root.Resources) ? root.Resources : {};
  const parameters = clIsObj(root.Parameters) ? root.Parameters : {};
  for (const [pName, param] of Object.entries(parameters)) {
    if (!clIsObj(param)) continue;
    if (/password|secret/i.test(pName) && clStr(param.Default)
      && param.NoEcho !== true) {
      findings.push(clFinding("CLD-IAC-010",
        "Password parameter with plaintext default, NoEcho off", "iac",
        "HIGH", 90, `${name}: parameter ${pName} has a default value (redacted)`,
        pName,
        CL("Password-এর default মান template-এ লেখা।",
          "A password default is written in the template."),
        CL("Default বাদ দিন, NoEcho: true করুন।",
          "Remove the default and set NoEcho: true."),
        ["CIS AWS Foundations Benchmark"]));
    }
  }
  for (const [rName, resource] of Object.entries(resources)) {
    if (!clIsObj(resource)) continue;
    const type = clStr(resource.Type);
    const props = clIsObj(resource.Properties) ? resource.Properties : {};
    inventory.push(`${type} ${rName}`);
    if (type === "AWS::S3::Bucket"
      && /public/i.test(clStr(props.AccessControl))) {
      findings.push(clFinding("CLD-STO-001", "Public S3 bucket ACL",
        "cloud-storage", "HIGH", 90,
        `${name}: ${rName} AccessControl ${clStr(props.AccessControl)}`,
        rName,
        CL("Bucket সবার জন্য খোলা।", "The bucket is publicly accessible."),
        CL("Private করুন, PublicAccessBlock চালু করুন।",
          "Make it private and enable PublicAccessBlock."),
        ["CIS AWS Foundations Benchmark"]));
    }
    if (type === "AWS::EC2::SecurityGroup") {
      for (const rule of clArr(props.SecurityGroupIngress)) {
        if (!clIsObj(rule)) continue;
        const cidr = clStr(rule.CidrIp);
        const from = Number(rule.FromPort ?? 0);
        const to = Number(rule.ToPort ?? 65535);
        if (cidr === "0.0.0.0/0") {
          const sensitive = [...SENSITIVE_PORTS]
            .some((p) => p >= from && p <= to);
          findings.push(clFinding(
            sensitive ? "CLD-NET-001" : "CLD-NET-002",
            sensitive
              ? "Sensitive port open to the internet"
              : "Ingress open to the whole internet",
            "cloud-network", sensitive ? "CRITICAL" : "HIGH", 90,
            `${name}: ${rName} ingress ${from}-${to} from 0.0.0.0/0`, rName,
            CL("Security group সারা internet-কে অনুমতি দিচ্ছে।",
              "The security group allows the whole internet."),
            CL("Source CIDR ও port সীমিত করুন।",
              "Restrict source CIDRs and ports."),
            ["CIS AWS Foundations Benchmark"]));
        }
      }
    }
    if ((type === "AWS::RDS::DBInstance"
      && props.PubliclyAccessible === true)
      || (type === "AWS::RDS::DBInstance"
        && props.StorageEncrypted === false)) {
      const pub = props.PubliclyAccessible === true;
      findings.push(clFinding(pub ? "CLD-NET-003" : "CLD-STO-002",
        pub ? "Publicly accessible RDS instance"
          : "RDS storage encryption disabled",
        pub ? "cloud-network" : "cloud-storage", "HIGH", 90,
        `${name}: ${rName} ${pub ? "PubliclyAccessible" : "StorageEncrypted=false"}`,
        rName,
        CL(pub ? "Database internet থেকে পৌঁছানো যায়।"
          : "Database storage encrypted নয়।",
        pub ? "The database is reachable from the internet."
          : "Database storage is not encrypted."),
        CL(pub ? "Public access বন্ধ করুন।" : "StorageEncrypted চালু করুন।",
          pub ? "Disable public access." : "Enable StorageEncrypted."),
        ["CIS AWS Foundations Benchmark"]));
    }
    if (type === "AWS::EC2::Instance") {
      const meta = clIsObj(props.MetadataOptions) ? props.MetadataOptions : {};
      if (clStr(meta.HttpTokens) !== "required") {
        findings.push(clFinding("CLD-IAC-006",
          "IMDSv2 not required (HttpTokens)", "iac", "MEDIUM", 75,
          `${name}: ${rName} MetadataOptions.HttpTokens is not "required"`,
          rName,
          CL("IMDSv1 SSRF দিয়ে credential চুরির পথ দেয়।",
            "IMDSv1 enables credential theft via SSRF."),
          CL("HttpTokens: required করুন।", "Set HttpTokens: required."),
          ["CIS AWS Foundations Benchmark"], "POTENTIAL"));
      }
    }
    if (type === "AWS::IAM::Policy" || type === "AWS::IAM::Role") {
      const doc = clIsObj(props.PolicyDocument) ? props.PolicyDocument
        : clIsObj(props.AssumeRolePolicyDocument)
          ? props.AssumeRolePolicyDocument : null;
      if (doc) findings.push(...analyzeIamPolicy(`${name}:${rName}`, doc));
    }
  }
  return clFinish(name, "cloudformation", findings, inventory,
    ["deployed stack state and drift",
     "resources created outside this template"], []);
}

/* ================= Terraform / OpenTofu (HCL subset) ================= */

export interface TfResource {
  type: string; name: string; body: string; line: number;
}
export function parseTerraform(text: string): TfResource[] {
  const resources: TfResource[] = [];
  const re = /resource\s+"([^"]+)"\s+"([^"]+)"\s*\{/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null && resources.length < 500) {
    let depth = 1;
    let i = re.lastIndex;
    let inString = false;
    while (i < text.length && depth > 0) {
      const c = text[i];
      if (inString) {
        if (c === '"' && text[i - 1] !== "\\") inString = false;
      } else if (c === '"') inString = true;
      else if (c === "{") depth++;
      else if (c === "}") depth--;
      i++;
    }
    resources.push({
      type: m[1], name: m[2],
      body: text.slice(re.lastIndex, Math.max(re.lastIndex, i - 1)),
      line: text.slice(0, m.index).split("\n").length,
    });
    re.lastIndex = i;
  }
  return resources;
}

function tfAttr(body: string, attr: string): string | null {
  const m = new RegExp(`(^|\\n)\\s*${attr}\\s*=\\s*("[^"]*"|true|false|[0-9]+)`)
    .exec(body);
  return m ? m[2].replace(/^"|"$/g, "") : null;
}

export function analyzeTerraform(
  name: string, text: string,
): CloudAssessment {
  const findings: CloudFinding[] = [...secretFindings(name, text, "iac")];
  const inventory: string[] = [];
  const notes = [
    "HCL subset: resource blocks and literal attributes only; "
    + "variables/expressions/modules are not evaluated",
  ];
  const resources = parseTerraform(text);
  for (const r of resources) {
    const res = `${r.type}.${r.name}`;
    inventory.push(res);
    const body = r.body;
    if (/acl\s*=\s*"public-read(-write)?"/.test(body)
      || (r.type.includes("s3") && /"Principal"\s*:\s*"\*"/.test(body))) {
      findings.push(clFinding("CLD-STO-001", "Public storage in IaC",
        "cloud-storage", "HIGH", 90,
        `${name}:${r.line} ${res} grants public access`, res,
        CL("IaC-তে storage সবার জন্য খোলা করা হয়েছে।",
          "Storage is made public in IaC."),
        CL("Private করুন, public access block যোগ করুন।",
          "Make it private and add a public access block."),
        ["CIS AWS Foundations Benchmark"]));
    }
    if (/0\.0\.0\.0\/0/.test(body)
      && /(ingress|cidr_blocks|source_ranges|allowed)/.test(body)) {
      const ports = [...body.matchAll(/from_port\s*=\s*(\d+)/g)]
        .map((x) => Number(x[1]));
      const sensitive = ports.some((p) => SENSITIVE_PORTS.has(p));
      findings.push(clFinding(sensitive ? "CLD-NET-001" : "CLD-NET-002",
        sensitive ? "Sensitive port open to the internet in IaC"
          : "Ingress open to the whole internet in IaC",
        "cloud-network", sensitive ? "CRITICAL" : "HIGH", 85,
        `${name}:${r.line} ${res} allows 0.0.0.0/0`
        + (ports.length ? ` ports ${ports.join(",")}` : ""), res,
        CL("Network rule সারা internet-কে অনুমতি দিচ্ছে।",
          "A network rule allows the whole internet."),
        CL("Source CIDR সীমিত করুন।", "Restrict source CIDRs."),
        ["CIS AWS Foundations Benchmark"]));
    }
    if (tfAttr(body, "publicly_accessible") === "true") {
      findings.push(clFinding("CLD-NET-003", "Publicly accessible database",
        "cloud-network", "CRITICAL", 95,
        `${name}:${r.line} ${res} publicly_accessible = true`, res,
        CL("Database internet থেকে পৌঁছানো যায়।",
          "The database is reachable from the internet."),
        CL("publicly_accessible = false করুন।",
          "Set publicly_accessible = false."),
        ["CIS AWS Foundations Benchmark"]));
    }
    if (tfAttr(body, "encrypted") === "false"
      || tfAttr(body, "storage_encrypted") === "false") {
      findings.push(clFinding("CLD-STO-002", "Storage encryption disabled",
        "cloud-storage", "HIGH", 90,
        `${name}:${r.line} ${res} encryption = false`, res,
        CL("Storage encryption বন্ধ।", "Storage encryption is disabled."),
        CL("Encryption চালু করুন।", "Enable encryption."),
        ["CIS AWS Foundations Benchmark"]));
    }
    if (r.type === "aws_instance"
      && !/http_tokens\s*=\s*"required"/.test(body)) {
      findings.push(clFinding("CLD-IAC-006", "IMDSv2 not required",
        "iac", "MEDIUM", 70,
        `${name}:${r.line} ${res} has no metadata_options http_tokens=required`,
        res,
        CL("IMDSv1 SSRF credential চুরির পথ দেয়।",
          "IMDSv1 enables credential theft via SSRF."),
        CL("metadata_options-এ http_tokens = \"required\" দিন।",
          "Set http_tokens = \"required\" in metadata_options."),
        ["CIS AWS Foundations Benchmark"], "POTENTIAL"));
    }
    if (/(enable_logging|logging_enabled|enable_cloudtrail)\s*=\s*false/
      .test(body)) {
      findings.push(clFinding("CLD-IAC-005", "Logging explicitly disabled",
        "iac", "MEDIUM", 85,
        `${name}:${r.line} ${res} disables logging`, res,
        CL("Logging বন্ধ থাকলে ঘটনা ধরা কঠিন।",
          "With logging disabled, incidents are hard to detect."),
        CL("Logging চালু করুন।", "Enable logging."),
        ["CIS AWS Foundations Benchmark"]));
    }
    if (/(endpoint_public_access|public_endpoint_enabled)\s*=\s*true/
      .test(body)
      || /enable_private_endpoint\s*=\s*false/.test(body)) {
      findings.push(clFinding("CLD-IAC-007",
        "Cluster/control-plane public endpoint", "iac", "MEDIUM", 75,
        `${name}:${r.line} ${res} exposes a public endpoint`, res,
        CL("Control plane internet থেকে পৌঁছানো যায়।",
          "The control plane is reachable from the internet."),
        CL("Private endpoint ব্যবহার করুন বা CIDR সীমিত করুন।",
          "Use a private endpoint or restrict CIDRs."), K8S_FW,
        "POTENTIAL"));
    }
    if (/privileged\s*=\s*true/.test(body)) {
      findings.push(clFinding("CLD-K8S-001", "Privileged workload in IaC",
        "kubernetes", "CRITICAL", 90,
        `${name}:${r.line} ${res} privileged = true`, res,
        CL("Privileged container node-এর ক্ষমতা পায়।",
          "A privileged container has node-level power."),
        CL("privileged বন্ধ করুন।", "Disable privileged."), K8S_FW));
    }
  }
  if (!resources.length) {
    notes.push("no resource blocks found (variables/outputs only?)");
  }
  return clFinish(name, "terraform", findings, inventory,
    ["variable values, modules and remote state",
     "deployed infrastructure and drift",
     "logging/backup resources defined in other files"], notes);
}

/* ================= Helm values / Ansible ================= */

export function analyzeHelmValues(
  name: string, text: string,
): CloudAssessment {
  const findings: CloudFinding[] = [...secretFindings(name, text, "iac")];
  const inventory: string[] = ["Helm values (chart not rendered)"];
  const notes = [
    "values and template indicators only; the chart is not rendered, "
    + "so final manifests may differ",
  ];
  if (/\{\{-?\s*\.Values/.test(text)) {
    notes.push("template syntax detected; indicators only");
  }
  let docs: unknown[] = [];
  try { docs = parseYamlDocuments(text); } catch { /* indicators below */ }
  const flat = JSON.stringify(docs[0] ?? {});
  const checks: Array<[RegExp, string, string, Severity, string]> = [
    [/"privileged"\s*:\s*true/, "CLD-IAC-008", "Helm values enable privileged containers", "CRITICAL", "privileged: true"],
    [/"runAsUser"\s*:\s*0\b/, "CLD-IAC-008", "Helm values set runAsUser 0 (root)", "HIGH", "runAsUser: 0"],
    [/"hostNetwork"\s*:\s*true/, "CLD-IAC-008", "Helm values enable hostNetwork", "HIGH", "hostNetwork: true"],
    [/"allowPrivilegeEscalation"\s*:\s*true/, "CLD-IAC-008", "Helm values allow privilege escalation", "HIGH", "allowPrivilegeEscalation: true"],
    [/"type"\s*:\s*"NodePort"/, "CLD-IAC-008", "Helm values expose NodePort", "MEDIUM", "service type NodePort"],
  ];
  for (const [re, id, title, severity, evidence] of checks) {
    if (re.test(flat) || re.test(text.replace(/:\s+/g, '":'))) {
      findings.push(clFinding(id, title, "iac", severity, 80,
        `${name}: ${evidence}`, name,
        CL("Values-এ অনিরাপদ default দেওয়া আছে।",
          "An insecure default is set in values."),
        CL("নিরাপদ মানে বদলান।", "Change to a secure value."), K8S_FW,
        "POTENTIAL"));
    }
  }
  return clFinish(name, "helm-values", findings, inventory,
    ["rendered manifests (chart not rendered)",
     "values overridden at deploy time"], notes);
}

export function analyzeAnsible(
  name: string, text: string,
): CloudAssessment {
  const findings: CloudFinding[] = [...secretFindings(name, text, "iac")];
  const inventory: string[] = ["Ansible playbook/tasks (indicators)"];
  const lines = text.split(/\r?\n/);
  lines.forEach((line, idx) => {
    if (/\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z)?sh\b/.test(line)) {
      findings.push(clFinding("CLD-IAC-009",
        "Download piped into shell in Ansible", "iac", "HIGH", 90,
        `${name}:${idx + 1} pipes a download into a shell`, name,
        CL("যাচাই ছাড়া code চলছে।", "Unverified code is executed."),
        CL("Checksum যাচাই করে চালান।", "Verify a checksum first."),
        ["CIS Controls v8 2"]));
    }
    if (/^\s*(shell|command|raw)\s*:/.test(line)
      && /(chmod\s+777|chown\s+root|rm\s+-rf\s+\/)/.test(line)) {
      findings.push(clFinding("CLD-IAC-009",
        "Dangerous shell command in Ansible", "iac", "MEDIUM", 80,
        `${name}:${idx + 1} dangerous shell pattern`, name,
        CL("ঝুঁকিপূর্ণ shell command।", "A dangerous shell command."),
        CL("Ansible module দিয়ে নিরাপদভাবে করুন।",
          "Use a dedicated Ansible module instead."),
        ["CIS Controls v8 2"], "POTENTIAL"));
    }
    if (/validate_certs\s*:\s*(no|false)/i.test(line)) {
      findings.push(clFinding("CLD-IAC-009",
        "TLS certificate validation disabled", "iac", "HIGH", 90,
        `${name}:${idx + 1} validate_certs disabled`, name,
        CL("Certificate যাচাই বন্ধ — MITM সম্ভব।",
          "Certificate validation is disabled — MITM is possible."),
        CL("validate_certs চালু রাখুন।", "Keep validate_certs enabled."),
        ["CIS Controls v8 3"]));
    }
  });
  if (/password\s*:/i.test(text) && !/no_log\s*:\s*true/i.test(text)) {
    findings.push(clFinding("CLD-IAC-009",
      "Password handling without no_log", "iac", "MEDIUM", 65,
      `${name}: password fields present, no no_log: true found`, name,
      CL("Password log-এ ছাপা হতে পারে।",
        "Passwords may be printed into logs."),
      CL("সংবেদনশীল task-এ no_log: true দিন।",
        "Add no_log: true to sensitive tasks."),
      ["CIS Controls v8 3"], "POTENTIAL"));
  }
  return clFinish(name, "ansible", findings, inventory,
    ["vault contents and runtime variables",
     "target host state"], []);
}

/* ================= CI/CD ================= */

export function analyzeGitlabCi(
  name: string, text: string,
): CloudAssessment {
  const findings: CloudFinding[] = [...secretFindings(name, text, "cicd")];
  const inventory: string[] = ["GitLab CI configuration"];
  if (/docker:dind|DOCKER_TLS_CERTDIR\s*:\s*""|privileged\s*:\s*true/i
    .test(text)) {
    findings.push(clFinding("CLD-CICD-001",
      "Docker-in-Docker / privileged CI runner indicator", "cicd",
      "HIGH", 80, `${name}: dind or privileged runner indicator`, name,
      CL("Privileged runner CI job-কে host-এর কাছাকাছি ক্ষমতা দেয়।",
        "A privileged runner gives CI jobs near-host power."),
      CL("Rootless/Kaniko/BuildKit rootless ব্যবহার করুন।",
        "Use rootless builders (Kaniko/rootless BuildKit)."),
      ["OWASP CI/CD Top 10"], "POTENTIAL"));
  }
  const imageMatch = /^\s*image\s*:\s*(\S+)/m.exec(text);
  if (imageMatch && !parseImageRef(imageMatch[1]).pinned) {
    findings.push(clFinding("CLD-CICD-005", "Unpinned CI image", "cicd",
      "MEDIUM", 85, `${name}: image ${imageMatch[1]}`, name,
      CL("CI image pin করা নেই।", "The CI image is not pinned."),
      CL("Version/digest pin করুন।", "Pin version or digest."),
      ["OWASP CI/CD Top 10"]));
  }
  if (/variables\s*:[\s\S]{0,400}?(PASSWORD|SECRET|TOKEN)\s*:\s*["']?[^\s"']{8,}/i
    .test(text)) {
    findings.push(clFinding("CLD-CICD-002",
      "Plaintext secret in CI variables", "cicd", "HIGH", 85,
      `${name}: variables contain a plaintext secret (redacted)`, name,
      CL("CI variable-এ সরাসরি secret।",
        "A secret is written directly in CI variables."),
      CL("Masked/protected CI variable বা secret manager ব্যবহার করুন; rotate করুন।",
        "Use masked protected variables or a secret manager; rotate."),
      ["OWASP CI/CD Top 10"]));
  }
  if (/\$\{\{\s*github\.event|CI_MERGE_REQUEST.*script/i.test(text)
    && /(eval|bash\s+-c|sh\s+-c)/.test(text)) {
    findings.push(clFinding("CLD-CICD-004",
      "Untrusted input reaches shell in CI", "cicd", "HIGH", 75,
      `${name}: event input combined with shell execution`, name,
      CL("বাইরের input shell-এ গেলে command injection হতে পারে।",
        "External input reaching a shell enables command injection."),
      CL("Input env variable দিয়ে দিন, সরাসরি script-এ নয়।",
        "Pass input via environment variables, not inline script."),
      ["OWASP CI/CD Top 10"], "POTENTIAL"));
  }
  return clFinish(name, "gitlab-ci", findings, inventory,
    ["runner configuration and protected variable settings"], []);
}

export function analyzeJenkinsfile(
  name: string, text: string,
): CloudAssessment {
  const findings: CloudFinding[] = [...secretFindings(name, text, "cicd")];
  const inventory: string[] = ["Jenkins pipeline (indicators)"];
  if (/agent\s+any/.test(text)) {
    findings.push(clFinding("CLD-CICD-003", "Pipeline runs on agent any",
      "cicd", "MEDIUM", 70, `${name}: agent any`, name,
      CL("যেকোনো agent-এ চললে build পরিবেশ নিয়ন্ত্রণে থাকে না।",
        "Running on any agent gives up control of the build environment."),
      CL("নির্দিষ্ট label-এর agent ব্যবহার করুন।",
        "Use agents with specific labels."),
      ["OWASP CI/CD Top 10"], "POTENTIAL"));
  }
  if (/(password|secret|token)\s*=\s*['"][^'"]{8,}['"]/i.test(text)) {
    findings.push(clFinding("CLD-CICD-002",
      "Plaintext credential in Jenkinsfile", "cicd", "HIGH", 85,
      `${name}: credential assignment in pipeline (redacted)`, name,
      CL("Pipeline-এ সরাসরি credential।",
        "A credential is written directly in the pipeline."),
      CL("Jenkins credentials store ব্যবহার করুন; rotate করুন।",
        "Use the Jenkins credentials store; rotate."),
      ["OWASP CI/CD Top 10"]));
  }
  if (/\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|z)?sh\b/.test(text)) {
    findings.push(clFinding("CLD-CICD-004",
      "Download piped into shell in pipeline", "cicd", "HIGH", 90,
      `${name}: download piped into shell`, name,
      CL("যাচাই ছাড়া code build-এ চলছে।",
        "Unverified code runs in the build."),
      CL("Checksum যাচাই করুন।", "Verify a checksum."),
      ["OWASP CI/CD Top 10"]));
  }
  return clFinish(name, "jenkinsfile", findings, inventory,
    ["Jenkins controller/agent configuration"], []);
}

export function analyzeGithubWorkflow(
  name: string, text: string,
): CloudAssessment {
  // Reuse the Phase 19 CICD-001…008 engine; convert to cloud findings.
  const result = analyzeWorkflow(name, text, [name]);
  const findings: CloudFinding[] = result.findings.map((f) => ({
    id: f.ruleId ?? f.findingId,
    name: f.ruleId ?? "workflow finding",
    category: "cicd",
    severity: f.severity,
    confidence: f.confidence,
    evidence: f.evidence,
    resource: name,
    explanation: f.explanation,
    remediation: f.remediation,
    framework: ["OWASP CI/CD Top 10"],
    verification: f.verification ?? "CONFIRMED",
  }));
  findings.push(...secretFindings(name, text, "cicd"));
  return clFinish(name, "github-actions", findings,
    ["GitHub Actions workflow (Phase 19 CICD rules reused)"],
    ["repository/organization Actions settings"], []);
}

/* ================= container image archive (docker save) ================= */

export interface TarEntry {
  path: string; size: number; type: string; data: Uint8Array;
}
export function parseTar(data: Uint8Array): {
  entries: TarEntry[]; traversal: string[]; truncated: boolean;
} {
  const entries: TarEntry[] = [];
  const traversal: string[] = [];
  let truncated = false;
  const decoder = new TextDecoder();
  const readStr = (off: number, len: number): string =>
    decoder.decode(data.subarray(off, off + len))
      .replace(/\0.*$/, "").trim();
  const readOctal = (off: number, len: number): number => {
    const s = readStr(off, len);
    const n = parseInt(s, 8);
    return Number.isFinite(n) ? n : 0;
  };
  let offset = 0;
  let longName = "";
  while (offset + 512 <= data.length
    && entries.length < CLOUD_LIMITS.maxTarEntries) {
    const header = data.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;
    let path = readStr(offset, 100);
    const prefix = readStr(offset + 345, 155);
    if (prefix) path = `${prefix}/${path}`;
    const size = readOctal(offset + 124, 12);
    const type = String.fromCharCode(data[offset + 156] || 48);
    const dataStart = offset + 512;
    if (dataStart + size > data.length) { truncated = true; break; }
    const content = data.subarray(dataStart, dataStart + size);
    if (type === "L") {
      longName = decoder.decode(content).replace(/\0.*$/, "");
    } else if (type === "0" || type === "\0" || type === "") {
      const finalPath = longName || path;
      longName = "";
      if (finalPath.includes("../") || finalPath.startsWith("/")
        || /^[a-zA-Z]:/.test(finalPath)) {
        traversal.push(finalPath);
      }
      entries.push({ path: finalPath, size, type, data: content });
    }
    offset = dataStart + Math.ceil(size / 512) * 512;
  }
  if (entries.length >= CLOUD_LIMITS.maxTarEntries) truncated = true;
  return { entries, traversal, truncated };
}

export function analyzeImageArchive(
  name: string, data: Uint8Array,
): CloudAssessment {
  const findings: CloudFinding[] = [];
  const inventory: string[] = [];
  const notes: string[] = [
    "image archive read as data only; the image is never executed or loaded",
  ];
  if (data.length > CLOUD_LIMITS.maxImageBytes) {
    return clFinish(name, "container-image", findings, inventory,
      ["image contents (archive exceeds size limit)"],
      [`archive is ${data.length} bytes; limit is `
       + `${CLOUD_LIMITS.maxImageBytes}`]);
  }
  const { entries, traversal, truncated } = parseTar(data);
  for (const path of traversal.slice(0, 20)) {
    findings.push(clFinding("CLD-IMG-009",
      "Path traversal entry in image archive", "container-image",
      "HIGH", 90, `${name}: entry ${path}`, name,
      CL("Archive entry নিরাপদ path-এর বাইরে যাচ্ছে।",
        "An archive entry escapes the safe extraction path."),
      CL("এমন archive extract করবেন না; উৎস যাচাই করুন।",
        "Do not extract such an archive; verify its source."),
      ["NIST SP 800-190"]));
  }
  if (truncated) notes.push("archive truncated or entry limit reached");
  const byPath = new Map(entries.map((e) => [e.path, e]));
  const manifestEntry = byPath.get("manifest.json");
  if (!manifestEntry) {
    return clFinish(name, "container-image", findings,
      entries.slice(0, 50).map((e) => e.path),
      ["image manifest (manifest.json not found — not a docker save archive?)"],
      notes);
  }
  let manifest: unknown;
  try {
    manifest = JSON.parse(new TextDecoder().decode(manifestEntry.data));
  } catch {
    return clFinish(name, "container-image", findings, inventory,
      ["image manifest (invalid JSON)"], notes);
  }
  for (const image of clArr(manifest).filter(clIsObj).slice(0, 20)) {
    const tags = clArr(image.RepoTags).map(clStr);
    const configPath = clStr(image.Config);
    const layers = clArr(image.Layers).map(clStr);
    inventory.push(`image ${tags.join(", ") || "(untagged)"} `
      + `${layers.length} layer(s)`);
    for (const tag of tags) {
      if (!parseImageRef(tag).pinned) {
        findings.push(clFinding("CLD-IMG-010", "Untagged/latest image tag",
          "container-image", "MEDIUM", 85,
          `${name}: RepoTag ${tag}`, tag,
          CL("Image tag pin করা নেই।", "The image tag is not pinned."),
          CL("Version/digest দিয়ে চিহ্নিত করুন।",
            "Identify images by version/digest."),
          ["NIST SP 800-190"]));
      }
    }
    const configEntry = byPath.get(configPath);
    if (!configEntry) {
      notes.push(`config ${configPath} not present in archive`);
      continue;
    }
    // Digest verification: docker save names the config by its SHA-256.
    const configStem = configPath.split("/").pop()?.replace(/\.json$/, "")
      ?? "";
    const actualDigest = sha256Bytes(configEntry.data);
    if (/^[0-9a-f]{64}$/.test(configStem) && configStem !== actualDigest) {
      findings.push(clFinding("CLD-IMG-004",
        "Image config digest mismatch", "container-image", "HIGH", 95,
        `${name}: config named ${configStem.slice(0, 16)}… but hashes to `
        + `${actualDigest.slice(0, 16)}…`, tags[0] ?? name,
        CL("Config-এর hash নামের সঙ্গে মিলছে না — archive বদলানো হয়ে থাকতে পারে।",
          "The config hash does not match its name — the archive may have been tampered with."),
        CL("বিশ্বস্ত উৎস থেকে আবার নিন।",
          "Re-obtain the image from a trusted source."),
        ["NIST SP 800-190"]));
    }
    let config: CloudObj = {};
    try {
      const parsed = JSON.parse(
        new TextDecoder().decode(configEntry.data)) as unknown;
      if (clIsObj(parsed)) config = parsed;
    } catch { notes.push("image config is not valid JSON"); }
    const cfg = clIsObj(config.config) ? config.config : {};
    const user = clStr(cfg.User);
    if (!user || /^(root|0)(:.*)?$/.test(user)) {
      findings.push(clFinding("CLD-IMG-001",
        "Image runs as root (config User)", "container-image",
        "HIGH", 90,
        `${name}: config User is ${user || "(empty — root)"}`,
        tags[0] ?? name,
        CL("Image root হিসেবে চলার জন্য তৈরি।",
          "The image is configured to run as root."),
        CL("Dockerfile-এ non-root USER দিন।",
          "Set a non-root USER in the Dockerfile."),
        ["CIS Docker Benchmark 4.1", "NIST SP 800-190"]));
    }
    const exposed = clIsObj(cfg.ExposedPorts)
      ? Object.keys(cfg.ExposedPorts) : [];
    for (const portSpec of exposed) {
      const port = Number(portSpec.split("/")[0]);
      if (SENSITIVE_PORTS.has(port)) {
        findings.push(clFinding("CLD-IMG-002",
          "Sensitive port exposed in image config", "container-image",
          "MEDIUM", 80, `${name}: ExposedPorts ${portSpec}`,
          tags[0] ?? name,
          CL("সংবেদনশীল port image-এ ঘোষণা করা।",
            "A sensitive port is declared in the image."),
          CL("Publish না করলে ঝুঁকি কম; network সীমিত রাখুন।",
            "Avoid publishing it; restrict network access."),
          ["NIST SP 800-190"], "POTENTIAL"));
      }
    }
    for (const env of clArr(cfg.Env).map(clStr)) {
      const eq = env.indexOf("=");
      const key = eq > 0 ? env.slice(0, eq) : env;
      if (/(password|passwd|secret|api[_-]?key|token|private[_-]?key)/i
        .test(key) && eq > 0 && env.length > eq + 1) {
        findings.push(clFinding("CLD-IMG-003",
          "Secret in image config Env", "container-image", "HIGH", 85,
          `${name}: Env ${key} has a value (redacted)`, tags[0] ?? name,
          CL("Image config-এ secret — image পেলেই পড়া যায়।",
            "A secret in the image config is readable by anyone with the image."),
          CL("Secret সরিয়ে rotate করুন।",
            "Remove the secret and rotate it."),
          ["CIS Docker Benchmark 4.10"]));
      }
    }
    if (!clIsObj(cfg.Healthcheck)) {
      findings.push(clFinding("CLD-IMG-007", "No healthcheck in image",
        "container-image", "INFO", 70,
        `${name}: config has no Healthcheck`, tags[0] ?? name,
        CL("Healthcheck নেই।", "No healthcheck is defined."),
        CL("HEALTHCHECK যোগ করুন।", "Add a HEALTHCHECK."),
        ["CIS Docker Benchmark 4.6"], "POTENTIAL"));
    }
    for (const history of clArr(config.history).filter(clIsObj)) {
      const createdBy = clStr(history.created_by);
      if (/(password|secret|api[_-]?key|token)\s*=\s*\S{8,}/i
        .test(createdBy)) {
        findings.push(clFinding("CLD-IMG-006",
          "Secret-like value in image history", "container-image",
          "HIGH", 80,
          `${name}: history created_by contains a secret assignment (redacted)`,
          tags[0] ?? name,
          CL("Build history-তে secret রয়ে গেছে।",
            "A secret remains in the build history."),
          CL("Secret rotate করুন; BuildKit secret mount ব্যবহার করুন।",
            "Rotate the secret; use BuildKit secret mounts."),
          ["CIS Docker Benchmark 4.10"]));
        break;
      }
    }
    // Layer diff_id verification (uncompressed layer tar hashes).
    const rootfs = clIsObj(config.rootfs) ? config.rootfs : {};
    const diffIds = clArr(rootfs.diff_ids).map(clStr);
    layers.forEach((layerPath, i) => {
      const layerEntry = byPath.get(layerPath);
      const expected = (diffIds[i] ?? "").replace(/^sha256:/, "");
      if (!layerEntry || !/^[0-9a-f]{64}$/.test(expected)) return;
      if (sha256Bytes(layerEntry.data) !== expected) {
        findings.push(clFinding("CLD-IMG-005",
          "Layer diff_id mismatch", "container-image", "HIGH", 95,
          `${name}: layer ${i + 1} hash does not match diff_ids`,
          tags[0] ?? name,
          CL("Layer-এর hash config-এর সঙ্গে মিলছে না।",
            "A layer hash does not match the config diff_ids."),
          CL("বিশ্বস্ত উৎস থেকে আবার নিন।",
            "Re-obtain from a trusted source."),
          ["NIST SP 800-190"]));
      }
    });
    inventory.push(`config ${configPath} sha256 ${actualDigest.slice(0, 16)}…`);
  }
  return clFinish(name, "container-image", findings, inventory,
    ["image vulnerabilities (supply an SBOM to correlate)",
     "runtime behavior (image is never executed)"], notes);
}

/* ================= image SBOM vulnerability correlation ================= */

export function analyzeImageSbom(
  name: string, text: string, intelStore?: IntelStore,
): CloudAssessment {
  const findings: CloudFinding[] = [];
  const inventory: string[] = [];
  const notes: string[] = [];
  const imported = tryParseSbomImport(name, text);
  if (!imported) {
    return clFinish(name, "image-sbom", findings, inventory,
      ["SBOM structure (not CycloneDX/SPDX JSON)"], []);
  }
  inventory.push(`${imported.format} SBOM: ${imported.components.length} component(s)`);
  notes.push(...imported.notes);
  const deps = imported.components
    .filter((c) => c.pinnedVersion)
    .map((c) => ({
      name: c.sourceName, version: c.pinnedVersion as string,
      ecosystem: c.ecosystem, file: name,
    }));
  const unpinned = imported.components.length - deps.length;
  if (unpinned > 0) {
    findings.push(clFinding("CLD-VULN-004",
      "Components without pinned versions", "container-vuln", "INFO", 80,
      `${name}: ${unpinned} component(s) have no pinned version`, name,
      CL("Version না জানলে vulnerability মেলানো যায় না।",
        "Without a version, vulnerability matching is impossible."),
      CL("SBOM-এ সঠিক version রাখুন।",
        "Record exact versions in the SBOM."),
      ["NIST SP 800-190"], "POTENTIAL"));
  }
  for (const component of imported.components) {
    for (const license of component.licenses) {
      if (classifyLicense(license) === "strong-copyleft") {
        findings.push(clFinding("CLD-VULN-003",
          "Strong-copyleft license indicator", "container-vuln",
          "LOW", 60,
          `${name}: ${component.sourceName} license ${license}`, name,
          CL("Strong copyleft license — আইনি পর্যালোচনা দরকার হতে পারে (রায় নয়)।",
            "A strong-copyleft license may need legal review (not a verdict)."),
          CL("License নীতি অনুযায়ী পর্যালোচনা করুন।",
            "Review against your license policy."),
          ["NIST SP 800-190"], "POTENTIAL"));
      }
    }
  }
  if (!intelStore || intelStore.stats().recordCount === 0) {
    notes.push("no intel dataset imported: vulnerability correlation "
      + "NOT_ASSESSED (shipped intel is empty; no CVE is invented)");
    return clFinish(name, "image-sbom", findings, inventory,
      ["vulnerability correlation (no imported intel dataset)"], notes);
  }
  const stats = intelStore.stats();
  const datasetLabel = stats.datasets
    .map((d) => `${d.name} ${d.version} (updated `
      + `${d.sourceUpdatedAt ?? d.importedAt})`).join(", ");
  const matches = matchDependencies(deps, intelStore);
  for (const match of matches) {
    const confirmed = match.ecosystemExact;
    findings.push(clFinding(
      confirmed ? "CLD-VULN-001" : "CLD-VULN-002",
      confirmed ? "Known vulnerability in image component"
        : "Possible vulnerability (name-only match)",
      "container-vuln",
      match.record.knownExploited ? "CRITICAL" : match.record.severity,
      confirmed ? 90 : 55,
      `${name}: ${match.dep.name}@${match.pinned} matches `
      + `${match.record.id} (${match.matchedRange}) via ${datasetLabel}`,
      name,
      CL(confirmed
        ? "Import করা intel অনুযায়ী এই version আক্রান্ত।"
        : "শুধু নাম মিলেছে — ecosystem নিশ্চিত নয়, যাচাই করুন।",
      confirmed
        ? "Imported intel says this version is affected."
        : "Name-only match — ecosystem is unconfirmed; verify manually."),
      CL("Component আপডেট করুন।", "Update the component."),
      ["NIST SP 800-190",
       ...(match.record.knownExploited ? ["CISA KEV"] : [])],
      confirmed ? "CONFIRMED" : "POTENTIAL"));
  }
  if (!matches.length) {
    notes.push(`no matches in imported intel (${datasetLabel}); `
      + "that does not mean the image is secure");
  }
  return clFinish(name, "image-sbom", findings, inventory, [], notes);
}

/* ================= format detection & dispatch ================= */

export type CloudFormat =
  | "dockerfile" | "docker-compose" | "kubernetes" | "terraform"
  | "cloudformation" | "helm-values" | "ansible" | "iam-policy"
  | "cloud-json" | "github-actions" | "gitlab-ci" | "jenkinsfile"
  | "image-sbom" | "unknown";

export function detectCloudFormat(name: string, text: string): CloudFormat {
  const lower = name.toLowerCase();
  const base = lower.split("/").pop() ?? lower;
  if (base === "dockerfile" || base.startsWith("dockerfile.")
    || base.endsWith(".dockerfile")
    || /^\s*FROM\s+\S+/m.test(text) && /^\s*(RUN|COPY|CMD|ENTRYPOINT)\s/m.test(text)) {
    return "dockerfile";
  }
  if (base === "jenkinsfile" || /pipeline\s*\{/.test(text)
    && /stage\s*\(/.test(text)) return "jenkinsfile";
  if (base === ".gitlab-ci.yml" || base === ".gitlab-ci.yaml") {
    return "gitlab-ci";
  }
  if (lower.includes(".github/workflows/")) return "github-actions";
  if (/\.(tf|tofu)$/.test(base)
    || /resource\s+"[a-z0-9_]+"\s+"[^"]+"\s*\{/.test(text)) {
    return "terraform";
  }
  const trimmed = text.trim();
  if (trimmed.startsWith("{")) {
    try {
      const root = JSON.parse(trimmed) as CloudObj;
      if (root.bomFormat === "CycloneDX" || root.spdxVersion) {
        return "image-sbom";
      }
      if (clIsObj(root.Resources)
        && Object.values(root.Resources).some(
          (r) => clIsObj(r) && clStr(r.Type).startsWith("AWS::"))) {
        return "cloudformation";
      }
      if (root.Statement !== undefined) return "iam-policy";
      return "cloud-json";
    } catch { /* fall through */ }
  }
  if (/AWSTemplateFormatVersion/.test(text)) return "cloudformation";
  if (/apiVersion\s*:/.test(text) && /\bkind\s*:/.test(text)) {
    return "kubernetes";
  }
  if (/^\s*services\s*:/m.test(text)
    && /(image|build)\s*:/.test(text)
    && (base.includes("compose") || base.includes("docker"))) {
    return "docker-compose";
  }
  if (/^\s*-\s+(name|hosts)\s*:/m.test(text)
    || /\bhosts\s*:/.test(text) && /\btasks\s*:/.test(text)) {
    return "ansible";
  }
  if (base === "values.yaml" || base === "values.yml"
    || /\{\{-?\s*\.Values/.test(text)) return "helm-values";
  if (/^\s*services\s*:/m.test(text)) return "docker-compose";
  if (/\.(ya?ml)$/.test(base)) return "kubernetes";
  return "unknown";
}

export function analyzeCloudText(
  name: string, text: string, intelStore?: IntelStore,
): CloudAssessment {
  if (text.length > CLOUD_LIMITS.maxTextBytes) {
    return clFinish(name, "unknown", [], [],
      ["configuration (input exceeds size limit)"],
      [`input is ${text.length} chars; limit is `
       + `${CLOUD_LIMITS.maxTextBytes}`]);
  }
  const format = detectCloudFormat(name, text);
  switch (format) {
    case "dockerfile": return analyzeDockerfile(name, text);
    case "docker-compose": return analyzeCompose(name, text);
    case "kubernetes": return analyzeKubernetes(name, text);
    case "terraform": return analyzeTerraform(name, text);
    case "helm-values": return analyzeHelmValues(name, text);
    case "ansible": return analyzeAnsible(name, text);
    case "gitlab-ci": return analyzeGitlabCi(name, text);
    case "jenkinsfile": return analyzeJenkinsfile(name, text);
    case "github-actions": return analyzeGithubWorkflow(name, text);
    case "image-sbom": return analyzeImageSbom(name, text, intelStore);
    case "iam-policy":
    case "cloud-json":
    case "cloudformation":
      return analyzeCloudJson(name, text);
    default: {
      const findings = secretFindings(name, text, "cloud");
      return clFinish(name, "unknown", findings, [],
        ["format-specific checks (format not recognized)"],
        ["supported: Dockerfile, Compose, Kubernetes YAML, Terraform, "
         + "CloudFormation, Helm values, Ansible, IAM/cloud JSON, "
         + "GitHub/GitLab/Jenkins CI, CycloneDX/SPDX SBOM, "
         + "docker save image archive"]);
    }
  }
}

/* ================= assessment store ================= */

export interface StoredAssessment {
  at: string;
  name: string;
  format: string;
  findingIds: string[];
  riskCounts: Record<Severity, number>;
  inventoryCount: number;
  notAssessed: string[];
}

export class CloudStore {
  assessments: StoredAssessment[] = [];

  record(assessment: CloudAssessment, nowMs = Date.now()): void {
    this.assessments.push({
      at: new Date(nowMs).toISOString(),
      name: redact(assessment.name).slice(0, 256),
      format: assessment.format,
      findingIds: assessment.findings.map((f) => f.id),
      riskCounts: assessment.riskCounts,
      inventoryCount: assessment.inventory.length,
      notAssessed: assessment.notAssessed,
    });
    if (this.assessments.length > CLOUD_LIMITS.maxAssessments) {
      this.assessments = this.assessments
        .slice(-CLOUD_LIMITS.maxAssessments);
    }
  }

  summary(): {
    total: number; findings: number;
    bySeverity: Record<Severity, number>;
    byFormat: Record<string, number>;
  } {
    const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
    const byFormat: Record<string, number> = {};
    let findings = 0;
    for (const a of this.assessments) {
      byFormat[a.format] = (byFormat[a.format] ?? 0) + 1;
      for (const sev of CLOUD_SEVERITIES) {
        bySeverity[sev] += a.riskCounts[sev];
        findings += a.riskCounts[sev];
      }
    }
    return { total: this.assessments.length, findings, bySeverity, byFormat };
  }

  serialize(): string {
    return JSON.stringify({ assessments: this.assessments });
  }

  static deserialize(text: string): CloudStore {
    const store = new CloudStore();
    try {
      const parsed = JSON.parse(text) as CloudObj;
      if (Array.isArray(parsed.assessments)) {
        store.assessments = (parsed.assessments as StoredAssessment[])
          .filter((a) => clIsObj(a) && typeof a.name === "string")
          .slice(-CLOUD_LIMITS.maxAssessments);
      }
    } catch { /* corrupted storage starts empty */ }
    return store;
  }
}

/* ================= result / SOC / reports ================= */

export function cloudFindingsToResult(
  assessment: CloudAssessment,
): AnalysisResult {
  return makeResult("web-cloud-security",
    { kind: "configuration", value: assessment.name },
    assessment.findings.map((f) => ({
      id: f.id,
      category: f.category,
      severity: f.severity,
      confidence: f.confidence,
      evidence: f.evidence,
      explanation: f.explanation,
      remediation: f.remediation,
      ruleId: f.id,
      verification: f.verification,
    })),
    {
      format: assessment.format,
      inventory: String(assessment.inventory.length),
      notAssessed: assessment.notAssessed.join("; "),
    });
}

export function cloudFindingsToSocEvents(
  assessment: CloudAssessment,
): Array<Record<string, unknown>> {
  return assessment.findings.map((f) => ({
    type: "cloud-finding",
    title: `${f.id}: ${f.name}`.slice(0, 200),
    severity: f.severity,
    sourceModule: "cloud-security",
    assetId: "",
    assetLabel: f.resource,
    evidenceRef: assessment.name,
    confidence: f.confidence,
    ruleId: f.id,
    detail: f.evidence,
  }));
}

export function cloudReportData(
  store: CloudStore, last?: CloudAssessment | null,
): Record<string, unknown> {
  return {
    generatedAt: new Date().toISOString(),
    summary: store.summary(),
    assessments: store.assessments,
    lastAssessment: last
      ? {
        name: last.name, format: last.format,
        inventory: last.inventory,
        notAssessed: last.notAssessed,
        notes: last.notes,
        findings: last.findings.map((f) => ({
          id: f.id, name: f.name, severity: f.severity,
          confidence: f.confidence, evidence: f.evidence,
          resource: f.resource, framework: f.framework,
          verification: f.verification,
          remediation: f.remediation.en,
        })),
      }
      : null,
    limitations: CLOUD_LIMITATIONS,
  };
}

export function cloudReportMarkdown(
  store: CloudStore, last?: CloudAssessment | null,
): string {
  const summary = store.summary();
  const lines: string[] = [
    "# SafePhone BD — Cloud, Container & Kubernetes Security Report",
    "",
    `Generated: ${new Date().toISOString()}`,
    `Assessments: ${summary.total} · Findings: ${summary.findings} `
    + `(CRITICAL ${summary.bySeverity.CRITICAL}, `
    + `HIGH ${summary.bySeverity.HIGH}, `
    + `MEDIUM ${summary.bySeverity.MEDIUM}, `
    + `LOW ${summary.bySeverity.LOW}, INFO ${summary.bySeverity.INFO})`,
    "",
  ];
  if (last) {
    lines.push(`## Last assessment: ${last.name} (${last.format})`, "");
    if (last.inventory.length) {
      lines.push("### Inventory", "",
        ...last.inventory.map((i) => `- ${i}`), "");
    }
    lines.push("### Findings", "");
    if (!last.findings.length) {
      lines.push("No findings in the implemented checks. "
        + "That is not a guarantee of safety.", "");
    }
    for (const f of last.findings) {
      lines.push(`- **${f.id}** [${f.severity}/${f.confidence}] ${f.name}`,
        `  - Evidence: ${f.evidence}`,
        `  - Resource: ${f.resource}`,
        ...(f.framework.length
          ? [`  - Framework mapping: ${f.framework.join("; ")}`] : []),
        `  - Remediation: ${f.remediation.en}`, "");
    }
    if (last.notAssessed.length) {
      lines.push("### Not assessed (data not supplied)", "",
        ...last.notAssessed.map((n) => `- ${n}`), "");
    }
    if (last.notes.length) {
      lines.push("### Notes", "", ...last.notes.map((n) => `- ${n}`), "");
    }
  }
  lines.push("## Limitations", "",
    ...CLOUD_LIMITATIONS.map((l) => `- ${l}`), "");
  return lines.join("\n");
}
