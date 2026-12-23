/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import type { AnalysisResult, Finding, LocalizedText, Severity } from "./types.js";
import { analyzeHeaders, makeResult, redact, type FindingSpec } from "./tools.js";

/** Phase 17 — API Security & Testing Platform (web, passive-first).
 *
 * Everything here is offline analysis of user-supplied material
 * (OpenAPI/Swagger spec, pasted JWT, GraphQL SDL/query, pasted
 * response). The active testing engine never runs by itself: it
 * requires an explicit allowlisted target, blocks localhost /
 * private-network / cloud-metadata hosts by default, refuses
 * destructive methods without a separate authorization flag, and
 * takes an injected fetch so tests use mocks only. No credentials
 * are stored; tokens and secrets are redacted from every finding.
 * Header/CORS/cookie checks reuse the HDR rules in tools.ts. */

export const API_MAX_SPEC_BYTES = 2 * 1024 * 1024;
const MAX_DEPTH = 64;
const MAX_NODES = 200_000;
const METHODS = ["get", "post", "put", "patch", "delete", "head", "options", "trace", "connect"];
const LT = (bn: string, en: string): LocalizedText => ({ bn, en });
type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const str = (v: unknown): string => (typeof v === "string" ? v : "");

/* ================= safe YAML subset parser =================
 * Zero-dependency, no code execution, no custom tags. Supports the
 * block mapping/sequence/scalar subset OpenAPI YAML uses, flow
 * collections via a strict JSON-like parse, quoted strings and
 * block scalars. Anchors/aliases: counted and capped, alias values
 * are NOT expanded (an alias becomes a marker string), so billion-
 * laughs style expansion is impossible. Merge keys are rejected. */

interface YamlLine { indent: number; text: string }

function yamlScalar(raw: string): unknown {
  const s = raw.trim();
  if (s === "" || s === "~" || /^(null|Null|NULL)$/.test(s)) return null;
  if (/^(true|True|TRUE)$/.test(s)) return true;
  if (/^(false|False|FALSE)$/.test(s)) return false;
  if (/^-?\d+$/.test(s)) return Number(s);
  if (/^-?\d+\.\d+([eE][-+]?\d+)?$/.test(s)) return Number(s);
  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    try { return JSON.parse(s) as unknown; } catch { return s.slice(1, -1); }
  }
  if (s.startsWith("'") && s.endsWith("'") && s.length >= 2) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s.startsWith("{") || s.startsWith("[")) {
    // Flow collection: only accept strict JSON shape (quoted keys).
    try { return JSON.parse(s) as unknown; } catch { return s; }
  }
  if (s.startsWith("*")) return `__alias__:${s.slice(1)}`; // never expanded
  return s;
}

export function parseYamlSubset(text: string): unknown {
  if (text.length > API_MAX_SPEC_BYTES) throw new Error("too-large");
  const anchors = (text.match(/(?:^|\s)&[A-Za-z0-9_-]+/g) ?? []).length;
  const aliases = (text.match(/(?:^|\s)\*[A-Za-z0-9_-]+/g) ?? []).length;
  if (anchors > 100 || aliases > 100) throw new Error("yaml-anchor-abuse");
  if (/^\s*<<\s*:/m.test(text)) throw new Error("yaml-merge-key");
  if (/!![A-Za-z]/.test(text)) throw new Error("yaml-tag");

  const rawLines = text.split(/\r?\n/);
  const lines: YamlLine[] = [];
  for (const raw of rawLines) {
    if (!raw.trim() || raw.trim() === "---" || raw.trim().startsWith("#")) continue;
    if (raw.includes("\t")) throw new Error("yaml-tab");
    const indent = raw.length - raw.trimStart().length;
    let content = raw.trim();
    // Strip trailing comment outside quotes (simple, conservative).
    if (!content.includes('"') && !content.includes("'")) {
      const hash = content.indexOf(" #");
      if (hash > 0) content = content.slice(0, hash).trimEnd();
    }
    lines.push({ indent, text: content });
  }
  if (!lines.length) throw new Error("empty");

  let pos = 0;
  let nodes = 0;
  const count = () => { if (++nodes > MAX_NODES) throw new Error("too-large"); };

  function parseBlock(indent: number, depth: number): unknown {
    if (depth > MAX_DEPTH) throw new Error("too-deep");
    if (pos >= lines.length) return null;
    if (lines[pos].text.startsWith("- ") || lines[pos].text === "-") {
      return parseSeq(indent, depth);
    }
    return parseMap(indent, depth);
  }

  function parseSeq(indent: number, depth: number): unknown[] {
    const out: unknown[] = [];
    while (pos < lines.length && lines[pos].indent === indent &&
           (lines[pos].text.startsWith("- ") || lines[pos].text === "-")) {
      count();
      const rest = lines[pos].text === "-" ? "" : lines[pos].text.slice(2);
      const itemIndent = indent + 2;
      if (!rest) {
        pos++;
        out.push(pos < lines.length && lines[pos].indent > indent
          ? parseBlock(lines[pos].indent, depth + 1) : null);
      } else if (/^[^:\s][^:]*:(\s|$)/.test(rest) && !rest.startsWith("{")) {
        // Inline first key of a mapping item: rewrite as a map line.
        lines[pos] = { indent: itemIndent, text: rest };
        out.push(parseMap(itemIndent, depth + 1));
      } else {
        pos++;
        out.push(yamlScalar(rest));
      }
    }
    return out;
  }

  function parseMap(indent: number, depth: number): Obj {
    const out: Obj = {};
    while (pos < lines.length && lines[pos].indent === indent &&
           !lines[pos].text.startsWith("- ")) {
      count();
      const line = lines[pos].text;
      const m = /^("(?:[^"\\]|\\.)*"|'[^']*'|[^:]+):(?:\s+(.*))?$/.exec(line);
      if (!m) throw new Error("yaml-syntax");
      let key = m[1].trim();
      if (key.startsWith('"')) { try { key = JSON.parse(key) as string; } catch { /* keep */ } }
      else if (key.startsWith("'")) key = key.slice(1, -1);
      const value = (m[2] ?? "").trim();
      pos++;
      if (value === "|" || value === ">" || value === "|-" || value === ">-") {
        const parts: string[] = [];
        while (pos < lines.length && lines[pos].indent > indent) {
          parts.push(lines[pos].text); pos++;
        }
        out[key] = parts.join(value.startsWith(">") ? " " : "\n");
      } else if (value === "") {
        out[key] = pos < lines.length && lines[pos].indent > indent
          ? parseBlock(lines[pos].indent, depth + 1) : null;
      } else {
        // Anchor definition "&name value" — keep value, drop anchor.
        out[key] = yamlScalar(value.replace(/^&[A-Za-z0-9_-]+\s+/, ""));
      }
    }
    return out;
  }

  const result = parseBlock(lines[0].indent, 0);
  return result;
}

/* ================= OpenAPI inventory ================= */

export interface ApiParameter {
  name: string; where: string; required: boolean; type: string;
}
export interface ApiEndpoint {
  method: string; path: string; operationId: string; summary: string;
  tags: string[]; parameters: ApiParameter[];
  requestFields: string[]; responseCodes: string[];
  responseFields: string[]; security: string[] | null; deprecated: boolean;
}
export interface ApiInventory {
  title: string; version: string; specVersion: string;
  servers: string[]; endpoints: ApiEndpoint[];
  schemes: Record<string, Obj>;
  docCoverage: { operations: number; documented: number; percent: number };
  methodCounts: Record<string, number>;
  tagCounts: Record<string, number>;
  raw: Obj;
}

function resolveRef(root: Obj, node: unknown, depth = 0): unknown {
  if (depth > 10 || !isObj(node)) return node;
  const ref = str(node.$ref);
  if (ref.startsWith("#/")) {
    let cur: unknown = root;
    for (const part of ref.slice(2).split("/")) {
      const key = part.replace(/~1/g, "/").replace(/~0/g, "~");
      cur = isObj(cur) ? cur[key] : undefined;
      if (cur === undefined) return node;
    }
    return resolveRef(root, cur, depth + 1);
  }
  return node;
}

function schemaFields(root: Obj, schema: unknown, depth = 0, prefix = ""): string[] {
  if (depth > 6) return [];
  const s = resolveRef(root, schema);
  if (!isObj(s)) return [];
  const fields: string[] = [];
  const props = isObj(s.properties) ? s.properties : {};
  for (const [name, sub] of Object.entries(props)) {
    fields.push(prefix + name);
    fields.push(...schemaFields(root, sub, depth + 1, `${prefix}${name}.`));
  }
  if (isObj(s.items)) fields.push(...schemaFields(root, s.items, depth + 1, prefix));
  for (const key of ["allOf", "anyOf", "oneOf"]) {
    if (Array.isArray(s[key])) {
      for (const sub of s[key] as unknown[]) {
        fields.push(...schemaFields(root, sub, depth + 1, prefix));
      }
    }
  }
  return fields;
}

function paramType(root: Obj, param: Obj): string {
  const schema = resolveRef(root, param.schema);
  if (isObj(schema) && str(schema.type)) return str(schema.type);
  return str(param.type) || "unknown";
}

export function parseApiSpec(text: string): ApiInventory {
  if (!text.trim()) throw new Error("empty");
  if (text.length > API_MAX_SPEC_BYTES) throw new Error("too-large");
  let doc: unknown;
  const trimmed = text.trimStart();
  if (trimmed.startsWith("{")) {
    try { doc = JSON.parse(text) as unknown; } catch { throw new Error("spec-invalid-json"); }
  } else {
    doc = parseYamlSubset(text);
  }
  if (!isObj(doc)) throw new Error("spec-invalid");
  const specVersion = str(doc.openapi) || str(doc.swagger);
  if (!/^(3\.\d|2\.0)/.test(specVersion)) throw new Error("spec-not-openapi");
  const isV2 = specVersion.startsWith("2.");
  const info = isObj(doc.info) ? doc.info : {};
  const paths = isObj(doc.paths) ? doc.paths : {};
  const components = isObj(doc.components) ? doc.components : {};
  const schemesRaw = isV2
    ? (isObj(doc.securityDefinitions) ? doc.securityDefinitions : {})
    : (isObj(components.securitySchemes) ? components.securitySchemes : {});
  const schemes: Record<string, Obj> = {};
  for (const [name, scheme] of Object.entries(schemesRaw)) {
    const resolved = resolveRef(doc, scheme);
    if (isObj(resolved)) schemes[name] = resolved;
  }
  const globalSecurity = Array.isArray(doc.security)
    ? (doc.security as unknown[]).flatMap((s) => isObj(s) ? Object.keys(s) : [])
    : null;

  const servers: string[] = [];
  if (Array.isArray(doc.servers)) {
    for (const s of doc.servers as unknown[]) if (isObj(s) && str(s.url)) servers.push(str(s.url));
  }
  if (isV2 && str(doc.host)) {
    const scheme = Array.isArray(doc.schemes) && doc.schemes.length ? str(doc.schemes[0]) : "https";
    servers.push(`${scheme}://${str(doc.host)}${str(doc.basePath)}`);
  }

  const endpoints: ApiEndpoint[] = [];
  const methodCounts: Record<string, number> = {};
  const tagCounts: Record<string, number> = {};
  let documented = 0;

  for (const [path, pathItemRaw] of Object.entries(paths)) {
    const pathItem = resolveRef(doc, pathItemRaw);
    if (!isObj(pathItem)) continue;
    const pathParams = Array.isArray(pathItem.parameters) ? pathItem.parameters : [];
    for (const method of METHODS) {
      const opRaw = pathItem[method];
      if (!isObj(opRaw)) continue;
      const op = opRaw;
      const params: ApiParameter[] = [];
      const allParams = [...pathParams, ...(Array.isArray(op.parameters) ? op.parameters : [])];
      for (const pRaw of allParams) {
        const p = resolveRef(doc, pRaw);
        if (!isObj(p) || !str(p.name)) continue;
        params.push({
          name: str(p.name), where: str(p.in) || "query",
          required: p.required === true, type: paramType(doc, p),
        });
      }
      let requestFields: string[] = [];
      const requestBody = resolveRef(doc, op.requestBody);
      if (isObj(requestBody) && isObj(requestBody.content)) {
        for (const media of Object.values(requestBody.content)) {
          if (isObj(media)) requestFields.push(...schemaFields(doc, media.schema));
        }
      }
      for (const pRaw of allParams) {
        const p = resolveRef(doc, pRaw);
        if (isObj(p) && str(p.in) === "body") requestFields.push(...schemaFields(doc, p.schema));
      }
      const responses = isObj(op.responses) ? op.responses : {};
      const responseCodes = Object.keys(responses);
      const responseFields: string[] = [];
      for (const respRaw of Object.values(responses)) {
        const resp = resolveRef(doc, respRaw);
        if (!isObj(resp)) continue;
        if (isObj(resp.content)) {
          for (const media of Object.values(resp.content)) {
            if (isObj(media)) responseFields.push(...schemaFields(doc, media.schema));
          }
        }
        if (resp.schema) responseFields.push(...schemaFields(doc, resp.schema));
      }
      const security = Array.isArray(op.security)
        ? (op.security as unknown[]).flatMap((s) => isObj(s) ? Object.keys(s) : [])
        : globalSecurity;
      const tags = Array.isArray(op.tags) ? op.tags.map(str).filter(Boolean) : [];
      const summary = str(op.summary) || str(op.description);
      if (summary) documented++;
      methodCounts[method.toUpperCase()] = (methodCounts[method.toUpperCase()] ?? 0) + 1;
      for (const tag of tags) tagCounts[tag] = (tagCounts[tag] ?? 0) + 1;
      endpoints.push({
        method: method.toUpperCase(), path,
        operationId: str(op.operationId), summary, tags,
        parameters: params, requestFields: [...new Set(requestFields)],
        responseCodes, responseFields: [...new Set(responseFields)],
        security, deprecated: op.deprecated === true,
      });
    }
  }
  endpoints.sort((a, b) => a.path.localeCompare(b.path) || a.method.localeCompare(b.method));
  return {
    title: str(info.title) || "Untitled API", version: str(info.version),
    specVersion, servers, endpoints, schemes,
    docCoverage: {
      operations: endpoints.length, documented,
      percent: endpoints.length ? Math.round((documented / endpoints.length) * 100) : 100,
    },
    methodCounts, tagCounts, raw: doc,
  };
}

export interface SpecDiff {
  added: string[]; removed: string[];
  changed: Array<{ endpoint: string; changes: string[] }>;
}

export function diffSpecs(before: ApiInventory, after: ApiInventory): SpecDiff {
  const key = (e: ApiEndpoint) => `${e.method} ${e.path}`;
  const aMap = new Map(before.endpoints.map((e) => [key(e), e]));
  const bMap = new Map(after.endpoints.map((e) => [key(e), e]));
  const added = [...bMap.keys()].filter((k) => !aMap.has(k)).sort();
  const removed = [...aMap.keys()].filter((k) => !bMap.has(k)).sort();
  const changed: SpecDiff["changed"] = [];
  for (const [k, a] of aMap) {
    const b = bMap.get(k);
    if (!b) continue;
    const changes: string[] = [];
    const secA = (a.security ?? []).join(","), secB = (b.security ?? []).join(",");
    if (secA !== secB) changes.push(`auth: ${secA || "none"} -> ${secB || "none"}`);
    const pA = a.parameters.map((p) => `${p.where}:${p.name}`).sort().join(",");
    const pB = b.parameters.map((p) => `${p.where}:${p.name}`).sort().join(",");
    if (pA !== pB) changes.push("parameters changed");
    const rA = a.responseCodes.sort().join(","), rB = b.responseCodes.sort().join(",");
    if (rA !== rB) changes.push(`responses: ${rA} -> ${rB}`);
    if (changes.length) changed.push({ endpoint: k, changes });
  }
  return { added, removed, changed };
}

/* ================= API security analysis (passive) ================= */

export type Verification = "CONFIRMED" | "POTENTIAL";

interface ApiSpec extends FindingSpec { verification: Verification; cwe: string }

const SENSITIVE_FIELD =
  /(pass(word|wd)?|secret|token|api[_-]?key|private[_-]?key|ssn|social|nid|national[_-]?id|passport|credit[_-]?card|card[_-]?number|cvv|pin\b|otp|salary|bank[_-]?account)/i;
const ID_PARAM = /(^|[_-])(id|uuid|guid)([_-]|$)|Id$|^(user|account|customer|order|invoice|document|file)/i;
const SENSITIVE_PATH = /(admin|account|user|profile|payment|billing|order|private|internal|settings|wallet)/i;

function walkStrings(node: unknown, path: string, out: Array<{ path: string; value: string }>, depth = 0): void {
  if (depth > 12 || out.length > 5000) return;
  if (typeof node === "string") { out.push({ path, value: node }); return; }
  if (Array.isArray(node)) node.forEach((v, i) => walkStrings(v, `${path}[${i}]`, out, depth + 1));
  else if (isObj(node)) {
    for (const [k, v] of Object.entries(node)) walkStrings(v, path ? `${path}.${k}` : k, out, depth + 1);
  }
}

const SECRET_PATTERNS: Array<{ re: RegExp; label: string }> = [
  { re: /\bAKIA[0-9A-Z]{16}\b/, label: "AWS access key" },
  { re: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/, label: "GitHub token" },
  { re: /\bsk-[A-Za-z0-9]{20,}\b/, label: "API secret key" },
  { re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/, label: "private key" },
  { re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b/, label: "JWT" },
];

export function analyzeApiSpec(inv: ApiInventory): AnalysisResult {
  const specs: ApiSpec[] = [];
  const add = (s: ApiSpec) => specs.push(s);
  const hasRateSignal = inv.endpoints.some((e) => e.responseCodes.includes("429"));
  let anyErrorResponse = false;

  for (const server of inv.servers) {
    if (/^http:\/\//i.test(server) && !/^http:\/\/(localhost|127\.0\.0\.1|\[::1\])/i.test(server)) {
      add({
        id: "API-007", category: "api-security", severity: "HIGH", confidence: 95,
        verification: "CONFIRMED", cwe: "CWE-319",
        evidence: `server: ${server}`,
        explanation: LT("API server URL http:// — তথ্য ও token অনিরাপদ সংযোগে যাবে।", "The API server URL uses http:// — data and tokens travel unencrypted."),
        remediation: LT("সব server URL https:// করুন।", "Use https:// for every server URL."),
        referenceValue: server,
      });
    }
  }

  for (const ep of inv.endpoints) {
    const where = `${ep.method} ${ep.path}`;
    const authed = (ep.security?.length ?? 0) > 0;
    const mutating = ["POST", "PUT", "PATCH", "DELETE"].includes(ep.method);
    if (ep.responseCodes.some((c) => /^4/.test(c))) anyErrorResponse = true;

    if (mutating && !authed) {
      add({
        id: "API-001", category: "api-security", severity: "HIGH", confidence: 90,
        verification: "CONFIRMED", cwe: "CWE-862",
        evidence: `${where}: no security requirement in spec`,
        explanation: LT("তথ্য বদলানো endpoint-এ spec-এ কোনো authentication নেই — যে কেউ ডাকতে পারতে পারে।", "A data-changing endpoint declares no authentication in the spec — anyone may be able to call it."),
        remediation: LT("Endpoint-এ security scheme বাধ্যতামূলক করুন এবং server-এ যাচাই করুন।", "Require a security scheme on the endpoint and enforce it server-side."),
        referenceValue: where,
      });
    }
    if (SENSITIVE_PATH.test(ep.path) && !authed && !mutating) {
      add({
        id: "API-002", category: "api-security", severity: "MEDIUM", confidence: 70,
        verification: "POTENTIAL", cwe: "CWE-862",
        evidence: `${where}: sensitive-looking path, no security requirement`,
        explanation: LT("সংবেদনশীল মনে হওয়া endpoint-এ authentication ঘোষণা নেই — নিজে যাচাই করুন সত্যিই public কিনা।", "A sensitive-looking endpoint declares no authentication — verify manually whether it is truly public."),
        remediation: LT("Public না হলে authentication যোগ করুন।", "Add authentication unless it is intentionally public."),
        referenceValue: where,
      });
    }
    if (/admin/i.test(ep.path) && !authed) {
      add({
        id: "API-024", category: "api-security", severity: "CRITICAL", confidence: 90,
        verification: "CONFIRMED", cwe: "CWE-862",
        evidence: `${where}: admin path without security requirement`,
        explanation: LT("Admin endpoint-এ authentication নেই — এটি সবচেয়ে বিপজ্জনক configuration ভুলগুলোর একটি।", "An admin endpoint has no authentication — among the most dangerous configuration mistakes."),
        remediation: LT("শক্তিশালী authentication ও role যাচাই বাধ্যতামূলক করুন।", "Require strong authentication and role checks."),
        referenceValue: where,
      });
    }
    const idParams = ep.parameters.filter((p) => p.where === "path" && ID_PARAM.test(p.name));
    if (idParams.length && (!authed || !ep.responseCodes.includes("403"))) {
      add({
        id: "API-003", category: "api-security", severity: authed ? "MEDIUM" : "HIGH",
        confidence: 65, verification: "POTENTIAL", cwe: "CWE-639",
        evidence: `${where}: object id parameter(s) ${idParams.map((p) => p.name).join(", ")}` +
          (authed ? ", no 403 response documented" : ", no authentication"),
        explanation: LT("Object ID দিয়ে তথ্য আনা হয় — অন্যের ID বসালে তার তথ্য আসে কিনা (BOLA/IDOR) নিজে যাচাই করতে হবে; spec থেকে প্রমাণ হয় না।", "Data is fetched by object ID — whether another user's ID returns their data (BOLA/IDOR) needs manual verification; the spec alone does not prove it."),
        remediation: LT("প্রতিটি object-এ মালিকানা যাচাই করুন; অনুমতি না থাকলে 403/404 দিন।", "Check object ownership on every request; return 403/404 when not allowed."),
        referenceValue: where,
      });
    }
    const exposed = ep.responseFields.filter((f) => SENSITIVE_FIELD.test(f.split(".").pop() ?? f));
    if (exposed.length) {
      add({
        id: "API-004", category: "api-security", severity: "HIGH", confidence: 85,
        verification: "CONFIRMED", cwe: "CWE-359",
        evidence: `${where}: response schema fields ${exposed.slice(0, 6).join(", ")}`,
        explanation: LT("Response-এ সংবেদনশীল field ঘোষণা করা আছে — প্রয়োজনের বেশি তথ্য ফাঁস হতে পারে।", "The response schema declares sensitive fields — more data than needed may be exposed."),
        remediation: LT("Response থেকে সংবেদনশীল field সরান; শুধু দরকারি field পাঠান।", "Remove sensitive fields from responses; send only what clients need."),
        referenceValue: where,
      });
    }
    if (ep.method === "TRACE" || ep.method === "CONNECT") {
      add({
        id: "API-006", category: "api-security", severity: "HIGH", confidence: 95,
        verification: "CONFIRMED", cwe: "CWE-16",
        evidence: `${where}: unsafe method declared`,
        explanation: LT("TRACE/CONNECT method চালু আছে — header ফাঁস ও proxy অপব্যবহারের ঝুঁকি।", "TRACE/CONNECT is enabled — header disclosure and proxy abuse risk."),
        remediation: LT("Methodটি server-এ বন্ধ করুন।", "Disable the method on the server."),
        referenceValue: where,
      });
    }
    const querySecrets = ep.parameters.filter(
      (p) => p.where === "query" && SENSITIVE_FIELD.test(p.name));
    if (querySecrets.length) {
      add({
        id: "API-021", category: "api-security", severity: "HIGH", confidence: 90,
        verification: "CONFIRMED", cwe: "CWE-598",
        evidence: `${where}: secret in query parameter ${querySecrets.map((p) => p.name).join(", ")}`,
        explanation: LT("গোপন তথ্য URL query-তে যায় — log, history ও referrer-এ থেকে যায়।", "Secrets travel in the URL query — they persist in logs, history and referrers."),
        remediation: LT("Secret header-এ পাঠান, URL-এ নয়।", "Send secrets in headers, never in the URL."),
        referenceValue: where,
      });
    }
    const errorFields = ep.responseFields.filter(
      (f) => /(stack|trace|exception|debug|sql|query)/i.test(f.split(".").pop() ?? f));
    if (errorFields.length && ep.responseCodes.some((c) => /^[45]/.test(c))) {
      add({
        id: "API-012", category: "api-security", severity: "MEDIUM", confidence: 75,
        verification: "POTENTIAL", cwe: "CWE-209",
        evidence: `${where}: error/debug fields ${errorFields.slice(0, 4).join(", ")}`,
        explanation: LT("Error response-এ stack/debug জাতীয় field আছে — ভিতরের তথ্য ফাঁস হতে পারে, আসল response যাচাই করুন।", "Error responses declare stack/debug fields — internals may leak; verify a real response."),
        remediation: LT("Error-এ শুধু সাধারণ বার্তা ও code দিন, বিস্তারিত log-এ রাখুন।", "Return a generic message and code; keep details in server logs."),
        referenceValue: where,
      });
    }
    if (ep.method === "GET" && ep.responseFields.length > 0 &&
        !ep.parameters.some((p) => /^(limit|offset|page|page_size|per_page|cursor)$/i.test(p.name)) &&
        /\/(list|all|search|items|users|orders|products)\b/i.test(ep.path)) {
      add({
        id: "API-022", category: "api-security", severity: "LOW", confidence: 60,
        verification: "POTENTIAL", cwe: "CWE-770",
        evidence: `${where}: list-like endpoint without pagination parameters`,
        explanation: LT("তালিকা endpoint-এ pagination নেই — একবারে সব তথ্য টেনে server চাপে ফেলা যেতে পারে।", "A list endpoint has no pagination — one request may pull everything and strain the server."),
        remediation: LT("limit/cursor pagination ও সর্বোচ্চ সীমা যোগ করুন।", "Add limit/cursor pagination with a maximum page size."),
        referenceValue: where,
      });
    }
    if (ep.deprecated) {
      add({
        id: "API-023", category: "api-security", severity: "INFO", confidence: 95,
        verification: "CONFIRMED", cwe: "CWE-1104",
        evidence: `${where}: deprecated`,
        explanation: LT("Endpoint deprecated ঘোষণা করা — পুরনো endpoint প্রায়ই নজরদারির বাইরে থাকে।", "The endpoint is marked deprecated — old endpoints often escape monitoring."),
        remediation: LT("ব্যবহার শেষ হলে endpoint সরিয়ে ফেলুন।", "Remove the endpoint once clients migrate."),
        referenceValue: where,
      });
    }
  }

  /* Schema-level input validation (aggregated, honest counts). */
  let unboundedStrings = 0;
  let unboundedArrays = 0;
  const visitSchema = (node: unknown, depth: number): void => {
    if (depth > 12 || !isObj(node)) return;
    const s = resolveRef(inv.raw, node);
    if (!isObj(s)) return;
    if (str(s.type) === "string" && s.maxLength === undefined &&
        !str(s.format) && !str(s.pattern) && !Array.isArray(s.enum)) unboundedStrings++;
    if (str(s.type) === "array" && s.maxItems === undefined) unboundedArrays++;
    for (const v of Object.values(s)) {
      if (isObj(v)) visitSchema(v, depth + 1);
      else if (Array.isArray(v)) v.forEach((x) => visitSchema(x, depth + 1));
    }
  };
  visitSchema(isObj(inv.raw.paths) ? inv.raw.paths : {}, 0);
  visitSchema(isObj(inv.raw.components) ? inv.raw.components : {}, 0);
  if (unboundedStrings > 0) {
    add({
      id: "API-010", category: "api-security", severity: "LOW", confidence: 70,
      verification: "POTENTIAL", cwe: "CWE-20",
      evidence: `${unboundedStrings} string schema(s) without maxLength/format/pattern`,
      explanation: LT("অনেক string input-এ দৈর্ঘ্যের সীমা নেই — বড় payload দিয়ে চাপ সৃষ্টি হতে পারে, server যাচাই দেখুন।", "Many string inputs have no length bound — oversized payloads may strain the server; check server-side validation."),
      remediation: LT("প্রতিটি string-এ maxLength ও format/pattern দিন।", "Set maxLength and format/pattern on every string input."),
      referenceValue: inv.title,
    });
  }
  if (unboundedArrays > 0) {
    add({
      id: "API-011", category: "api-security", severity: "LOW", confidence: 70,
      verification: "POTENTIAL", cwe: "CWE-770",
      evidence: `${unboundedArrays} array schema(s) without maxItems`,
      explanation: LT("Array input-এ সর্বোচ্চ সংখ্যা নেই — বিশাল তালিকা পাঠিয়ে resource শেষ করা যেতে পারে।", "Array inputs have no maximum size — huge lists may exhaust resources."),
      remediation: LT("maxItems সীমা দিন।", "Set a maxItems limit."),
      referenceValue: inv.title,
    });
  }

  if (!hasRateSignal && inv.endpoints.length) {
    add({
      id: "API-005", category: "api-security", severity: "LOW", confidence: 60,
      verification: "POTENTIAL", cwe: "CWE-770",
      evidence: "no 429 response documented on any endpoint",
      explanation: LT("কোনো endpoint-এ rate limit (429) ঘোষণা নেই — থাকলেও spec-এ লেখা নেই, নিজে যাচাই করুন।", "No endpoint documents rate limiting (429) — it may exist undocumented; verify manually."),
      remediation: LT("Rate limit চালু করে 429 response ও header নথিভুক্ত করুন।", "Enable rate limiting and document the 429 response and headers."),
      referenceValue: inv.title,
    });
  }
  if (!anyErrorResponse && inv.endpoints.length) {
    add({
      id: "API-013", category: "api-security", severity: "LOW", confidence: 80,
      verification: "POTENTIAL", cwe: "CWE-1059",
      evidence: "no 4xx response documented",
      explanation: LT("কোনো error response নথিভুক্ত নেই — client-রা ভুল আচরণ করতে পারে, error আকার অজানা।", "No error responses are documented — clients cannot handle failures predictably."),
      remediation: LT("400/401/403/404/429 response নথিভুক্ত করুন।", "Document 400/401/403/404/429 responses."),
      referenceValue: inv.title,
    });
  }
  if (inv.docCoverage.operations > 0 && inv.docCoverage.percent < 50) {
    add({
      id: "API-026", category: "api-security", severity: "LOW", confidence: 90,
      verification: "CONFIRMED", cwe: "CWE-1059",
      evidence: `documentation coverage ${inv.docCoverage.documented}/${inv.docCoverage.operations} (${inv.docCoverage.percent}%)`,
      explanation: LT("অর্ধেকের বেশি endpoint-এর বিবরণ নেই — অনথিভুক্ত endpoint নিরাপত্তা পর্যালোচনা এড়িয়ে যায়।", "Most endpoints lack descriptions — undocumented endpoints escape security review."),
      remediation: LT("প্রতিটি operation-এ summary ও auth বিবরণ লিখুন।", "Write a summary and auth description for every operation."),
      referenceValue: inv.title,
    });
  }

  /* Security schemes: apiKey-in-query, OAuth flows, JWT hints, cookies. */
  for (const [name, scheme] of Object.entries(inv.schemes)) {
    const type = str(scheme.type).toLowerCase();
    if (type === "apikey" && str(scheme.in) === "query") {
      add({
        id: "API-008", category: "api-security", severity: "MEDIUM", confidence: 95,
        verification: "CONFIRMED", cwe: "CWE-598",
        evidence: `scheme ${name}: apiKey in query (${str(scheme.name)})`,
        explanation: LT("API key URL query-তে পাঠানো হয় — log ও history-তে থেকে যায়।", "The API key is sent in the URL query — it persists in logs and history."),
        remediation: LT("API key header-এ নিন।", "Move the API key to a header."),
        referenceValue: name,
      });
    }
    if (type === "apikey" && str(scheme.in) === "cookie") {
      add({
        id: "API-020", category: "api-security", severity: "MEDIUM", confidence: 65,
        verification: "POTENTIAL", cwe: "CWE-614",
        evidence: `scheme ${name}: cookie authentication`,
        explanation: LT("Cookie দিয়ে authentication — Secure/HttpOnly/SameSite flag ও CSRF সুরক্ষা আসল response-এ যাচাই করুন (HDR-011 দেখুন)।", "Cookie authentication — verify Secure/HttpOnly/SameSite flags and CSRF protection on a real response (see HDR-011)."),
        remediation: LT("Secure; HttpOnly; SameSite flag ও CSRF token ব্যবহার করুন।", "Use Secure; HttpOnly; SameSite flags and a CSRF token."),
        referenceValue: name,
      });
    }
    if (type === "http" && str(scheme.scheme).toLowerCase() === "basic") {
      add({
        id: "API-014", category: "api-security", severity: "MEDIUM", confidence: 90,
        verification: "CONFIRMED", cwe: "CWE-798",
        evidence: `scheme ${name}: HTTP Basic authentication`,
        explanation: LT("HTTP Basic auth — password প্রতিবার পাঠানো হয়, brute force ও ফাঁসের ঝুঁকি বেশি।", "HTTP Basic auth — the password is sent on every request, raising brute-force and leak risk."),
        remediation: LT("Token-ভিত্তিক auth (OAuth2/JWT) ব্যবহার করুন।", "Use token-based auth (OAuth2/JWT)."),
        referenceValue: name,
      });
    }
    const flows = isObj(scheme.flows) ? scheme.flows : {};
    const flowObjs: Array<[string, Obj]> = Object.entries(flows)
      .filter(([, v]) => isObj(v)) as Array<[string, Obj]>;
    if (str(scheme.flow) === "implicit" || isObj(flows.implicit)) {
      add({
        id: "API-015", category: "api-security", severity: "MEDIUM", confidence: 90,
        verification: "CONFIRMED", cwe: "CWE-359",
        evidence: `scheme ${name}: OAuth implicit flow`,
        explanation: LT("OAuth implicit flow — token URL fragment-এ ফাঁস হতে পারে, আধুনিক নির্দেশিকা এটি বারণ করে।", "OAuth implicit flow — tokens can leak via URL fragments; current guidance forbids it."),
        remediation: LT("Authorization Code + PKCE ব্যবহার করুন।", "Use Authorization Code with PKCE."),
        referenceValue: name,
      });
    }
    if (str(scheme.flow) === "password" || isObj(flows.password)) {
      add({
        id: "API-018", category: "api-security", severity: "MEDIUM", confidence: 90,
        verification: "CONFIRMED", cwe: "CWE-798",
        evidence: `scheme ${name}: OAuth password flow`,
        explanation: LT("OAuth password flow — client সরাসরি password নেয়, ফাঁসের ঝুঁকি বেশি।", "OAuth password flow — the client handles raw passwords, raising leak risk."),
        remediation: LT("Authorization Code + PKCE ব্যবহার করুন।", "Use Authorization Code with PKCE."),
        referenceValue: name,
      });
    }
    for (const [flowName, flow] of flowObjs) {
      for (const field of ["authorizationUrl", "tokenUrl", "refreshUrl"]) {
        const url = str(flow[field]);
        if (/^http:\/\//i.test(url) && !/^http:\/\/(localhost|127\.)/i.test(url)) {
          add({
            id: "API-016", category: "api-security", severity: "HIGH", confidence: 95,
            verification: "CONFIRMED", cwe: "CWE-319",
            evidence: `scheme ${name} ${flowName}.${field}: ${url}`,
            explanation: LT("OAuth URL http:// — token ও code অনিরাপদ পথে যাবে।", "An OAuth URL uses http:// — tokens and codes travel insecurely."),
            remediation: LT("সব OAuth URL https:// করুন।", "Use https:// for every OAuth URL."),
            referenceValue: name,
          });
        }
      }
    }
    if (isObj(flows.authorizationCode) &&
        !/pkce|code_challenge/i.test(JSON.stringify(scheme))) {
      add({
        id: "API-017", category: "api-security", severity: "LOW", confidence: 55,
        verification: "POTENTIAL", cwe: "CWE-352",
        evidence: `scheme ${name}: authorizationCode flow, no PKCE mention in spec`,
        explanation: LT("Spec-এ PKCE-র উল্লেখ নেই — server আসলে PKCE বাধ্য করে কিনা যাচাই করুন; spec থেকে প্রমাণ হয় না।", "The spec never mentions PKCE — verify whether the server enforces it; the spec alone does not prove absence."),
        remediation: LT("সব client-এর জন্য PKCE (S256) বাধ্যতামূলক করুন।", "Require PKCE (S256) for all clients."),
        referenceValue: name,
      });
    }
  }

  /* Secrets anywhere in the spec (examples/defaults) — redacted. */
  const strings: Array<{ path: string; value: string }> = [];
  walkStrings(inv.raw, "", strings);
  const seenSecret = new Set<string>();
  for (const { path, value } of strings) {
    for (const { re, label } of SECRET_PATTERNS) {
      if (re.test(value) && !seenSecret.has(label + path)) {
        seenSecret.add(label + path);
        add({
          id: "API-009", category: "api-security", severity: "CRITICAL", confidence: 90,
          verification: "CONFIRMED", cwe: "CWE-798",
          evidence: `${label} found at ${path}: [redacted]`,
          explanation: LT("Spec-এর ভিতরে আসল মনে হওয়া secret আছে — spec যার হাতে যাবে, secretও যাবে।", "A real-looking secret is embedded in the spec — whoever gets the spec gets the secret."),
          remediation: LT("Secret সরিয়ে rotate করুন; উদাহরণে ভুয়া মান ব্যবহার করুন।", "Remove and rotate the secret; use fake values in examples."),
          referenceValue: path,
        });
      }
    }
  }

  /* CORS declared inside the spec: reuse HDR wording via link. */
  const specText = JSON.stringify(inv.raw);
  if (/access-control-allow-origin/i.test(specText) &&
      /"\*"/.test(specText) && /allow-credentials/i.test(specText)) {
    add({
      id: "API-019", category: "cors", severity: "HIGH", confidence: 70,
      verification: "POTENTIAL", cwe: "CWE-942",
      evidence: "spec mentions wildcard CORS origin with credentials (see HDR-015)",
      explanation: LT("Spec-এ wildcard CORS + credentials-এর ইঙ্গিত — আসল response header যাচাই করুন (HDR-015)।", "The spec hints at wildcard CORS with credentials — verify real response headers (HDR-015)."),
      remediation: LT("নির্দিষ্ট trusted origin তালিকা ব্যবহার করুন।", "Use an explicit trusted-origin list."),
      referenceValue: inv.title,
    });
  }

  const result = makeResult("web-api-security",
    { kind: "api", value: inv.title }, specs, {
      title: inv.title, version: inv.version, specVersion: inv.specVersion,
      endpoints: String(inv.endpoints.length),
      methods: Object.entries(inv.methodCounts).map(([m, n]) => `${m}:${n}`).join(" "),
      tags: Object.entries(inv.tagCounts).map(([t, n]) => `${t}:${n}`).join(" "),
      servers: inv.servers.join(", ") || "none declared",
      docCoverage: `${inv.docCoverage.documented}/${inv.docCoverage.operations} (${inv.docCoverage.percent}%)`,
      confirmed: String(specs.filter((s) => s.verification === "CONFIRMED").length),
      potential: String(specs.filter((s) => s.verification === "POTENTIAL").length),
    });
  result.findings.forEach((f, i) => {
    f.verification = specs[i].verification;
    f.cwe = specs[i].cwe;
  });
  return result;
}

/* ================= JWT analyzer ================= */

function b64urlDecode(part: string): string {
  const b64 = part.replace(/-/g, "+").replace(/_/g, "/")
    .padEnd(Math.ceil(part.length / 4) * 4, "=");
  const binary = atob(b64);
  const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
  return new TextDecoder().decode(bytes);
}

export interface JwtInfo {
  header: Obj; payload: Obj; signaturePresent: boolean; parts: number;
}

export function decodeJwt(token: string): JwtInfo {
  const parts = token.trim().split(".");
  if (parts.length < 2 || parts.length > 3) throw new Error("jwt-invalid");
  let header: unknown, payload: unknown;
  try {
    header = JSON.parse(b64urlDecode(parts[0])) as unknown;
    payload = JSON.parse(b64urlDecode(parts[1])) as unknown;
  } catch { throw new Error("jwt-invalid"); }
  if (!isObj(header) || !isObj(payload)) throw new Error("jwt-invalid");
  return {
    header, payload, parts: parts.length,
    signaturePresent: parts.length === 3 && parts[2].length > 0,
  };
}

export function analyzeJwt(token: string, nowSeconds = Math.floor(Date.now() / 1000)): AnalysisResult {
  if (!token.trim()) throw new Error("empty");
  if (token.length > 64 * 1024) throw new Error("too-large");
  const info = decodeJwt(token);
  const specs: ApiSpec[] = [];
  const add = (s: ApiSpec) => specs.push(s);
  const alg = str(info.header.alg);
  const base = { category: "api-auth", referenceValue: "jwt (value hidden)" };

  if (!alg || /^none$/i.test(alg)) {
    add({ ...base, id: "JWT-001", severity: "CRITICAL", confidence: 95,
      verification: "CONFIRMED", cwe: "CWE-347",
      evidence: `alg: ${alg || "(missing)"}`,
      explanation: LT("JWT-তে alg=none বা alg নেই — signature ছাড়াই token গ্রহণের ঝুঁকি।", "The JWT uses alg=none or has no alg — tokens may be accepted without a signature."),
      remediation: LT("Server-এ নির্দিষ্ট শক্তিশালী alg (RS256/ES256) বাধ্যতামূলক করুন।", "Pin a strong alg (RS256/ES256) on the server.") });
  } else if (!/^(HS256|HS384|HS512|RS256|RS384|RS512|ES256|ES384|ES512|PS256|PS384|PS512|EdDSA)$/.test(alg)) {
    add({ ...base, id: "JWT-002", severity: "MEDIUM", confidence: 85,
      verification: "CONFIRMED", cwe: "CWE-327",
      evidence: `alg: ${alg}`,
      explanation: LT("অপরিচিত/দুর্বল JWT alg — যাচাই library ভুল করতে পারে।", "Unusual or weak JWT alg — verification libraries may mishandle it."),
      remediation: LT("RS256/ES256 জাতীয় প্রমিত alg ব্যবহার করুন।", "Use a standard alg such as RS256/ES256.") });
  }
  if (!info.signaturePresent) {
    add({ ...base, id: "JWT-008", severity: "HIGH", confidence: 95,
      verification: "CONFIRMED", cwe: "CWE-347",
      evidence: "signature part missing or empty",
      explanation: LT("Token-এ signature নেই — যে কেউ এমন token বানাতে পারে।", "The token has no signature — anyone can forge one like it."),
      remediation: LT("Signature ছাড়া token কখনো গ্রহণ করবেন না।", "Never accept unsigned tokens.") });
  }
  const exp = typeof info.payload.exp === "number" ? info.payload.exp : undefined;
  if (exp === undefined) {
    add({ ...base, id: "JWT-003", severity: "HIGH", confidence: 95,
      verification: "CONFIRMED", cwe: "CWE-613",
      evidence: "no exp claim",
      explanation: LT("Token-এর মেয়াদ শেষ হয় না (exp নেই) — ফাঁস হলে চিরদিন কাজ করবে।", "The token never expires (no exp) — a leak works forever."),
      remediation: LT("ছোট মেয়াদের exp দিন (মিনিট থেকে ঘণ্টা)।", "Set a short exp (minutes to hours).") });
  } else if (exp < nowSeconds) {
    add({ ...base, id: "JWT-004", severity: "MEDIUM", confidence: 95,
      verification: "CONFIRMED", cwe: "CWE-613",
      evidence: `exp ${new Date(exp * 1000).toISOString()} is in the past`,
      explanation: LT("Token-এর মেয়াদ শেষ — server এটি এখনো গ্রহণ করলে সেটি ত্রুটি।", "The token is expired — if the server still accepts it, that is a flaw."),
      remediation: LT("Server-এ exp যাচাই নিশ্চিত করুন।", "Ensure the server validates exp.") });
  } else if (exp - nowSeconds > 30 * 24 * 3600) {
    add({ ...base, id: "JWT-005", severity: "LOW", confidence: 85,
      verification: "CONFIRMED", cwe: "CWE-613",
      evidence: `exp is ${Math.round((exp - nowSeconds) / 86400)} days ahead`,
      explanation: LT("Token-এর মেয়াদ ৩০ দিনের বেশি — ফাঁস হলে দীর্ঘদিন ঝুঁকি থাকে।", "The token lives over 30 days — a leak stays dangerous for long."),
      remediation: LT("Access token-এর মেয়াদ ছোট করুন, refresh token আলাদা রাখুন।", "Shorten access-token life; keep refresh tokens separate.") });
  }
  if (!str(info.payload.iss) || !info.payload.aud) {
    add({ ...base, id: "JWT-006", severity: "LOW", confidence: 85,
      verification: "CONFIRMED", cwe: "CWE-347",
      evidence: `iss: ${str(info.payload.iss) || "(missing)"}, aud: ${info.payload.aud ? "present" : "(missing)"}`,
      explanation: LT("iss/aud claim নেই — অন্য service-এর token এখানে চলতে পারে।", "Missing iss/aud claims — a token from another service may be accepted here."),
      remediation: LT("iss ও aud বসান এবং server-এ যাচাই করুন।", "Set and validate iss and aud on the server.") });
  }
  const sensitiveClaims = Object.keys(info.payload).filter((k) => SENSITIVE_FIELD.test(k));
  if (sensitiveClaims.length) {
    add({ ...base, id: "JWT-007", severity: "MEDIUM", confidence: 90,
      verification: "CONFIRMED", cwe: "CWE-359",
      evidence: `sensitive claim names: ${sensitiveClaims.join(", ")} (values hidden)`,
      explanation: LT("JWT payload সবাই পড়তে পারে — সংবেদনশীল তথ্য এতে রাখা যাবে না।", "Anyone can read a JWT payload — sensitive data must not live in it."),
      remediation: LT("সংবেদনশীল claim সরান; শুধু পরিচয় ও অধিকার রাখুন।", "Remove sensitive claims; keep only identity and rights.") });
  }
  const kid = str(info.header.kid);
  if (kid && /(\.\.|\/|\\|'|"|;)/.test(kid)) {
    add({ ...base, id: "JWT-009", severity: "HIGH", confidence: 75,
      verification: "POTENTIAL", cwe: "CWE-22",
      evidence: "kid header contains path/SQL-like characters (value hidden)",
      explanation: LT("kid header-এ path/SQL জাতীয় অক্ষর — server kid দিয়ে ফাইল/query বানালে আক্রমণ হতে পারে, যাচাই করুন।", "The kid header contains path/SQL-like characters — if the server builds paths/queries from kid, attacks may follow; verify."),
      remediation: LT("kid শুধু পরিচিত key তালিকার সঙ্গে মেলান।", "Match kid only against a known key list.") });
  }
  if (str(info.header.jku) || str(info.header.x5u)) {
    add({ ...base, id: "JWT-009", severity: "HIGH", confidence: 80,
      verification: "POTENTIAL", cwe: "CWE-347",
      evidence: "jku/x5u header present (value hidden)",
      explanation: LT("Token নিজেই key-এর URL দিচ্ছে — server সেই URL বিশ্বাস করলে আক্রমণকারী নিজের key বসাতে পারে।", "The token supplies its own key URL — if the server trusts it, an attacker can supply their key."),
      remediation: LT("jku/x5u উপেক্ষা করুন বা নির্দিষ্ট domain-এ সীমাবদ্ধ রাখুন।", "Ignore jku/x5u or restrict them to pinned domains.") });
  }
  if (!str(info.header.typ)) {
    add({ ...base, id: "JWT-010", severity: "LOW", confidence: 80,
      verification: "CONFIRMED", cwe: "CWE-347",
      evidence: "no typ header",
      explanation: LT("typ header নেই — token-এর ধরন নিয়ে বিভ্রান্তির সুযোগ থাকে।", "No typ header — token-type confusion becomes possible."),
      remediation: LT("typ: JWT বসান এবং যাচাই করুন।", "Set and validate typ: JWT.") });
  }

  const result = makeResult("web-api-jwt", { kind: "api", value: "jwt (value hidden)" }, specs, {
    alg: alg || "(missing)",
    signature: info.signaturePresent ? "present (not verified — no key supplied)" : "absent",
    claims: Object.keys(info.payload).sort().join(", "),
    expires: exp ? new Date(exp * 1000).toISOString() : "never",
    note: "signature is NOT verified without a key; token value never shown",
  });
  result.findings.forEach((f, i) => { f.verification = specs[i].verification; f.cwe = specs[i].cwe; });
  return result;
}

/** Optional local HS256 verification with a user-supplied key.
 * Runs entirely on-device via WebCrypto; the key is never stored. */
export async function verifyJwtHs256(token: string, secret: string): Promise<boolean> {
  const parts = token.trim().split(".");
  if (parts.length !== 3 || !secret) return false;
  const info = decodeJwt(token);
  if (str(info.header.alg) !== "HS256") return false;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const sigB64 = parts[2].replace(/-/g, "+").replace(/_/g, "/")
    .padEnd(Math.ceil(parts[2].length / 4) * 4, "=");
  const sig = Uint8Array.from(atob(sigB64), (c) => c.charCodeAt(0));
  return crypto.subtle.verify("HMAC", key, sig, enc.encode(`${parts[0]}.${parts[1]}`));
}

/* ================= GraphQL analyzer ================= */

export function analyzeGraphql(sdlOrQuery: string): AnalysisResult {
  const text = sdlOrQuery.trim();
  if (!text) throw new Error("empty");
  if (text.length > 512 * 1024) throw new Error("too-large");
  const specs: ApiSpec[] = [];
  const add = (s: ApiSpec) => specs.push(s);
  const isSchema = /\btype\s+(Query|Mutation|Subscription)\b/.test(text) ||
    /\bschema\s*\{/.test(text);
  const details: Record<string, string> = { kind: isSchema ? "schema (SDL)" : "query" };

  if (isSchema) {
    const typeBlocks = [...text.matchAll(/type\s+(\w+)[^{]*\{([^}]*)\}/g)];
    let fieldCount = 0;
    const sensitive: string[] = [];
    let mutations = 0;
    let listWithoutPagination = 0;
    for (const [, typeName, body] of typeBlocks) {
      const fields = [...body.matchAll(/(?:^|[\s{])(\w+)\s*(\(([^)]*)\))?\s*:/g)];
      fieldCount += fields.length;
      if (typeName === "Mutation") mutations = fields.length;
      for (const [, field, , args] of fields) {
        if (SENSITIVE_FIELD.test(field)) sensitive.push(`${typeName}.${field}`);
        if (typeName === "Query" && !/limit|first|after|offset|page/i.test(args ?? "") &&
            new RegExp(`${field}\\s*(\\([^)]*\\))?\\s*:\\s*\\[`).test(body)) {
          listWithoutPagination++;
        }
      }
    }
    details.types = String(typeBlocks.length);
    details.fields = String(fieldCount);
    details.mutations = String(mutations);
    if (sensitive.length) {
      add({ id: "GQL-001", category: "api-graphql", severity: "HIGH", confidence: 85,
        verification: "POTENTIAL", cwe: "CWE-359",
        evidence: `sensitive fields: ${sensitive.slice(0, 8).join(", ")}`,
        explanation: LT("Schema-তে সংবেদনশীল field আছে — authorization ছাড়া কেউ চাইতে পারে কিনা যাচাই করুন।", "The schema exposes sensitive fields — verify authorization prevents arbitrary access."),
        remediation: LT("Field-স্তরে authorization বসান বা field সরান।", "Add field-level authorization or remove the fields."),
        referenceValue: "graphql-schema" });
    }
    if (listWithoutPagination > 0) {
      add({ id: "GQL-002", category: "api-graphql", severity: "LOW", confidence: 70,
        verification: "POTENTIAL", cwe: "CWE-770",
        evidence: `${listWithoutPagination} list field(s) without pagination arguments`,
        explanation: LT("Pagination ছাড়া list field — এক query-তে সব তথ্য টানা যেতে পারে।", "List fields without pagination — one query may pull everything."),
        remediation: LT("first/after pagination ও সর্বোচ্চ সীমা যোগ করুন।", "Add first/after pagination with a maximum size."),
        referenceValue: "graphql-schema" });
    }
    add({ id: "GQL-003", category: "api-graphql", severity: "INFO", confidence: 90,
      verification: "POTENTIAL", cwe: "CWE-200",
      evidence: "introspection cannot be judged from SDL alone",
      explanation: LT("Production-এ GraphQL introspection বন্ধ আছে কিনা server configuration-এ যাচাই করুন — SDL থেকে বোঝা যায় না।", "Verify GraphQL introspection is disabled in production server configuration — SDL alone cannot show it."),
      remediation: LT("Production-এ introspection ও field suggestion বন্ধ করুন।", "Disable introspection and field suggestions in production."),
      referenceValue: "graphql-schema" });
    if (mutations > 20) {
      add({ id: "GQL-004", category: "api-graphql", severity: "LOW", confidence: 80,
        verification: "POTENTIAL", cwe: "CWE-862",
        evidence: `${mutations} mutations declared`,
        explanation: LT("অনেক mutation আছে — প্রতিটিতে authentication/authorization আছে কিনা পর্যালোচনা করুন।", "Many mutations exist — review authentication/authorization on each."),
        remediation: LT("প্রতিটি mutation-এ অধিকার যাচাই নিশ্চিত করুন।", "Ensure rights checks on every mutation."),
        referenceValue: "graphql-schema" });
    }
  } else {
    // Static query analysis: depth, field count, aliases. No execution.
    const noStrings = text.replace(/"(?:[^"\\]|\\.)*"/g, '""');
    let depth = 0, maxDepth = 0;
    for (const ch of noStrings) {
      if (ch === "{") { depth++; maxDepth = Math.max(maxDepth, depth); }
      else if (ch === "}") depth = Math.max(0, depth - 1);
    }
    const fieldCount = (noStrings.match(/(?:^|[\s{])(\w+)\s*(?:\(|\{|$)/gm) ?? []).length;
    const aliases = (noStrings.match(/\w+\s*:/g) ?? []).length;
    const complexity = fieldCount + maxDepth * 5 + aliases * 2;
    details.maxDepth = String(maxDepth);
    details.fields = String(fieldCount);
    details.aliases = String(aliases);
    details.complexityEstimate = String(complexity);
    if (maxDepth > 10) {
      add({ id: "GQL-005", category: "api-graphql", severity: "MEDIUM", confidence: 85,
        verification: "CONFIRMED", cwe: "CWE-770",
        evidence: `query nesting depth ${maxDepth}`,
        explanation: LT("Query অনেক গভীরে নেস্টেড — server-এ depth limit না থাকলে resource শেষ হতে পারে।", "The query nests deeply — without a server depth limit it may exhaust resources."),
        remediation: LT("Server-এ depth limit (যেমন ১০) বসান।", "Set a server depth limit (e.g. 10)."),
        referenceValue: "graphql-query" });
    }
    if (complexity > 200) {
      add({ id: "GQL-006", category: "api-graphql", severity: "MEDIUM", confidence: 75,
        verification: "POTENTIAL", cwe: "CWE-770",
        evidence: `estimated complexity ${complexity} (fields ${fieldCount}, depth ${maxDepth}, aliases ${aliases})`,
        explanation: LT("Query-র আনুমানিক জটিলতা বেশি — server-এ complexity limit আছে কিনা যাচাই করুন।", "Estimated query complexity is high — verify a server complexity limit exists."),
        remediation: LT("Query complexity/cost limit চালু করুন।", "Enable query complexity/cost limits."),
        referenceValue: "graphql-query" });
    }
    if (/__schema|__type/.test(text)) {
      add({ id: "GQL-007", category: "api-graphql", severity: "MEDIUM", confidence: 90,
        verification: "CONFIRMED", cwe: "CWE-200",
        evidence: "introspection fields (__schema/__type) in query",
        explanation: LT("Query introspection ব্যবহার করছে — production-এ এটি বন্ধ থাকা উচিত।", "The query uses introspection — it should be disabled in production."),
        remediation: LT("Production-এ introspection বন্ধ করুন।", "Disable introspection in production."),
        referenceValue: "graphql-query" });
    }
  }

  const result = makeResult("web-api-graphql",
    { kind: "api", value: isSchema ? "graphql-schema" : "graphql-query" }, specs, details);
  result.findings.forEach((f, i) => { f.verification = specs[i].verification; f.cwe = specs[i].cwe; });
  return result;
}

/* ================= controlled testing engine =================
 * Passive by default. Active requests require: an explicit target
 * allowlist match, a per-target authorization flag, and a separate
 * destructive-method flag for POST/PUT/PATCH/DELETE. Localhost,
 * private-network and cloud-metadata hosts are blocked unless the
 * user explicitly enables an authorized local testing environment.
 * Redirects are followed manually and re-checked against the same
 * guards. Fetch is injected — tests use mocks, never real targets. */

export interface ApiRequestSkeleton {
  method: string; url: string; headers: Record<string, string>;
  body: string | null; endpoint: string;
}

export function buildRequests(inv: ApiInventory, baseUrl: string): ApiRequestSkeleton[] {
  const base = baseUrl.replace(/\/+$/, "");
  return inv.endpoints.map((ep) => {
    let path = ep.path;
    const query: string[] = [];
    for (const p of ep.parameters) {
      if (p.where === "path") path = path.replace(`{${p.name}}`, `:${p.name}`);
      else if (p.where === "query" && p.required) query.push(`${p.name}=`);
    }
    const headers: Record<string, string> = { Accept: "application/json" };
    if ((ep.security?.length ?? 0) > 0) {
      headers.Authorization = "Bearer {{token}}"; // placeholder, never a real secret
    }
    const mutating = ["POST", "PUT", "PATCH"].includes(ep.method);
    return {
      method: ep.method,
      url: base + path + (query.length ? `?${query.join("&")}` : ""),
      headers,
      body: mutating && ep.requestFields.length
        ? JSON.stringify(Object.fromEntries(
            ep.requestFields.filter((f) => !f.includes(".")).map((f) => [f, null])), null, 2)
        : null,
      endpoint: `${ep.method} ${ep.path}`,
    };
  });
}

export function exportPostmanCollection(
  inv: ApiInventory, baseUrl: string,
): Record<string, unknown> {
  return {
    info: {
      name: `${inv.title} (SafePhone BD export)`,
      schema: "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
      description: "Generated locally by SafePhone BD. Authorization values are placeholders — fill in your own token. Test only systems you are authorized to test.",
    },
    item: buildRequests(inv, baseUrl).map((r) => ({
      name: r.endpoint,
      request: {
        method: r.method,
        header: Object.entries(r.headers).map(([key, value]) => ({ key, value })),
        url: { raw: r.url },
        ...(r.body ? { body: { mode: "raw", raw: r.body, options: { raw: { language: "json" } } } } : {}),
      },
    })),
  };
}

function ipv4Parts(host: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const parts = m.slice(1).map(Number);
  return parts.every((n) => n <= 255) ? parts : null;
}

export function hostBlockReason(hostname: string): string | null {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local")) {
    return "localhost/local-network host";
  }
  if (host === "metadata.google.internal" || host === "metadata.goog") {
    return "cloud metadata host";
  }
  const ip = ipv4Parts(host);
  if (ip) {
    const [a, b] = ip;
    if (a === 127) return "loopback address";
    if (a === 10) return "private network address";
    if (a === 172 && b >= 16 && b <= 31) return "private network address";
    if (a === 192 && b === 168) return "private network address";
    if (a === 169 && b === 254) return "link-local / cloud metadata address";
    if (a === 0) return "unspecified address";
    if (a >= 224) return "multicast/reserved address";
  }
  if (host === "::1" || host.startsWith("fe80:") || host.startsWith("fc") && host.includes(":") ||
      host.startsWith("fd") && host.includes(":")) {
    return "private/loopback IPv6 address";
  }
  // Decimal/octal/hex IP spellings that browsers may normalize.
  if (/^(0x[0-9a-f]+|\d{6,})$/.test(host)) return "encoded IP address";
  return null;
}

export interface ActiveTestOptions {
  allowlist: string[];          // exact origins, e.g. https://api.example.com
  authorized: boolean;          // user confirms authorization for the target
  destructiveAuthorized?: boolean; // separate flag for POST/PUT/PATCH/DELETE
  localTestingEnabled?: boolean;   // explicit authorized local environment
  timeoutMs?: number;
  maxRequests?: number;
}

export interface GuardVerdict { allowed: boolean; reasons: string[] }

export function evaluateTarget(
  method: string, urlText: string, opts: ActiveTestOptions,
): GuardVerdict {
  const reasons: string[] = [];
  let url: URL;
  try { url = new URL(urlText); } catch { return { allowed: false, reasons: ["invalid URL"] }; }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    reasons.push(`scheme ${url.protocol} is not http/https`);
  }
  if (url.username || url.password) reasons.push("credentials embedded in URL are refused");
  const blocked = hostBlockReason(url.hostname);
  if (blocked && !opts.localTestingEnabled) {
    reasons.push(`${blocked} blocked by default (enable authorized local testing to override)`);
  }
  if (url.protocol === "http:" && !blocked) {
    reasons.push("plain http to a public host is refused (use https)");
  }
  if (!opts.authorized) reasons.push("target authorization not confirmed");
  const origin = url.origin;
  if (!opts.allowlist.some((a) => {
    try { return new URL(a).origin === origin; } catch { return a === origin; }
  })) {
    reasons.push(`origin ${origin} is not on the allowlist`);
  }
  const destructive = ["POST", "PUT", "PATCH", "DELETE"].includes(method.toUpperCase());
  if (destructive && !opts.destructiveAuthorized) {
    reasons.push(`${method.toUpperCase()} needs the separate destructive-method authorization`);
  }
  return { allowed: reasons.length === 0, reasons };
}

export interface ActiveTestResult {
  status: number; statusText: string; headers: Record<string, string>;
  bodySnippet: string; durationMs: number; redirects: string[];
  rateLimit: Record<string, string>;
}

type FetchLike = (url: string, init: Record<string, unknown>) => Promise<{
  status: number; statusText: string;
  headers: { get(name: string): string | null; forEach(cb: (v: string, k: string) => void): void };
  text(): Promise<string>;
}>;

let activeRequestCount = 0;
export function resetActiveRequestCount(): void { activeRequestCount = 0; }

export async function runActiveTest(
  request: ApiRequestSkeleton, opts: ActiveTestOptions, fetchImpl: FetchLike,
): Promise<ActiveTestResult> {
  const verdict = evaluateTarget(request.method, request.url, opts);
  if (!verdict.allowed) throw new Error(`blocked: ${verdict.reasons.join("; ")}`);
  const cap = opts.maxRequests ?? 20;
  if (activeRequestCount >= cap) throw new Error(`blocked: request cap ${cap} reached`);
  activeRequestCount++;

  const timeoutMs = Math.min(opts.timeoutMs ?? 10_000, 30_000);
  const started = Date.now();
  const redirects: string[] = [];
  let url = request.url;
  for (let hop = 0; hop <= 3; hop++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let res: Awaited<ReturnType<FetchLike>>;
    try {
      res = await fetchImpl(url, {
        method: request.method,
        headers: request.headers,
        body: request.body ?? undefined,
        redirect: "manual", // redirects are re-checked by the guard
        signal: controller.signal,
        credentials: "omit",
      });
    } finally { clearTimeout(timer); }
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const location = res.headers.get("location");
      if (!location) break;
      const next = new URL(location, url).toString();
      const redirectVerdict = evaluateTarget(request.method, next, opts);
      if (!redirectVerdict.allowed) {
        throw new Error(`blocked: redirect refused (${redirectVerdict.reasons.join("; ")})`);
      }
      redirects.push(next);
      url = next;
      continue;
    }
    const headers: Record<string, string> = {};
    res.headers.forEach((v, k) => { headers[k.toLowerCase()] = v; });
    const rateLimit: Record<string, string> = {};
    for (const key of Object.keys(headers)) {
      if (/ratelimit|retry-after/.test(key)) rateLimit[key] = headers[key];
    }
    const body = await res.text();
    return {
      status: res.status, statusText: res.statusText, headers,
      bodySnippet: redact(body.slice(0, 4096)),
      durationMs: Date.now() - started, redirects, rateLimit,
    };
  }
  throw new Error("blocked: too many redirects");
}

/* ================= response inspector (pasted) ================= */

export function validateAgainstSchema(
  value: unknown, schema: unknown, root: Obj, path = "$", depth = 0,
): string[] {
  if (depth > 12) return [];
  const s = resolveRef(root, schema);
  if (!isObj(s)) return [];
  const errors: string[] = [];
  const type = str(s.type);
  const actual = Array.isArray(value) ? "array"
    : value === null ? "null" : typeof value;
  const typeOk = !type
    || (type === "integer" && typeof value === "number" && Number.isInteger(value))
    || (type === "number" && typeof value === "number")
    || type === actual;
  if (!typeOk) {
    errors.push(`${path}: expected ${type}, got ${actual}`);
    return errors;
  }
  if (type === "object" && isObj(value)) {
    const required = Array.isArray(s.required) ? s.required.map(str) : [];
    for (const field of required) {
      if (!(field in value)) errors.push(`${path}.${field}: required field missing`);
    }
    const props = isObj(s.properties) ? s.properties : {};
    for (const [field, sub] of Object.entries(props)) {
      if (field in value) {
        errors.push(...validateAgainstSchema(value[field], sub, root, `${path}.${field}`, depth + 1));
      }
    }
    if (s.additionalProperties === false) {
      for (const field of Object.keys(value)) {
        if (!(field in props)) errors.push(`${path}.${field}: unexpected field`);
      }
    }
  }
  if (type === "array" && Array.isArray(value) && s.items) {
    value.slice(0, 50).forEach((item, i) => {
      errors.push(...validateAgainstSchema(item, s.items, root, `${path}[${i}]`, depth + 1));
    });
  }
  if (type === "string" && typeof value === "string") {
    if (typeof s.maxLength === "number" && value.length > s.maxLength) {
      errors.push(`${path}: longer than maxLength ${s.maxLength}`);
    }
    if (str(s.pattern) && !(new RegExp(str(s.pattern))).test(value)) {
      errors.push(`${path}: does not match pattern`);
    }
  }
  return errors.slice(0, 50);
}

export function inspectResponse(
  headersText: string, bodyText: string,
  inv?: ApiInventory, endpointKey?: string,
): AnalysisResult {
  const specs: ApiSpec[] = [];
  const details: Record<string, string> = {};
  // Reuse HDR rules for the pasted response headers.
  let headerFindings: Finding[] = [];
  if (headersText.trim()) {
    try { headerFindings = analyzeHeaders(headersText).findings; } catch { headerFindings = []; }
    const rateHeaders = headersText.split(/\r?\n/)
      .filter((l) => /ratelimit|retry-after/i.test(l))
      .map((l) => l.split(":")[0].trim().toLowerCase());
    details.rateLimitHeaders = rateHeaders.length ? [...new Set(rateHeaders)].join(", ") : "none observed";
    if (!rateHeaders.length) {
      specs.push({ id: "API-027", category: "api-security", severity: "LOW", confidence: 70,
        verification: "POTENTIAL", cwe: "CWE-770",
        evidence: "no RateLimit/Retry-After headers in pasted response",
        explanation: LT("Response-এ rate-limit header দেখা যাচ্ছে না — limit থাকলেও client বুঝতে পারে না।", "No rate-limit headers in the response — even if limits exist, clients cannot see them."),
        remediation: LT("RateLimit-Limit/Remaining/Reset header যোগ করুন।", "Add RateLimit-Limit/Remaining/Reset headers."),
        referenceValue: "pasted-response" });
    }
  }
  let parsed: unknown;
  let bodyIsJson = false;
  if (bodyText.trim()) {
    try { parsed = JSON.parse(bodyText) as unknown; bodyIsJson = true; } catch { bodyIsJson = false; }
    details.body = bodyIsJson ? "JSON" : "non-JSON";
    if (bodyIsJson) {
      const strings: Array<{ path: string; value: string }> = [];
      walkStrings(parsed, "$", strings);
      const sensitiveKeys: string[] = [];
      const collectKeys = (node: unknown, depth: number): void => {
        if (depth > 10 || !isObj(node)) return;
        for (const [k, v] of Object.entries(node)) {
          if (SENSITIVE_FIELD.test(k)) sensitiveKeys.push(k);
          collectKeys(v, depth + 1);
          if (Array.isArray(v)) v.forEach((x) => collectKeys(x, depth + 1));
        }
      };
      collectKeys(parsed, 0);
      if (sensitiveKeys.length) {
        specs.push({ id: "API-028", category: "api-security", severity: "HIGH", confidence: 85,
          verification: "CONFIRMED", cwe: "CWE-359",
          evidence: `sensitive fields in response body: ${[...new Set(sensitiveKeys)].slice(0, 8).join(", ")} (values hidden)`,
          explanation: LT("আসল response-এ সংবেদনশীল field আছে — প্রয়োজনের বেশি তথ্য যাচ্ছে।", "The real response contains sensitive fields — more data than needed is being sent."),
          remediation: LT("Response থেকে সংবেদনশীল field সরান।", "Remove sensitive fields from the response."),
          referenceValue: "pasted-response" });
      }
      if (/"(stack|trace|exception)"/i.test(bodyText) &&
          /(at\s+\w+\s*\(|\.java:\d+|\.py",\s*line|Traceback)/.test(bodyText)) {
        specs.push({ id: "API-029", category: "api-security", severity: "MEDIUM", confidence: 85,
          verification: "CONFIRMED", cwe: "CWE-209",
          evidence: "stack-trace-like content in response body (redacted)",
          explanation: LT("Response-এ stack trace জাতীয় বিস্তারিত error আছে — ভিতরের গঠন ফাঁস হয়।", "The response contains stack-trace-like error detail — internals are disclosed."),
          remediation: LT("সাধারণ error বার্তা দিন, বিস্তারিত server log-এ রাখুন।", "Return generic errors; keep detail in server logs."),
          referenceValue: "pasted-response" });
      }
      if (inv && endpointKey) {
        const ep = inv.endpoints.find((e) => `${e.method} ${e.path}` === endpointKey);
        const paths = isObj(inv.raw.paths) ? inv.raw.paths : {};
        const pathItem = ep ? resolveRef(inv.raw, paths[ep.path]) : null;
        const op = isObj(pathItem) ? pathItem[ep!.method.toLowerCase()] : null;
        const responses = isObj(op) && isObj(op.responses) ? op.responses : {};
        const okResp = resolveRef(inv.raw, responses["200"] ?? responses["201"] ?? responses.default);
        let schema: unknown;
        if (isObj(okResp)) {
          if (isObj(okResp.content)) {
            const first = Object.values(okResp.content)[0];
            if (isObj(first)) schema = first.schema;
          } else schema = okResp.schema;
        }
        if (schema) {
          const errors = validateAgainstSchema(parsed, schema, inv.raw);
          details.schemaValidation = errors.length ? `${errors.length} mismatch(es)` : "matches spec schema";
          if (errors.length) {
            specs.push({ id: "API-030", category: "api-security", severity: "LOW", confidence: 90,
              verification: "CONFIRMED", cwe: "CWE-1059",
              evidence: errors.slice(0, 5).join("; "),
              explanation: LT("আসল response spec-এর schema-র সঙ্গে মেলে না — নথি বা server একটা ভুল।", "The real response does not match the spec schema — either the docs or the server is wrong."),
              remediation: LT("Spec ও server আচরণ এক করুন।", "Bring the spec and server behavior into agreement."),
              referenceValue: endpointKey });
          }
        }
      }
    }
  }
  const result = makeResult("web-api-inspector",
    { kind: "api", value: endpointKey ?? "pasted-response" }, specs, details);
  result.findings.forEach((f, i) => { f.verification = specs[i].verification; f.cwe = specs[i].cwe; });
  // HDR findings ride along unchanged (reuse, no duplicates).
  result.findings.push(...headerFindings);
  result.summary = {
    findingCount: result.findings.length,
    level: result.findings.some((f) => f.severity === "CRITICAL") ? "CRITICAL"
      : result.findings.some((f) => f.severity === "HIGH") ? "HIGH"
      : result.findings.some((f) => f.severity === "MEDIUM") ? "MEDIUM"
      : result.findings.length ? "LOW" : "INFO",
  };
  return result;
}

/* ================= Markdown report ================= */

export function apiReportMarkdown(
  inv: ApiInventory, result: AnalysisResult, lang: "bn" | "en" = "en",
): string {
  const lines: string[] = [
    `# SafePhone BD — API Security Report`,
    ``,
    `- API: ${inv.title} ${inv.version} (OpenAPI ${inv.specVersion})`,
    `- Endpoints: ${inv.endpoints.length}`,
    `- Documentation coverage: ${inv.docCoverage.documented}/${inv.docCoverage.operations} (${inv.docCoverage.percent}%)`,
    `- Servers: ${inv.servers.join(", ") || "none declared"}`,
    `- Generated: ${new Date().toISOString()} · Developer: DARK IBRAHIM`,
    ``,
    `## Endpoint inventory`,
    ``,
    `| Method | Path | Auth | Tags |`,
    `|---|---|---|---|`,
    ...inv.endpoints.map((e) =>
      `| ${e.method} | ${e.path} | ${(e.security ?? []).join(", ") || "none"} | ${e.tags.join(", ")} |`),
    ``,
    `## Findings`,
    ``,
  ];
  if (!result.findings.length) lines.push("No findings from passive spec analysis.");
  for (const f of result.findings) {
    lines.push(
      `### ${f.findingId} · ${f.severity} · ${f.verification ?? "POTENTIAL"}` +
      (f.cwe ? ` · ${f.cwe}` : ""),
      ``,
      `- Endpoint/reference: ${f.reference.value}`,
      `- Confidence: ${f.confidence}%`,
      `- Evidence: ${f.evidence}`,
      `- ${f.explanation[lang]}`,
      `- Fix: ${f.remediation[lang]}`,
      ``,
    );
  }
  lines.push(
    `> POTENTIAL findings need manual verification; passive spec analysis ` +
    `does not prove runtime behavior. Test only systems you are authorized to test.`,
  );
  return lines.join("\n");
}
