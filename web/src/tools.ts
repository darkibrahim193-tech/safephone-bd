/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import type { AnalysisResult, Finding, LocalizedText, Severity } from "./types.js";

/** Pure browser-side tool logic (Phase 08). No network, no code execution.
 * Every function returns the shared schema result; evidence is redacted. */

export const ENGINE_VERSION = "2.0.0";

export function redact(text: string, limit = 1024): string {
  // Phase 58 defect fix: typed declarations such as
  // `apiKey: string = "…"` (TS/Kotlin/Swift/Dart/Rust), Go
  // `var password string = "…"` / `password := "…"`, and
  // `Authorization: Bearer …` previously leaked the value
  // because the type word / scheme was redacted instead.
  const KEY = "(?:password|passwd|pwd|secret(?:[_-]?key)?|client[_-]?secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|token)";
  const TYPE = "(?:[&*]\\s*)?[A-Za-z_][\\w.]*(?:<[^<>\\n]{0,60}>)?(?:\\[\\])?\\??(?:\\s*\\|\\s*[A-Za-z_][\\w.]*)?";
  return text
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, "[redacted private key]")
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, "[redacted]")
    .replace(/\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, "[redacted]")
    .replace(/\bsk-[A-Za-z0-9]{20,}\b/g, "[redacted]")
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}/gi, "$1 [redacted]")
    .replace(new RegExp(`(\\b${KEY}\\s*:\\s*${TYPE}\\s*=\\s*['"]?)[^\\s'";,]{4,}`, "gi"), "$1[redacted]")
    .replace(new RegExp(`(\\b${KEY}\\s+${TYPE}\\s*=\\s*['"]?)[^\\s'";,]{4,}`, "gi"), "$1[redacted]")
    .replace(new RegExp(`(\\b${KEY}\\s*:=\\s*['"]?)[^\\s'";,]{4,}`, "gi"), "$1[redacted]")
    // Phase 59: JSON form `"client_secret": "…"` — a quote sits
    // between key and colon, which previously leaked the value.
    .replace(new RegExp(`(\\b${KEY}["']?\\s*[:=]\\s*['"]?)[^\\s'",}]{4,}`, "gi"), "$1[redacted]")
    .slice(0, limit);
}

export interface LocalDataClearReport {
  localKeys: number;
  sessionKeys: number;
  cachesDeleted: number;
  indexedDbDeleted: boolean;
}

/** Phase 59 privacy: delete every SafePhone BD datum this origin
 * stored — localStorage AND sessionStorage `sp-*` keys (the
 * identity session token lives in sessionStorage), service-worker
 * caches (`safephone-bd-*`), and the crypto IndexedDB database.
 * Previously only localStorage was cleared, so the session token,
 * cached shell and key database survived "delete all local data".
 * Each store is best-effort isolated; the report counts what was
 * actually removed. Other origins'/apps' data is never touched. */
export async function clearSafePhoneLocalData(env: {
  localStorage?: Storage | null;
  sessionStorage?: Storage | null;
  caches?: CacheStorage | null;
  indexedDB?: IDBFactory | null;
} = {}): Promise<LocalDataClearReport> {
  const report: LocalDataClearReport = {
    localKeys: 0, sessionKeys: 0,
    cachesDeleted: 0, indexedDbDeleted: false,
  };
  const clearPrefixed = (
    store: Storage | null | undefined,
  ): number => {
    if (!store) return 0;
    let removed = 0;
    try {
      const keys: string[] = [];
      for (let i = 0; i < store.length; i++) {
        const key = store.key(i);
        if (key && key.startsWith("sp-")) keys.push(key);
      }
      for (const key of keys) { store.removeItem(key); removed++; }
    } catch { /* private mode / unavailable */ }
    return removed;
  };
  report.localKeys = clearPrefixed(
    env.localStorage ?? globalThis.localStorage);
  report.sessionKeys = clearPrefixed(
    env.sessionStorage ?? globalThis.sessionStorage);
  try {
    const cacheStorage = env.caches
      ?? (globalThis as { caches?: CacheStorage }).caches;
    if (cacheStorage) {
      for (const name of await cacheStorage.keys()) {
        if (name.startsWith("safephone-bd-")
          && await cacheStorage.delete(name)) {
          report.cachesDeleted++;
        }
      }
    }
  } catch { /* Cache Storage unavailable */ }
  try {
    const idb = env.indexedDB
      ?? (globalThis as { indexedDB?: IDBFactory }).indexedDB;
    if (idb) {
      report.indexedDbDeleted = await new Promise<boolean>((resolve) => {
        const req = idb.deleteDatabase("safephone-bd-crypto");
        req.onsuccess = () => resolve(true);
        req.onerror = () => resolve(false);
        req.onblocked = () => resolve(false);
      });
    }
  } catch { /* IndexedDB unavailable */ }
  return report;
}

export interface FindingSpec {
  id: string; category: string; severity: Severity; confidence: number;
  evidence: string; explanation: LocalizedText; remediation: LocalizedText;
  line?: number; column?: number; referenceValue?: string;
  ruleId?: string; language?: string; analyzerVersion?: string;
  intel?: Finding["intel"];
  verification?: Finding["verification"];
  cwe?: string;
}

export function makeResult(
  scannerId: string,
  reference: { kind: string; value: string },
  specs: FindingSpec[],
  details?: Record<string, string>,
): AnalysisResult {
  const findings: Finding[] = specs.map((s) => ({
    findingId: s.id,
    scannerId,
    category: s.category,
    severity: s.severity,
    confidence: s.confidence,
    reference: { kind: reference.kind, value: redact(s.referenceValue ?? reference.value).slice(0, 2048), ...(s.line ? { line: s.line } : {}), ...(s.column ? { column: s.column } : {}) },
    evidence: redact(s.evidence),
    explanation: s.explanation,
    remediation: s.remediation,
    engineVersion: ENGINE_VERSION,
    source: "web-local",
    ...(s.ruleId ? { ruleId: s.ruleId } : {}),
    ...(s.language ? { language: s.language } : {}),
    ...(s.analyzerVersion ? { analyzerVersion: s.analyzerVersion } : {}),
    ...(s.intel ? { intel: s.intel } : {}),
    ...(s.verification ? { verification: s.verification } : {}),
    ...(s.cwe ? { cwe: s.cwe } : {}),
  }));
  const order: Severity[] = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
  const worst = findings.reduce<Severity>(
    (acc, f) => (order.indexOf(f.severity) > order.indexOf(acc) ? f.severity : acc),
    "INFO",
  );
  return {
    schemaVersion: "1.0.0",
    scannerId,
    engineVersion: ENGINE_VERSION,
    generatedAt: new Date().toISOString(),
    summary: { findingCount: findings.length, level: worst },
    ...(details ? { details } : {}),
    findings,
  };
}

const L = (bn: string, en: string): LocalizedText => ({ bn, en });

/* ---------------- HTTP header analyzer (paste) ---------------- */

export function parseHeaders(text: string): Map<string, string[]> {
  const map = new Map<string, string[]>();
  let lastKey: string | null = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trimEnd();
    if (!line.trim()) continue;
    if (/^HTTP\/\d/.test(line)) { lastKey = null; continue; }
    if (/^\s/.test(raw) && lastKey) {
      const arr = map.get(lastKey)!;
      arr[arr.length - 1] += " " + line.trim();
      continue;
    }
    const idx = line.indexOf(":");
    if (idx <= 0) continue;
    const key = line.slice(0, idx).trim().toLowerCase();
    const value = line.slice(idx + 1).trim();
    if (!/^[!#$%&'*+\-.^_`|~0-9a-z]+$/.test(key)) continue;
    if (!map.has(key)) map.set(key, []);
    map.get(key)!.push(value);
    lastKey = key;
  }
  return map;
}

export function analyzeHeaders(text: string): AnalysisResult {
  if (!text.trim()) throw new Error("empty");
  if (text.length > 256 * 1024) throw new Error("too-large");
  const h = parseHeaders(text);
  if (h.size === 0) throw new Error("no-headers");
  const specs: FindingSpec[] = [];
  const get = (k: string) => h.get(k)?.join(", ");
  const missing = (
    id: string, name: string, sev: Severity, bn: string, en: string, fixBn: string, fixEn: string,
  ) => specs.push({
    id, category: "http-header", severity: sev, confidence: 95,
    evidence: `${name}: (missing)`,
    explanation: L(bn, en), remediation: L(fixBn, fixEn),
  });

  const hsts = get("strict-transport-security");
  if (!hsts) {
    missing("HDR-001", "Strict-Transport-Security", "MEDIUM",
      "HSTS নেই — ব্রাউজারকে জোর করে HTTPS ব্যবহার করানো হয় না, downgrade আক্রমণের সুযোগ থাকে।",
      "No HSTS — browsers are not forced to HTTPS, leaving a downgrade opening.",
      "Strict-Transport-Security: max-age=31536000; includeSubDomains যোগ করুন।",
      "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.");
  } else {
    const m = /max-age\s*=\s*(\d+)/i.exec(hsts);
    if (!m || Number(m[1]) < 15552000) {
      specs.push({
        id: "HDR-002", category: "http-header", severity: "LOW", confidence: 90,
        evidence: `Strict-Transport-Security: ${hsts}`,
        explanation: L("HSTS max-age খুব কম (৬ মাসের নিচে)।", "HSTS max-age is short (under 6 months)."),
        remediation: L("max-age অন্তত 31536000 করুন।", "Raise max-age to at least 31536000."),
      });
    }
    if (/;\s*preload\b/i.test(hsts) &&
        (!/;\s*includesubdomains\b/i.test(hsts) || !m || Number(m[1]) < 31536000)) {
      specs.push({
        id: "HDR-027", category: "http-header", severity: "LOW", confidence: 90,
        evidence: `Strict-Transport-Security: ${hsts}`,
        explanation: L("HSTS preload আছে কিন্তু includeSubDomains নেই বা max-age ১ বছরের কম — preload তালিকায় ওঠার শর্ত পূরণ হয় না।", "HSTS preload is set without includeSubDomains or a max-age of at least one year — preload-list requirements are not met."),
        remediation: L("max-age=31536000; includeSubDomains; preload ব্যবহার করুন।", "Use max-age=31536000; includeSubDomains; preload."),
      });
    }
  }

  const csp = get("content-security-policy");
  if (!csp) {
    missing("HDR-003", "Content-Security-Policy", "MEDIUM",
      "CSP নেই — XSS আক্রমণের বিরুদ্ধে ব্রাউজার-স্তরের বাধা নেই।",
      "No CSP — no browser-level barrier against XSS.",
      "default-src 'self' দিয়ে শুরু করে কঠোর CSP যোগ করুন।",
      "Add a strict CSP starting from default-src 'self'.");
  } else {
    if (/'unsafe-inline'/.test(csp)) specs.push({
      id: "HDR-004", category: "http-header", severity: "MEDIUM", confidence: 85,
      evidence: `Content-Security-Policy: ${csp}`,
      explanation: L("CSP-তে 'unsafe-inline' আছে — inline script চলতে পারে, XSS সুরক্ষা দুর্বল।", "CSP allows 'unsafe-inline' — inline scripts may run, weakening XSS protection."),
      remediation: L("nonce/hash ব্যবহার করে 'unsafe-inline' সরান।", "Remove 'unsafe-inline'; use nonces or hashes."),
    });
    if (/'unsafe-eval'/.test(csp)) specs.push({
      id: "HDR-005", category: "http-header", severity: "MEDIUM", confidence: 85,
      evidence: `Content-Security-Policy: ${csp}`,
      explanation: L("CSP-তে 'unsafe-eval' আছে — eval-জাতীয় code চলতে পারে।", "CSP allows 'unsafe-eval' — eval-like code may run."),
      remediation: L("'unsafe-eval' সরান।", "Remove 'unsafe-eval'."),
    });
    if (/(?:^|;)\s*(?:default-src|script-src)\s+[^;]*\*/.test(csp)) specs.push({
      id: "HDR-006", category: "http-header", severity: "HIGH", confidence: 85,
      evidence: `Content-Security-Policy: ${csp}`,
      explanation: L("CSP-তে wildcard (*) source আছে — প্রায় সব উৎস থেকে script আসতে পারে।", "CSP uses a wildcard (*) source — scripts may come from almost anywhere."),
      remediation: L("নির্দিষ্ট trusted উৎসের তালিকা দিন।", "List specific trusted sources instead."),
    });
    const scriptScope = /(?:^|;)\s*(?:script-src|default-src)\s+([^;]*)/gi;
    let scopeText = "";
    for (let sm = scriptScope.exec(csp); sm; sm = scriptScope.exec(csp)) scopeText += " " + sm[1];
    if (/\b(?:data|blob):/.test(scopeText)) specs.push({
      id: "HDR-023", category: "http-header", severity: "MEDIUM", confidence: 85,
      evidence: `Content-Security-Policy: ${csp}`,
      explanation: L("CSP script উৎসে data:/blob: আছে — inline-জাতীয় script ঢোকার পথ খোলা থাকে।", "CSP allows data:/blob: as a script source — an inline-like script path stays open."),
      remediation: L("script-src থেকে data:/blob: সরান।", "Remove data:/blob: from script-src."),
    });
    if (/(?:^|\s)http:/.test(scopeText)) specs.push({
      id: "HDR-024", category: "http-header", severity: "MEDIUM", confidence: 85,
      evidence: `Content-Security-Policy: ${csp}`,
      explanation: L("CSP script উৎসে http: আছে — অনিরাপদ সংযোগ থেকে script আসতে পারে।", "CSP allows http: as a script source — scripts may load over insecure connections."),
      remediation: L("শুধু https: উৎস অনুমোদন করুন।", "Allow https: sources only."),
    });
    if (!/(?:^|;)\s*base-uri\b/i.test(csp)) specs.push({
      id: "HDR-025", category: "http-header", severity: "LOW", confidence: 85,
      evidence: `Content-Security-Policy: ${csp}`,
      explanation: L("CSP-তে base-uri নেই — আক্রমণকারী <base> বসিয়ে আপেক্ষিক URL-এর গন্তব্য বদলে দিতে পারে।", "CSP has no base-uri — an injected <base> tag can redirect relative URLs."),
      remediation: L("base-uri 'none' বা 'self' যোগ করুন।", "Add base-uri 'none' or 'self'."),
    });
  }
  if (!csp && get("content-security-policy-report-only")) {
    specs.push({
      id: "HDR-026", category: "http-header", severity: "LOW", confidence: 95,
      evidence: "Content-Security-Policy-Report-Only: (present, enforcing CSP absent)",
      explanation: L("শুধু Report-Only CSP আছে — লঙ্ঘন রিপোর্ট হয়, কিন্তু কিছু আটকায় না।", "Only a Report-Only CSP is present — violations are reported, nothing is blocked."),
      remediation: L("রিপোর্ট যাচাই শেষে enforcing Content-Security-Policy চালু করুন।", "After reviewing reports, enable an enforcing Content-Security-Policy."),
    });
  }

  const xfo = get("x-frame-options");
  const frameAncestors = csp && /frame-ancestors/i.test(csp);
  if (!xfo && !frameAncestors) {
    missing("HDR-007", "X-Frame-Options / frame-ancestors", "MEDIUM",
      "Clickjacking সুরক্ষা নেই — পেজটি অন্য সাইটের frame-এ বসানো যেতে পারে।",
      "No clickjacking protection — the page can be framed by other sites.",
      "X-Frame-Options: DENY অথবা CSP frame-ancestors 'none' যোগ করুন।",
      "Add X-Frame-Options: DENY or CSP frame-ancestors 'none'.");
  }

  const xcto = get("x-content-type-options");
  if (!xcto || !/nosniff/i.test(xcto)) {
    missing("HDR-008", "X-Content-Type-Options: nosniff", "LOW",
      "MIME sniffing বন্ধ করা হয়নি — ফাইলের ধরন ভুল বোঝার সুযোগ থাকে।",
      "MIME sniffing is not disabled — content types may be misinterpreted.",
      "X-Content-Type-Options: nosniff যোগ করুন।",
      "Add X-Content-Type-Options: nosniff.");
  }

  if (!get("referrer-policy")) {
    missing("HDR-009", "Referrer-Policy", "LOW",
      "Referrer-Policy নেই — URL-এর তথ্য অন্য সাইটে ফাঁস হতে পারে।",
      "No Referrer-Policy — URL details may leak to other sites.",
      "Referrer-Policy: strict-origin-when-cross-origin যোগ করুন।",
      "Add Referrer-Policy: strict-origin-when-cross-origin.");
  }

  if (!get("permissions-policy") && !get("feature-policy")) {
    missing("HDR-010", "Permissions-Policy", "LOW",
      "Permissions-Policy নেই — camera/microphone/geolocation-এর মতো ক্ষমতা সীমিত করা হয়নি।",
      "No Permissions-Policy — camera/microphone/geolocation are not restricted.",
      "Permissions-Policy: camera=(), microphone=(), geolocation=() জাতীয় নীতি যোগ করুন।",
      "Add a Permissions-Policy such as camera=(), microphone=(), geolocation=().");
  }

  for (const cookie of h.get("set-cookie") ?? []) {
    const name = cookie.split("=")[0]?.trim() || "cookie";
    const lower = cookie.toLowerCase();
    const problems: string[] = [];
    if (!/;\s*secure\b/.test(lower)) problems.push("Secure");
    if (!/;\s*httponly\b/.test(lower)) problems.push("HttpOnly");
    if (!/;\s*samesite\b/.test(lower)) problems.push("SameSite");
    if (problems.length) {
      specs.push({
        id: "HDR-011", category: "cookie", severity: problems.includes("Secure") ? "MEDIUM" : "LOW",
        confidence: 95,
        evidence: `Set-Cookie: ${name}=… (missing: ${problems.join(", ")})`,
        explanation: L(
          `Cookie "${name}"-এ ${problems.join(", ")} flag নেই।`,
          `Cookie "${name}" is missing ${problems.join(", ")} flag(s).`),
        remediation: L(
          "Session cookie-তে Secure; HttpOnly; SameSite=Lax (বা Strict) দিন।",
          "Set Secure; HttpOnly; SameSite=Lax (or Strict) on session cookies."),
      });
    }
    if (/samesite\s*=\s*none/i.test(cookie) && !/;\s*secure\b/.test(lower)) {
      specs.push({
        id: "HDR-012", category: "cookie", severity: "HIGH", confidence: 95,
        evidence: `Set-Cookie: ${name}=… SameSite=None without Secure`,
        explanation: L("SameSite=None কিন্তু Secure নেই — cookie অনিরাপদভাবে cross-site যাবে।", "SameSite=None without Secure — the cookie travels cross-site insecurely."),
        remediation: L("Secure flag যোগ করুন বা SameSite বদলান।", "Add Secure or change SameSite."),
      });
    }
    const hasSecure = /;\s*secure\b/.test(lower);
    const domainAttr = /;\s*domain\s*=\s*([^;]+)/i.exec(cookie)?.[1]?.trim().toLowerCase();
    const pathAttr = /;\s*path\s*=\s*([^;]+)/i.exec(cookie)?.[1]?.trim();
    if ((/^__host-/i.test(name) && (!hasSecure || domainAttr || pathAttr !== "/")) ||
        (/^__secure-/i.test(name) && !hasSecure)) {
      specs.push({
        id: "HDR-019", category: "cookie", severity: "HIGH", confidence: 95,
        evidence: `Set-Cookie: ${name}=… (prefix requirements not met)`,
        explanation: L(`Cookie "${name}"-এর __Host-/__Secure- prefix-এর শর্ত পূরণ হয়নি — ব্রাউজার এটি প্রত্যাখ্যান করবে বা prefix-এর সুরক্ষা কাজ করবে না।`, `Cookie "${name}" breaks its __Host-/__Secure- prefix requirements — browsers reject it or the prefix protection does not apply.`),
        remediation: L("__Host- cookie-তে Secure; Path=/ দিন এবং Domain দেবেন না। __Secure- cookie-তে Secure দিন।", "For __Host- cookies use Secure; Path=/ and no Domain. For __Secure- cookies use Secure."),
      });
    }
    if (domainAttr) {
      const bare = domainAttr.replace(/^\./, "");
      const publicSuffixes = ["com", "net", "org", "bd", "com.bd", "net.bd", "org.bd", "co.uk", "com.au", "co.in"];
      if (!bare.includes(".") || publicSuffixes.includes(bare)) {
        specs.push({
          id: "HDR-020", category: "cookie", severity: "HIGH", confidence: 90,
          evidence: `Set-Cookie: ${name}=… Domain=${domainAttr}`,
          explanation: L(`Cookie "${name}"-এর Domain অতিরিক্ত বিস্তৃত — অনেক সাইটে cookie ছড়িয়ে পড়তে পারে।`, `Cookie "${name}" has an overly broad Domain — it may spread across many sites.`),
          remediation: L("Domain সরিয়ে host-only cookie ব্যবহার করুন, বা নির্দিষ্ট subdomain দিন।", "Drop Domain for a host-only cookie, or name a specific subdomain."),
        });
      }
    }
    const maxAge = /;\s*max-age\s*=\s*(\d+)/i.exec(cookie)?.[1];
    if (maxAge && Number(maxAge) > 34560000) {
      specs.push({
        id: "HDR-021", category: "cookie", severity: "LOW", confidence: 90,
        evidence: `Set-Cookie: ${name}=… Max-Age=${maxAge}`,
        explanation: L(`Cookie "${name}"-এর Max-Age ৪০০ দিনের বেশি — দীর্ঘজীবী cookie tracking ও session ঝুঁকি বাড়ায়।`, `Cookie "${name}" has a Max-Age over 400 days — long-lived cookies raise tracking and session risk.`),
        remediation: L("Max-Age প্রয়োজন অনুযায়ী কমান (সর্বোচ্চ 34560000)।", "Shorten Max-Age to what is needed (at most 34560000)."),
      });
    }
    if (/;\s*partitioned\b/.test(lower) && !hasSecure) {
      specs.push({
        id: "HDR-022", category: "cookie", severity: "MEDIUM", confidence: 95,
        evidence: `Set-Cookie: ${name}=… Partitioned without Secure`,
        explanation: L(`Cookie "${name}"-এ Partitioned আছে কিন্তু Secure নেই — ব্রাউজার partitioned cookie প্রত্যাখ্যান করবে।`, `Cookie "${name}" is Partitioned without Secure — browsers reject partitioned cookies without Secure.`),
        remediation: L("Secure; SameSite=None; Partitioned একসাথে দিন।", "Use Secure; SameSite=None; Partitioned together."),
      });
    }
  }

  /* ---- CORS configuration ---- */
  const acao = get("access-control-allow-origin")?.trim();
  const acac = /^true$/i.test(get("access-control-allow-credentials")?.trim() ?? "");
  if (acao === "*" && acac) {
    specs.push({
      id: "HDR-015", category: "cors", severity: "HIGH", confidence: 95,
      evidence: "Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true",
      explanation: L("CORS-এ wildcard origin-এর সাথে credentials চালু — ব্রাউজার এই সংমিশ্রণ প্রত্যাখ্যান করে, আর এটি বিপজ্জনক configuration-এর লক্ষণ; origin reflection যোগ হলেই credentialed data ফাঁস হবে।", "CORS combines a wildcard origin with credentials — browsers reject this combination, and it signals a dangerous configuration; adding origin reflection would expose credentialed data."),
      remediation: L("নির্দিষ্ট trusted origin-এর তালিকা থেকে যাচাই করে origin ফেরত দিন, সাথে Vary: Origin।", "Reflect only allow-listed trusted origins, with Vary: Origin."),
    });
  }
  if (acao && /^null$/i.test(acao)) {
    specs.push({
      id: "HDR-016", category: "cors", severity: acac ? "HIGH" : "MEDIUM", confidence: 90,
      evidence: `Access-Control-Allow-Origin: null${acac ? " with credentials" : ""}`,
      explanation: L("CORS-এ 'null' origin বিশ্বস্ত — sandboxed iframe বা file:// থেকে আসা অনুরোধও এই origin পাঠাতে পারে।", "CORS trusts the 'null' origin — sandboxed iframes and file:// pages can also send this origin."),
      remediation: L("'null' origin অনুমোদন করবেন না; নির্দিষ্ট origin তালিকা ব্যবহার করুন।", "Never allow the 'null' origin; use an explicit origin list."),
    });
  }
  if (acao && acao !== "*" && !/^null$/i.test(acao) && acac &&
      !/origin/i.test(get("vary") ?? "")) {
    specs.push({
      id: "HDR-017", category: "cors", severity: "LOW", confidence: 85,
      evidence: `Access-Control-Allow-Origin: ${acao} (no Vary: Origin)`,
      explanation: L("Credentialed CORS response-এ Vary: Origin নেই — shared cache ভুল origin-এর response পরিবেশন করতে পারে।", "Credentialed CORS response lacks Vary: Origin — a shared cache may serve it to the wrong origin."),
      remediation: L("Vary: Origin যোগ করুন।", "Add Vary: Origin."),
    });
  }
  const acam = get("access-control-allow-methods")?.trim();
  const acah = get("access-control-allow-headers")?.trim();
  if (acac && (acam === "*" || acah === "*")) {
    specs.push({
      id: "HDR-018", category: "cors", severity: "MEDIUM", confidence: 90,
      evidence: `Access-Control-Allow-${acam === "*" ? "Methods" : "Headers"}: * with credentials`,
      explanation: L("Credentials চালু অবস্থায় CORS method/header wildcard — credentialed অনুরোধে wildcard আক্ষরিকভাবে ধরা হয় না, configuration বিভ্রান্তিকর ও ঝুঁকিপূর্ণ।", "CORS method/header wildcard with credentials enabled — wildcards are not treated literally for credentialed requests, making the configuration misleading and risky."),
      remediation: L("অনুমোদিত method ও header-এর নির্দিষ্ট তালিকা দিন।", "List the allowed methods and headers explicitly."),
    });
  }

  /* ---- Cache, legacy and cross-origin isolation ---- */
  const cacheControl = get("cache-control") ?? "";
  if ((h.get("set-cookie") ?? []).length > 0 &&
      (/\bpublic\b/i.test(cacheControl) || /\bs-maxage\s*=/i.test(cacheControl))) {
    specs.push({
      id: "HDR-028", category: "web-config", severity: "HIGH", confidence: 85,
      evidence: `Cache-Control: ${cacheControl} with Set-Cookie present`,
      explanation: L("Set-Cookie সহ response shared cache-এ রাখার অনুমতি আছে — এক ব্যবহারকারীর ব্যক্তিগত response অন্যের কাছে যেতে পারে।", "A response with Set-Cookie is allowed into shared caches — one user's personal response may be served to another."),
      remediation: L("ব্যক্তিগত response-এ Cache-Control: private, no-store ব্যবহার করুন।", "Use Cache-Control: private, no-store on personal responses."),
    });
  }
  const xxss = get("x-xss-protection");
  if (xxss && !/^\s*0\b/.test(xxss)) {
    specs.push({
      id: "HDR-029", category: "web-config", severity: "LOW", confidence: 85,
      evidence: `X-XSS-Protection: ${xxss}`,
      explanation: L("X-XSS-Protection পুরনো header — আধুনিক ব্রাউজারে কাজ করে না, কিছু ক্ষেত্রে নতুন ঝুঁকি তৈরি করেছে।", "X-XSS-Protection is a legacy header — modern browsers ignore it and it has created risks in the past."),
      remediation: L("X-XSS-Protection: 0 দিন এবং CSP-র ওপর নির্ভর করুন।", "Set X-XSS-Protection: 0 and rely on CSP."),
    });
  }
  const coop = get("cross-origin-opener-policy");
  const corp = get("cross-origin-resource-policy");
  if (coop && /unsafe-none/i.test(coop)) {
    specs.push({
      id: "HDR-031", category: "web-config", severity: "LOW", confidence: 90,
      evidence: `Cross-Origin-Opener-Policy: ${coop}`,
      explanation: L("COOP unsafe-none — cross-origin window সম্পর্ক ছিন্ন হয় না, Spectre-জাতীয় আক্রমণের বিরুদ্ধে isolation নেই।", "COOP is unsafe-none — cross-origin window relationships stay open, with no isolation against Spectre-class attacks."),
      remediation: L("Cross-Origin-Opener-Policy: same-origin ব্যবহার করুন।", "Use Cross-Origin-Opener-Policy: same-origin."),
    });
  } else if (!coop && !corp) {
    specs.push({
      id: "HDR-030", category: "web-config", severity: "INFO", confidence: 80,
      evidence: "Cross-Origin-Opener-Policy / Cross-Origin-Resource-Policy: (missing)",
      explanation: L("Cross-origin isolation header নেই — সংবেদনশীল অ্যাপে COOP/CORP বাড়তি সুরক্ষা দেয়।", "No cross-origin isolation headers — COOP/CORP add protection for sensitive apps."),
      remediation: L("Cross-Origin-Opener-Policy: same-origin এবং Cross-Origin-Resource-Policy: same-origin বিবেচনা করুন।", "Consider Cross-Origin-Opener-Policy: same-origin and Cross-Origin-Resource-Policy: same-origin."),
    });
  }

  const server = get("server");
  const powered = get("x-powered-by");
  if (server && /\d/.test(server)) specs.push({
    id: "HDR-013", category: "http-header", severity: "INFO", confidence: 80,
    evidence: `Server: ${server}`,
    explanation: L("Server header-এ সংস্করণের তথ্য আছে — আক্রমণকারীর কাজ সহজ হয়।", "The Server header reveals version details, helping attackers."),
    remediation: L("সংস্করণের তথ্য লুকান।", "Hide version details."),
  });
  if (powered) specs.push({
    id: "HDR-014", category: "http-header", severity: "INFO", confidence: 80,
    evidence: `X-Powered-By: ${powered}`,
    explanation: L("X-Powered-By header প্রযুক্তির তথ্য ফাঁস করে।", "X-Powered-By discloses technology details."),
    remediation: L("Header-টি সরিয়ে দিন।", "Remove the header."),
  });

  return makeResult("web-headers", { kind: "header", value: "pasted-headers" }, specs, {
    headerCount: String(h.size),
    cookieCount: String((h.get("set-cookie") ?? []).length),
    cors: acao ? "present" : "absent",
  });
}

/* ---------------- DNS record paste analysis ---------------- */

export function analyzeDnsRecords(text: string): AnalysisResult {
  if (!text.trim()) throw new Error("empty");
  if (text.length > 256 * 1024) throw new Error("too-large");
  const specs: FindingSpec[] = [];
  const lower = text.toLowerCase();
  const hasSpf = /v=spf1/.test(lower);
  const hasDmarc = /v=dmarc1/.test(lower);
  const hasDkim = /v=dkim1/.test(lower) || /_domainkey/.test(lower);
  if (!hasSpf && !hasDmarc && !hasDkim) throw new Error("no-dns-record");

  if (hasSpf) {
    const spfLine = text.split(/\r?\n/).find((l) => /v=spf1/i.test(l)) ?? "";
    if (/(?:^|\s)\+all\b/.test(spfLine)) specs.push({
      id: "DNS-001", category: "dns-spf", severity: "HIGH", confidence: 95,
      evidence: spfLine.trim(),
      explanation: L("SPF-এ +all আছে — যে কেউ এই domain থেকে মেইল পাঠাতে পারে বলে ঘোষণা করা হয়েছে।", "SPF contains +all — anyone is authorized to send mail for this domain."),
      remediation: L("-all (hard fail) ব্যবহার করুন।", "Use -all (hard fail)."),
    });
    else if (/(?:^|\s)\?all\b/.test(spfLine)) specs.push({
      id: "DNS-002", category: "dns-spf", severity: "MEDIUM", confidence: 90,
      evidence: spfLine.trim(),
      explanation: L("SPF-এ ?all (neutral) — কার্যকর সুরক্ষা দেয় না।", "SPF uses ?all (neutral) — it gives no real protection."),
      remediation: L("~all বা -all ব্যবহার করুন।", "Use ~all or -all."),
    });
    else if (!/(?:^|\s)[-~]all\b/.test(spfLine)) specs.push({
      id: "DNS-003", category: "dns-spf", severity: "MEDIUM", confidence: 85,
      evidence: spfLine.trim(),
      explanation: L("SPF record-এ all mechanism নেই — policy অসম্পূর্ণ।", "The SPF record has no all mechanism — the policy is incomplete."),
      remediation: L("শেষে -all যোগ করুন।", "End the record with -all."),
    });
    const lookups = (spfLine.match(/\b(?:include|a|mx|ptr|exists|redirect)\b/g) ?? []).length;
    if (lookups > 10) specs.push({
      id: "DNS-004", category: "dns-spf", severity: "MEDIUM", confidence: 80,
      evidence: `SPF DNS lookups ≈ ${lookups}`,
      explanation: L("SPF-এ ১০টির বেশি DNS lookup — সীমা ছাড়ালে SPF ব্যর্থ হয়।", "More than 10 SPF DNS lookups — SPF fails beyond the limit."),
      remediation: L("include কমিয়ে lookup ১০-এর নিচে আনুন।", "Reduce includes to stay under 10 lookups."),
    });
  }

  if (hasDmarc) {
    const line = text.split(/\r?\n/).find((l) => /v=dmarc1/i.test(l)) ?? "";
    const policy = /p\s*=\s*(none|quarantine|reject)/i.exec(line)?.[1]?.toLowerCase();
    if (!policy) specs.push({
      id: "DNS-005", category: "dns-dmarc", severity: "HIGH", confidence: 90,
      evidence: line.trim(),
      explanation: L("DMARC record-এ p= policy নেই — recordটি কার্যকর নয়।", "The DMARC record has no p= policy — it is not effective."),
      remediation: L("p=quarantine বা p=reject দিন।", "Set p=quarantine or p=reject."),
    });
    else if (policy === "none") specs.push({
      id: "DNS-006", category: "dns-dmarc", severity: "MEDIUM", confidence: 95,
      evidence: line.trim(),
      explanation: L("DMARC p=none — শুধু পর্যবেক্ষণ, ভুয়া মেইল আটকায় না।", "DMARC p=none — monitoring only; spoofed mail is not blocked."),
      remediation: L("রিপোর্ট দেখে ধাপে ধাপে p=quarantine, তারপর p=reject করুন।", "After reviewing reports, move to p=quarantine, then p=reject."),
    });
    if (!/rua\s*=/.test(line)) specs.push({
      id: "DNS-007", category: "dns-dmarc", severity: "LOW", confidence: 85,
      evidence: line.trim(),
      explanation: L("DMARC-এ rua রিপোর্ট ঠিকানা নেই — কে ভুয়া মেইল পাঠাচ্ছে জানা যাবে না।", "No DMARC rua reporting address — spoofing stays invisible."),
      remediation: L("rua=mailto:… যোগ করুন।", "Add rua=mailto:…."),
    });
    const pct = /pct\s*=\s*(\d+)/i.exec(line);
    if (pct && Number(pct[1]) < 100) specs.push({
      id: "DNS-008", category: "dns-dmarc", severity: "LOW", confidence: 90,
      evidence: line.trim(),
      explanation: L(`DMARC pct=${pct[1]} — policy আংশিক মেইলে लागू হয়।`, `DMARC pct=${pct[1]} — the policy applies to only part of the mail.`),
      remediation: L("pct=100 করুন।", "Set pct=100."),
    });
  }

  if (hasDkim) {
    const line = text.split(/\r?\n/).find((l) => /v=dkim1/i.test(l)) ?? "";
    if (/t\s*=\s*y/.test(line)) specs.push({
      id: "DNS-009", category: "dns-dkim", severity: "MEDIUM", confidence: 90,
      evidence: line.trim().slice(0, 200),
      explanation: L("DKIM t=y (testing mode) — যাচাই ব্যর্থ হলেও মেইল গৃহীত হয়।", "DKIM t=y (testing mode) — mail is accepted even if verification fails."),
      remediation: L("পরীক্ষা শেষে t=y সরান।", "Remove t=y after testing."),
    });
    const p = /p\s*=\s*([A-Za-z0-9+/=]*)/.exec(line)?.[1] ?? "";
    if (line && p.length > 0 && p.length < 200) specs.push({
      id: "DNS-010", category: "dns-dkim", severity: "MEDIUM", confidence: 70,
      evidence: "DKIM public key is short (possibly 1024-bit or smaller)",
      explanation: L("DKIM key ছোট মনে হচ্ছে — 2048-bit সুপারিশ করা হয়।", "The DKIM key looks short — 2048-bit is recommended."),
      remediation: L("2048-bit DKIM key ব্যবহার করুন।", "Use a 2048-bit DKIM key."),
    });
    if (line && p.length === 0) specs.push({
      id: "DNS-011", category: "dns-dkim", severity: "HIGH", confidence: 90,
      evidence: line.trim().slice(0, 200),
      explanation: L("DKIM p= খালি — key প্রত্যাহার করা হয়েছে, signature যাচাই হবে না।", "DKIM p= is empty — the key is revoked and signatures cannot verify."),
      remediation: L("নতুন selector-এ সক্রিয় key প্রকাশ করুন।", "Publish an active key under a new selector."),
    });
  }

  return makeResult("web-dns-records", { kind: "record", value: "pasted-dns-records" }, specs, {
    spf: hasSpf ? "present" : "absent",
    dmarc: hasDmarc ? "present" : "absent",
    dkim: hasDkim ? "present" : "absent",
  });
}

/* ---------------- File signature / metadata ---------------- */

export interface FileTypeInfo { type: string; exts: string[]; executable: boolean }

const SIGNATURES: Array<{ bytes: number[]; mask?: number[]; info: FileTypeInfo }> = [
  { bytes: [0x7f, 0x45, 0x4c, 0x46], info: { type: "ELF executable", exts: ["elf", "so", "bin"], executable: true } },
  { bytes: [0x4d, 0x5a], info: { type: "Windows PE executable (EXE/DLL)", exts: ["exe", "dll", "sys"], executable: true } },
  { bytes: [0x50, 0x4b, 0x03, 0x04], info: { type: "ZIP archive (may be APK/JAR/DOCX)", exts: ["zip", "apk", "jar", "docx", "xlsx", "pptx", "epub"], executable: false } },
  { bytes: [0x25, 0x50, 0x44, 0x46], info: { type: "PDF document", exts: ["pdf"], executable: false } },
  { bytes: [0x89, 0x50, 0x4e, 0x47], info: { type: "PNG image", exts: ["png"], executable: false } },
  { bytes: [0xff, 0xd8, 0xff], info: { type: "JPEG image", exts: ["jpg", "jpeg"], executable: false } },
  { bytes: [0x47, 0x49, 0x46, 0x38], info: { type: "GIF image", exts: ["gif"], executable: false } },
  { bytes: [0x42, 0x4d], info: { type: "BMP image", exts: ["bmp"], executable: false } },
  { bytes: [0x64, 0x65, 0x78, 0x0a], info: { type: "Android DEX bytecode", exts: ["dex"], executable: true } },
  { bytes: [0x1f, 0x8b], info: { type: "gzip archive", exts: ["gz", "tgz"], executable: false } },
  { bytes: [0x52, 0x61, 0x72, 0x21], info: { type: "RAR archive", exts: ["rar"], executable: false } },
  { bytes: [0x37, 0x7a, 0xbc, 0xaf], info: { type: "7z archive", exts: ["7z"], executable: false } },
  { bytes: [0x49, 0x44, 0x33], info: { type: "MP3 audio", exts: ["mp3"], executable: false } },
  { bytes: [0x53, 0x51, 0x4c, 0x69, 0x74, 0x65], info: { type: "SQLite database", exts: ["db", "sqlite", "sqlite3"], executable: false } },
  { bytes: [0x00, 0x61, 0x73, 0x6d], info: { type: "WebAssembly module", exts: ["wasm"], executable: true } },
  { bytes: [0xca, 0xfe, 0xba, 0xbe], info: { type: "Java class file", exts: ["class"], executable: true } },
];

export function detectFileType(head: Uint8Array): FileTypeInfo {
  if (head.length >= 12 &&
      head[4] === 0x66 && head[5] === 0x74 && head[6] === 0x79 && head[7] === 0x70) {
    return { type: "MP4/MOV video", exts: ["mp4", "mov", "m4v"], executable: false };
  }
  if (head.length >= 12 &&
      head[0] === 0x52 && head[1] === 0x49 && head[2] === 0x46 && head[3] === 0x46 &&
      head[8] === 0x57 && head[9] === 0x45 && head[10] === 0x42 && head[11] === 0x50) {
    return { type: "WebP image", exts: ["webp"], executable: false };
  }
  if (head.length >= 2 && head[0] === 0x23 && head[1] === 0x21) {
    return { type: "Script (shebang)", exts: ["sh", "bash", "py", "pl", "rb"], executable: true };
  }
  for (const sig of SIGNATURES) {
    if (head.length >= sig.bytes.length &&
        sig.bytes.every((b, i) => head[i] === b)) return sig.info;
  }
  const sample = head.slice(0, 512);
  const printable = sample.length > 0 &&
    sample.every((b) => b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127) || b >= 128);
  if (printable) return { type: "Text file", exts: ["txt", "md", "json", "csv", "log", "xml", "html"], executable: false };
  return { type: "Unknown binary", exts: [], executable: false };
}

export function analyzeFileMetadata(
  name: string, size: number, mime: string, head: Uint8Array,
): AnalysisResult {
  const info = detectFileType(head);
  const ext = (name.split(".").pop() ?? "").toLowerCase();
  const specs: FindingSpec[] = [];
  const knownExt = ext && name.includes(".");
  if (knownExt && info.exts.length > 0 && !info.exts.includes(ext)) {
    specs.push({
      id: "BIN-001", category: "file-identity",
      severity: info.executable ? "HIGH" : "MEDIUM", confidence: 95,
      evidence: `${name}: signature says "${info.type}", extension is ".${ext}"`,
      explanation: L(
        `ফাইলের নামের ধরন আর আসল ধরন মিলছে না — আসলে এটি ${info.type}। নাম বদলে লুকানোর কৌশল হতে পারে। শুধু এটাই malware প্রমাণ নয়।`,
        `The file name does not match its real type — it is actually ${info.type}. This can be a disguise trick. A mismatch alone is not proof of malware.`),
      remediation: L(
        "পাঠানো ব্যক্তিকে নিশ্চিত না করে ফাইলটি খুলবেন/চালাবেন না।",
        "Do not open or run it until you trust the sender."),
    });
  }
  const parts = name.toLowerCase().split(".");
  if (parts.length >= 3) {
    const secondLast = parts[parts.length - 2];
    const harmless = ["jpg", "jpeg", "png", "gif", "pdf", "txt", "doc", "mp4"];
    if (harmless.includes(secondLast) && info.executable) {
      specs.push({
        id: "BIN-002", category: "file-identity", severity: "HIGH", confidence: 90,
        evidence: `${name}: double extension hides an executable type`,
        explanation: L(
          "নামে double extension আছে — ছবি/নথির মতো দেখিয়ে executable লুকানো হয়েছে।",
          "A double extension disguises an executable as an image/document."),
        remediation: L("ফাইলটি চালাবেন না।", "Do not run this file."),
      });
    }
  }
  if (info.executable && knownExt && info.exts.includes(ext)) {
    specs.push({
      id: "BIN-003", category: "file-identity", severity: "INFO", confidence: 95,
      evidence: `${name}: ${info.type}`,
      explanation: L(
        `এটি একটি executable ধরনের ফাইল (${info.type})। অপরিচিত উৎস হলে ঝুঁকি আছে।`,
        `This is an executable-type file (${info.type}). Unknown sources are risky.`),
      remediation: L("শুধু বিশ্বস্ত উৎসের ফাইল চালান।", "Only run files from trusted sources."),
    });
  }
  return makeResult("web-file-metadata", { kind: "file", value: name }, specs, {
    detectedType: info.type,
    sizeBytes: String(size),
    declaredMime: mime || "unknown",
    extension: knownExt ? ext : "none",
  });
}

/* ---------------- Hash compare helper ---------------- */

export function compareHash(computed: string, expected: string): "match" | "mismatch" | "malformed" | "none" {
  const exp = expected.trim().toLowerCase().replace(/\s+/g, "");
  if (!exp) return "none";
  if (!/^[0-9a-f]+$/.test(exp) || exp.length !== computed.length) return "malformed";
  return exp === computed.toLowerCase() ? "match" : "mismatch";
}
