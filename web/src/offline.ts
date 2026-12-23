/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

import { parseDataset, STALE_AFTER_DAYS } from "./intel.js";
import type { DatasetMeta, IntelStore, MergeStats } from "./intel.js";
import type { Lang } from "./types.js";

/** Phase 60 (offline-first completion) — offline capability registry,
 * connectivity state, local-history storage hardening and optional,
 * user-initiated threat-intelligence synchronization.
 *
 * Honesty rules enforced here:
 * - A feature is VERIFIED OFFLINE only when its whole workflow runs
 *   on-device with no network call (audited call sites + tests).
 * - Online operations are never labelled safe when unavailable.
 * - Intelligence sync is user-initiated only, never automatic, and
 *   sources that cannot be fetched from a browser (auth/CORS/bulk
 *   archive formats) are marked import-only instead of fake-synced.
 * - The shipped intelligence database is EMPTY; nothing here
 *   fabricates CVE/KEV/advisory records.
 */

export type OfflineClass =
  | "VERIFIED_OFFLINE" | "PARTIALLY_OFFLINE" | "ONLINE_REQUIRED"
  | "NOT_IMPLEMENTED" | "BLOCKED";

export interface OfflineFeature {
  id: string;
  /** Tool id when this row is one of the 31 dashboard tools. */
  toolId?: string;
  name: Record<Lang, string>;
  status: OfflineClass;
  note: Record<Lang, string>;
}

const V = "VERIFIED_OFFLINE" as const;
const P = "PARTIALLY_OFFLINE" as const;
const O = "ONLINE_REQUIRED" as const;
const B = "BLOCKED" as const;

function tool(
  toolId: string, bn: string, en: string, status: OfflineClass,
  noteBn: string, noteEn: string,
): OfflineFeature {
  return {
    id: `tool-${toolId}`, toolId,
    name: { bn, en }, status, note: { bn: noteBn, en: noteEn },
  };
}

const LOCAL_NOTE = {
  bn: "সম্পূর্ণ এই ডিভাইসে চলে; কোনো network call নেই।",
  en: "Runs entirely on this device; no network call.",
};

/** Classification of every dashboard tool (31) plus cross-cutting
 * features. Order follows the dashboard TOOLS registry. */
export const OFFLINE_FEATURES: OfflineFeature[] = [
  tool("url", "URL যাচাই", "URL checker", V, LOCAL_NOTE.bn, LOCAL_NOTE.en),
  tool("headers", "Security header বিশ্লেষণ", "Security headers", V, LOCAL_NOTE.bn, LOCAL_NOTE.en),
  tool("cert", "Certificate বিশ্লেষণ", "Certificate analysis", V, LOCAL_NOTE.bn, LOCAL_NOTE.en),
  tool("dns", "DNS যাচাই", "DNS checker", P,
    "Paste করা record লোকালে বিশ্লেষণ হয়; Live DNS (DoH) lookup-এ internet লাগে।",
    "Pasted records are analyzed locally; the live DNS (DoH) lookup needs internet."),
  tool("source", "Source code scanner", "Source code scanner", V,
    "16 ভাষার AST analyzer + Universal Scan লোকালে; code execute/upload হয় না। Advisory মিল শুধু import/sync করা intel থাকলে।",
    "16-language AST analyzers + Universal Scan run locally; code is never executed or uploaded. Advisory matching needs imported/synced intel."),
  tool("hash", "Hash যাচাই", "Hash checker", V, LOCAL_NOTE.bn, LOCAL_NOTE.en),
  tool("file", "File বিশ্লেষণ", "File analysis", V, LOCAL_NOTE.bn, LOCAL_NOTE.en),
  tool("password", "Password শক্তি", "Password strength", V, LOCAL_NOTE.bn, LOCAL_NOTE.en),
  tool("priority", "Finding অগ্রাধিকার", "Findings priority", V, LOCAL_NOTE.bn, LOCAL_NOTE.en),
  tool("intel", "Threat intelligence", "Threat intelligence", P,
    "লোকাল intel database অফলাইনে কাজ করে; নতুন data পেতে file import অথবা নিজে চাপ দিয়ে sync (internet লাগে)। Shipped database খালি।",
    "The local intel database works offline; fresh data needs file import or a user-pressed sync (internet). The shipped database is empty."),
  tool("api", "API security", "API security", P,
    "Spec/JWT বিশ্লেষণ লোকালে; active request পাঠাতে target server-এ network লাগে।",
    "Spec/JWT analysis is local; sending an active request needs network to the target server."),
  tool("forensics", "Forensics", "Forensics", V, LOCAL_NOTE.bn, LOCAL_NOTE.en),
  tool("supply", "Supply chain / SBOM", "Supply chain / SBOM", V,
    "Manifest/SBOM লোকালে; vulnerability মিল শুধু লোকাল intel database থেকে।",
    "Manifest/SBOM analysis is local; vulnerability matches come only from the local intel database."),
  tool("plugins", "Plugin", "Plugins", V,
    "Plugin sandbox লোকালে; network API plugin-এর জন্য বন্ধ।",
    "Plugin sandbox is local; network APIs are blocked for plugins."),
  tool("risk", "Risk ও compliance", "Risk & compliance", V, LOCAL_NOTE.bn, LOCAL_NOTE.en),
  tool("research", "Security research", "Security research", V, LOCAL_NOTE.bn, LOCAL_NOTE.en),
  tool("soc", "SOC / Incident", "SOC / Incident", V, LOCAL_NOTE.bn, LOCAL_NOTE.en),
  tool("identity", "Identity (লোকাল account)", "Identity (local account)", V,
    "লোকাল account এই ডিভাইসেই; server authorization নয়।",
    "Local account on this device only; not server authorization."),
  tool("crypto", "Cryptography", "Cryptography", V, LOCAL_NOTE.bn, LOCAL_NOTE.en),
  tool("network", "Network defense config", "Network defense config", V,
    "Paste/import করা config লোকালে বিশ্লেষণ; live network scan browser থেকে হয় না।",
    "Pasted/imported configuration is analyzed locally; no live network scanning from the browser."),
  tool("malware", "Malware static বিশ্লেষণ", "Malware static analysis", V,
    "File কখনো execute হয় না; static বিশ্লেষণ লোকালে।",
    "Files are never executed; static analysis is local."),
  tool("cloud", "Cloud / Infrastructure config", "Cloud / Infrastructure config", V,
    "Docker/Kubernetes/Terraform/CI-CD config লোকালে; কোনো cloud account-এ connect হয় না।",
    "Docker/Kubernetes/Terraform/CI-CD configuration is analyzed locally; no cloud account connection."),
  tool("automation", "Automation / SOAR (লোকাল)", "Automation / SOAR (local)", V, LOCAL_NOTE.bn, LOCAL_NOTE.en),
  tool("secintel", "Security intelligence", "Security intelligence", V, LOCAL_NOTE.bn, LOCAL_NOTE.en),
  tool("lab", "Security testing lab", "Security testing lab", P,
    "লোকাল lab কাজ অফলাইনে; অনুমোদিত active header check-এ target-এ network লাগে।",
    "Local lab work is offline; the authorized active header check needs network to the target."),
  tool("devws", "Developer workspace", "Developer workspace", V, LOCAL_NOTE.bn, LOCAL_NOTE.en),
  tool("release", "Release engineering", "Release engineering", V, LOCAL_NOTE.bn, LOCAL_NOTE.en),
  tool("enterprise", "Enterprise (লোকাল mode)", "Enterprise (local mode)", V,
    "Local mode এই ডিভাইসে; server-enforced multi-tenancy নয়।",
    "Local mode on this device; not server-enforced multi-tenancy."),
  tool("fleet", "Fleet / deployment server", "Fleet / deployment server", O,
    "নিজের deployment server-এ connect করতে network লাগে; server না থাকলে এই অংশ unavailable, বাকি app অফলাইনে চলে।",
    "Connecting to your own deployment server needs network; without a server this part is unavailable and the rest of the app stays offline-capable."),
  tool("dr", "Disaster recovery server", "Disaster recovery server", O,
    "নিজের DR server-এ connect করতে network লাগে; বাকি app অফলাইনে চলে।",
    "Connecting to your own DR server needs network; the rest of the app stays offline-capable."),
  tool("report", "Report export", "Report export", V,
    "JSON/SARIF/CSV/HTML/PDF লোকালেই তৈরি হয়।",
    "JSON/SARIF/CSV/HTML/PDF are generated locally."),
  {
    id: "universal-scanner",
    name: { bn: "Universal Scanner (mixed project)", en: "Universal Scanner (mixed project)" },
    status: V,
    note: {
      bn: "Detection, routing, dedupe, risk, incremental cache — সব লোকালে; scan path-এ network call শূন্য (test-asserted)।",
      en: "Detection, routing, dedupe, risk and incremental cache are all local; the scan path makes zero network calls (test-asserted).",
    },
  },
  {
    id: "language-analyzers",
    name: { bn: "16 ভাষার analyzer", en: "16 language analyzers" },
    status: V,
    note: {
      bn: "নিজস্ব parser-ভিত্তিক AST; compiler-এর পূর্ণ semantic প্রমাণ নয় (PARTIALLY SUPPORTED)। Dependency advisory শুধু লোকাল intel থেকে।",
      en: "Own-parser AST engines; not full compiler semantic proof (PARTIALLY SUPPORTED). Dependency advisories come only from local intel.",
    },
  },
  {
    id: "infra-analyzer",
    name: { bn: "Infrastructure analyzer (196 rule)", en: "Infrastructure analyzer (196 rules)" },
    status: V,
    note: {
      bn: "Static config বিশ্লেষণ; deploy/connect/execute কিছুই হয় না।",
      en: "Static configuration analysis; nothing is deployed, connected to, or executed.",
    },
  },
  {
    id: "scan-history",
    name: { bn: "Scan ইতিহাস ও লোকাল storage", en: "Scan history & local storage" },
    status: V,
    note: {
      bn: "সময়/tool/finding-সংখ্যা শুধু; evidence বা secret সংরক্ষণ হয় না। Export ও মুছে ফেলা যায়।",
      en: "Time/tool/finding-count only; no evidence or secrets stored. Exportable and deletable.",
    },
  },
  {
    id: "pwa-shell",
    name: { bn: "PWA app shell (install-এর পর)", en: "PWA app shell (after install)" },
    status: V,
    note: {
      bn: "একবার load/install-এর পর service worker cache থেকে অফলাইনে খোলে; নতুন version এলে পুরনো cache মুছে যায়।",
      en: "After first load/install it opens offline from the service-worker cache; a new version purges the old cache.",
    },
  },
  {
    id: "intel-sync",
    name: { bn: "Threat intel sync (ঐচ্ছিক)", en: "Threat intel sync (optional)" },
    status: P,
    note: {
      bn: "শুধু নিজে বোতাম চাপলেই; CISA KEV browser থেকে sync হয়, OSV/NVD/GHSA file import-ভিত্তিক (auth/CORS/bulk-format সীমা)। অফলাইনে শেষ লোকাল database-ই ব্যবহৃত হয়, বয়স দেখানো হয়।",
      en: "Only when you press the button; CISA KEV syncs from the browser, OSV/NVD/GHSA are file-import based (auth/CORS/bulk-format limits). Offline, the last local database is used and its age is shown.",
    },
  },
  {
    id: "live-dns",
    name: { bn: "Live DNS lookup (DoH)", en: "Live DNS lookup (DoH)" },
    status: O,
    note: {
      bn: "User চাপলেই Google/Cloudflare DoH-তে যায়; অফলাইনে NOT CHECKED দেখায়, safe বলে না।",
      en: "Goes to Google/Cloudflare DoH only when pressed; offline it shows NOT CHECKED, never safe.",
    },
  },
  {
    id: "developer-links",
    name: { bn: "Developer profile-এর বাইরের link", en: "Developer profile external links" },
    status: O,
    note: {
      bn: "Facebook/Telegram/GitHub/website খুলতে internet লাগে; profile লেখা অফলাইনে পড়া যায়।",
      en: "Opening Facebook/Telegram/GitHub/websites needs internet; the profile text itself reads offline.",
    },
  },
  {
    id: "android-device-scan",
    name: { bn: "Android device/app scan", en: "Android device/app scan" },
    status: B,
    note: {
      bn: "Android code-এ লোকাল scan-এর design; এই পরিবেশে Java/Gradle/device না থাকায় runtime/airplane-mode test হয়নি — ফোনে যাচাই বাকি।",
      en: "Designed as on-device local scanning in the Android code; no Java/Gradle/device here, so runtime/airplane-mode testing is pending on a real phone.",
    },
  },
  {
    id: "android-live-check",
    name: { bn: "Android live DNS/TLS/HTTP check", en: "Android live DNS/TLS/HTTP check" },
    status: B,
    note: {
      bn: "INTERNET permission শুধু user-চাপা live check-এর জন্য (manifest-এ লেখা); runtime যাচাই ফোনে বাকি।",
      en: "The INTERNET permission exists only for the user-pressed live check (stated in the manifest); runtime verification is pending on a phone.",
    },
  },
];

export function offlineClassCounts(
  features: OfflineFeature[] = OFFLINE_FEATURES,
): Record<OfflineClass, number> {
  const counts: Record<OfflineClass, number> = {
    VERIFIED_OFFLINE: 0, PARTIALLY_OFFLINE: 0, ONLINE_REQUIRED: 0,
    NOT_IMPLEMENTED: 0, BLOCKED: 0,
  };
  for (const f of features) counts[f.status]++;
  return counts;
}

/* ---------------- connectivity state ---------------- */

export type ConnectivityPrimary =
  | "syncing" | "offline" | "online";

export interface ConnectivityState {
  primary: ConnectivityPrimary;
  /** i18n-ui key for the pill label. */
  labelKey: string;
  /** Dot tone: ok only for verified local capability, never for an
   * unperformed online check. */
  tone: "ok" | "warn" | "neutral" | "busy";
  intel: "empty" | "fresh" | "stale";
  localAnalysisAvailable: true;
}

export function connectivityState(input: {
  online: boolean;
  syncing?: boolean;
  intel: "empty" | "fresh" | "stale";
}): ConnectivityState {
  if (input.syncing) {
    return {
      primary: "syncing", labelKey: "connSyncing", tone: "busy",
      intel: input.intel, localAnalysisAvailable: true,
    };
  }
  if (!input.online) {
    return {
      primary: "offline", labelKey: "connOffline", tone: "warn",
      intel: input.intel, localAnalysisAvailable: true,
    };
  }
  return {
    primary: "online",
    labelKey: input.intel === "stale" ? "connIntelStale" : "connOnline",
    tone: input.intel === "stale" ? "warn" : "neutral",
    intel: input.intel, localAnalysisAvailable: true,
  };
}

/** Gate for an online-only operation. Offline never yields a
 * "safe/pass" verdict — only an honest unavailable state. */
export function gateOnlineOperation(online: boolean): {
  allowed: boolean;
  verdict: "PROCEED" | "NOT_CHECKED";
  labelKey: string;
} {
  return online
    ? { allowed: true, verdict: "PROCEED", labelKey: "connOnline" }
    : { allowed: false, verdict: "NOT_CHECKED", labelKey: "connNotChecked" };
}

/* ---------------- scan-history storage hardening ---------------- */

export interface HistoryEntry { at: string; tool: string; findings: number }
export const HISTORY_SCHEMA_VERSION = 2;
export const HISTORY_MAX_ENTRIES = 50;
export const HISTORY_MAX_BYTES = 64 * 1024;

export function sanitizeHistoryEntry(raw: unknown): HistoryEntry | null {
  if (typeof raw !== "object" || raw === null) return null;
  const r = raw as Record<string, unknown>;
  // Only the three known fields survive — evidence/secrets/extra
  // properties from a tampered or future payload are dropped.
  if (typeof r.at !== "string" || !Number.isFinite(Date.parse(r.at))) return null;
  if (typeof r.tool !== "string" || !/^[a-z0-9-]{1,40}$/.test(r.tool)) return null;
  if (typeof r.findings !== "number" || !Number.isFinite(r.findings)) return null;
  return {
    at: new Date(r.at).toISOString(),
    tool: r.tool,
    findings: Math.max(0, Math.min(1_000_000, Math.floor(r.findings))),
  };
}

export function capHistory(entries: HistoryEntry[]): HistoryEntry[] {
  const capped = entries.slice(0, HISTORY_MAX_ENTRIES);
  while (capped.length > 1
    && JSON.stringify(capped).length > HISTORY_MAX_BYTES) capped.pop();
  return capped;
}

export interface ParsedHistory {
  entries: HistoryEntry[];
  corrupted: boolean;
  migrated: boolean;
}

/** Accepts v1 (bare array, pre-offline builds) and v2
 * ({version, entries}); anything else is reported corrupted and
 * reset to empty instead of crashing or trusting the payload. */
export function parseHistory(raw: string | null): ParsedHistory {
  if (!raw) return { entries: [], corrupted: false, migrated: false };
  let data: unknown;
  try { data = JSON.parse(raw); } catch {
    return { entries: [], corrupted: true, migrated: false };
  }
  if (Array.isArray(data)) {
    const entries = data.map(sanitizeHistoryEntry)
      .filter((e): e is HistoryEntry => Boolean(e));
    return { entries: capHistory(entries), corrupted: false, migrated: true };
  }
  if (typeof data === "object" && data !== null) {
    const obj = data as Record<string, unknown>;
    if (obj.version === HISTORY_SCHEMA_VERSION && Array.isArray(obj.entries)) {
      const entries = obj.entries.map(sanitizeHistoryEntry)
        .filter((e): e is HistoryEntry => Boolean(e));
      return { entries: capHistory(entries), corrupted: false, migrated: false };
    }
  }
  return { entries: [], corrupted: true, migrated: false };
}

export function serializeHistory(entries: HistoryEntry[]): string {
  return JSON.stringify({
    version: HISTORY_SCHEMA_VERSION,
    entries: capHistory(entries),
  });
}

export function historyExportJson(entries: HistoryEntry[], exportedAt: string): string {
  return JSON.stringify({
    app: "SafePhone BD", kind: "scan-history",
    version: HISTORY_SCHEMA_VERSION, exportedAt,
    note: "Time, tool and finding count only. No evidence, source code or secrets are stored in scan history.",
    entries: capHistory(entries),
  }, null, 2);
}

/** Byte size of stored key/value pairs (UTF-16 code units × 2 is
 * the usual localStorage accounting; reported as an estimate). */
export function storageUsageBytes(pairs: Array<[string, string]>): number {
  let total = 0;
  for (const [k, v] of pairs) total += (k.length + v.length) * 2;
  return total;
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

/* ---------------- threat-intelligence sync (optional) ---------------- */

export interface IntelSyncSource {
  id: "kev" | "osv" | "nvd" | "ghsa";
  name: string;
  mode: "fetch" | "import-only";
  url?: string;
  expectedFormat?: string;
  reason: Record<Lang, string>;
}

export const INTEL_SYNC_SOURCES: IntelSyncSource[] = [
  {
    id: "kev", name: "CISA KEV", mode: "fetch",
    url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    expectedFormat: "kev",
    reason: {
      bn: "Official CISA KEV JSON feed; শুধু বোতাম চাপলেই download, validate করে লোকাল database-এ merge হয়।",
      en: "Official CISA KEV JSON feed; downloaded only when you press sync, validated, then merged into the local database.",
    },
  },
  {
    id: "osv", name: "OSV", mode: "import-only",
    reason: {
      bn: "OSV bulk data ecosystem-ভিত্তিক ZIP archive; browser থেকে সরাসরি sync নির্ভরযোগ্য নয় — OSV JSON file import করুন।",
      en: "OSV bulk data ships as per-ecosystem ZIP archives; direct browser sync is not reliable — import an OSV JSON file instead.",
    },
  },
  {
    id: "nvd", name: "NVD", mode: "import-only",
    reason: {
      bn: "NVD API-তে rate limit/API key লাগে এবং browser CORS নির্ভরযোগ্য নয় — NVD JSON file import করুন।",
      en: "The NVD API is rate-limited/API-key based and browser CORS is unreliable — import an NVD JSON file instead.",
    },
  },
  {
    id: "ghsa", name: "GitHub Security Advisories", mode: "import-only",
    reason: {
      bn: "GHSA API-তে authentication লাগে — advisory JSON file import করুন; token এই app-এ রাখা হয় না।",
      en: "The GHSA API requires authentication — import an advisory JSON file; no token is stored in this app.",
    },
  },
];

export type IntelSyncStatus =
  | "ok" | "offline" | "import-only" | "http-error" | "timeout"
  | "too-large" | "invalid" | "network-error";

export interface IntelSyncResult {
  status: IntelSyncStatus;
  sourceId: string;
  fetchedAt: string;
  bytes: number;
  records: number;
  merge?: MergeStats;
  sha256?: string;
  datasetVersion?: string;
  detail: string;
}

export const INTEL_SYNC_MAX_BYTES = 16 * 1024 * 1024;
export const INTEL_SYNC_TIMEOUT_MS = 30_000;

type FetchLike = (
  url: string, init?: Record<string, unknown>,
) => Promise<{
  ok: boolean; status: number;
  headers?: { get(name: string): string | null };
  text(): Promise<string>;
}>;

/** User-initiated sync of one fetch-capable source. Validates size,
 * JSON shape and dataset format before merging; a malformed or
 * oversized payload changes nothing. Never fabricates records. */
export async function syncIntelSource(
  source: IntelSyncSource,
  store: IntelStore,
  fetchFn: FetchLike,
  opts: {
    online: boolean;
    timeoutMs?: number;
    maxBytes?: number;
    now?: () => Date;
  },
): Promise<IntelSyncResult> {
  const now = opts.now ?? (() => new Date());
  const base = {
    sourceId: source.id, fetchedAt: now().toISOString(),
    bytes: 0, records: 0,
  };
  if (source.mode !== "fetch" || !source.url) {
    return { ...base, status: "import-only", detail: source.reason.en };
  }
  if (!opts.online) {
    return {
      ...base, status: "offline",
      detail: "Offline: sync not attempted. The last local intelligence database remains in use; its age is shown, and nothing is labelled current.",
    };
  }
  const maxBytes = opts.maxBytes ?? INTEL_SYNC_MAX_BYTES;
  const timeoutMs = opts.timeoutMs ?? INTEL_SYNC_TIMEOUT_MS;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const controller = typeof AbortController !== "undefined"
      ? new AbortController() : undefined;
    const timeout = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        controller?.abort();
        reject(new Error("sync-timeout"));
      }, timeoutMs);
    });
    const res = await Promise.race([
      fetchFn(source.url, {
        headers: { accept: "application/json" },
        cache: "no-store",
        ...(controller ? { signal: controller.signal } : {}),
      }),
      timeout,
    ]);
    if (!res.ok) {
      return { ...base, status: "http-error", detail: `HTTP ${res.status}` };
    }
    const declared = Number(res.headers?.get("content-length") ?? 0);
    if (declared > maxBytes) {
      return {
        ...base, status: "too-large", bytes: declared,
        detail: `Declared size ${declared} exceeds ${maxBytes} byte cap; nothing merged.`,
      };
    }
    const text = await res.text();
    const bytes = new TextEncoder().encode(text).length;
    if (bytes > maxBytes) {
      return {
        ...base, status: "too-large", bytes,
        detail: `Downloaded ${bytes} bytes exceeds ${maxBytes} byte cap; nothing merged.`,
      };
    }
    let parsed;
    try {
      parsed = parseDataset(text, source.name);
    } catch (err) {
      return {
        ...base, status: "invalid", bytes,
        detail: `Payload rejected (${err instanceof Error ? err.message : "invalid"}); nothing merged.`,
      };
    }
    if (parsed.format !== source.expectedFormat || !parsed.records.length) {
      return {
        ...base, status: "invalid", bytes,
        detail: `Payload format "${parsed.format}" with ${parsed.records.length} records does not match expected ${source.expectedFormat}; nothing merged.`,
      };
    }
    const merge = store.merge(parsed, source.name);
    return {
      ...base, status: "ok", bytes, records: parsed.records.length,
      merge, sha256: parsed.sha256, datasetVersion: parsed.datasetVersion,
      detail: `Merged ${parsed.records.length} records `
        + `(+${merge.added} new, ${merge.updated} updated, `
        + `${merge.kevEnriched} KEV-enriched, ${merge.unchanged} unchanged).`,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : "network-error";
    return {
      ...base,
      status: msg === "sync-timeout" ? "timeout" : "network-error",
      detail: msg === "sync-timeout"
        ? `Sync timed out after ${timeoutMs} ms; local database unchanged.`
        : `Sync failed (${msg}); local database unchanged.`,
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export interface IntelFreshness {
  state: "empty" | "fresh" | "stale";
  lastImportedAt?: string;
  newestSourceUpdatedAt?: string;
  ageDays?: number;
  staleAfterDays: number;
}

export function intelFreshness(
  datasets: DatasetMeta[], now: Date = new Date(),
): IntelFreshness {
  if (!datasets.length) {
    return { state: "empty", staleAfterDays: STALE_AFTER_DAYS };
  }
  const lastImportedAt = datasets.map((d) => d.importedAt).sort().pop();
  const newestSourceUpdatedAt = datasets
    .map((d) => d.sourceUpdatedAt)
    .filter((d): d is string => Boolean(d)).sort().pop();
  const reference = newestSourceUpdatedAt ?? lastImportedAt;
  const ageDays = reference
    ? Math.max(0, Math.floor(
      (now.getTime() - Date.parse(reference)) / 86400000))
    : undefined;
  return {
    state: ageDays !== undefined && ageDays <= STALE_AFTER_DAYS
      ? "fresh" : "stale",
    lastImportedAt, newestSourceUpdatedAt, ageDays,
    staleAfterDays: STALE_AFTER_DAYS,
  };
}
