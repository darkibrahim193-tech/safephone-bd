/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Offline-first (Phase 60 completion) — unit/integration tests.
// Classification registry completeness, connectivity gating, history
// storage hardening/migration/corruption, intel sync with mocked
// fetch (valid/malformed/oversized/timeout/offline/import-only),
// zero-network scan path, SW/manifest static policy, i18n keys.
// Run after `node build.mjs` (imports dist/).
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  OFFLINE_FEATURES, INTEL_SYNC_SOURCES, connectivityState,
  gateOnlineOperation, parseHistory, serializeHistory, capHistory,
  historyExportJson, storageUsageBytes, formatBytes, intelFreshness,
  offlineClassCounts, syncIntelSource, HISTORY_MAX_ENTRIES,
} from "./dist/offline.js";
import { IntelStore } from "./dist/intel.js";
import { runUniversalScan } from "./dist/universal.js";

const here = dirname(fileURLToPath(import.meta.url));
let pass = 0, fail = 0;
const check = (name, cond, detail = "") => {
  console.log(`${cond ? "OK  " : "FAIL"} ${name}${detail ? " — " + detail : ""}`);
  cond ? pass++ : fail++;
};

/* --- classification registry --- */
const TOOL_IDS = ["url", "headers", "cert", "dns", "source", "hash",
  "file", "password", "priority", "intel", "api", "forensics",
  "supply", "plugins", "risk", "research", "soc", "identity",
  "crypto", "network", "malware", "cloud", "automation", "secintel",
  "lab", "devws", "release", "enterprise", "fleet", "dr", "report"];
const toolRows = OFFLINE_FEATURES.filter((f) => f.toolId);
check("all 31 tools classified exactly once",
  toolRows.length === 31
  && JSON.stringify(toolRows.map((f) => f.toolId).sort())
    === JSON.stringify([...TOOL_IDS].sort()));
const CLASSES = ["VERIFIED_OFFLINE", "PARTIALLY_OFFLINE",
  "ONLINE_REQUIRED", "NOT_IMPLEMENTED", "BLOCKED"];
check("every feature has a valid class + BN/EN name and note",
  OFFLINE_FEATURES.every((f) => CLASSES.includes(f.status)
    && f.name.bn && f.name.en && f.note.bn && f.note.en));
const counts = offlineClassCounts();
check("counts: 25 verified tools, fleet/dr online-required",
  toolRows.filter((f) => f.status === "VERIFIED_OFFLINE").length === 25
  && toolRows.find((f) => f.toolId === "fleet").status === "ONLINE_REQUIRED"
  && toolRows.find((f) => f.toolId === "dr").status === "ONLINE_REQUIRED"
  && ["dns", "intel", "api", "lab"].every((id) =>
    toolRows.find((f) => f.toolId === id).status === "PARTIALLY_OFFLINE"),
  JSON.stringify(counts));
check("no 100% offline claim in registry (online/blocked rows exist)",
  counts.ONLINE_REQUIRED >= 3 && counts.BLOCKED >= 2);
check("feature ids unique",
  new Set(OFFLINE_FEATURES.map((f) => f.id)).size === OFFLINE_FEATURES.length);

/* --- connectivity + gating --- */
check("offline state: warn tone, local analysis available",
  connectivityState({ online: false, intel: "empty" }).primary === "offline"
  && connectivityState({ online: false, intel: "empty" }).tone === "warn"
  && connectivityState({ online: false, intel: "empty" })
    .localAnalysisAvailable === true);
check("online+fresh is neutral (no green for unperformed check)",
  connectivityState({ online: true, intel: "fresh" }).tone === "neutral");
check("online+stale intel warns",
  connectivityState({ online: true, intel: "stale" }).labelKey
    === "connIntelStale");
check("syncing state wins",
  connectivityState({ online: true, syncing: true, intel: "fresh" })
    .primary === "syncing");
check("gate: offline => NOT_CHECKED, never safe/pass",
  gateOnlineOperation(false).allowed === false
  && gateOnlineOperation(false).verdict === "NOT_CHECKED"
  && gateOnlineOperation(true).allowed === true);

/* --- history storage --- */
const v1 = JSON.stringify([
  { at: "2026-12-23T10:00:00Z", tool: "source", findings: 3,
    evidence: "api_key=SHOULD-NOT-SURVIVE", secret: "x" },
  { at: "bad-date", tool: "url", findings: 1 },
  { at: "2026-12-23T11:00:00Z", tool: "dns", findings: -5 },
]);
const migrated = parseHistory(v1);
check("v1 history migrates, bad rows dropped, findings clamped",
  migrated.migrated && migrated.entries.length === 2
  && migrated.entries[1].findings === 0);
check("stored history never keeps evidence/secret fields",
  !JSON.stringify(migrated.entries).includes("SHOULD-NOT-SURVIVE")
  && Object.keys(migrated.entries[0]).sort().join(",")
    === "at,findings,tool");
const roundTrip = parseHistory(serializeHistory(migrated.entries));
check("v2 serialize/parse round-trip",
  !roundTrip.corrupted && !roundTrip.migrated
  && roundTrip.entries.length === 2);
check("corrupted JSON resets safely with flag",
  parseHistory("{not json").corrupted
  && parseHistory("{not json").entries.length === 0
  && parseHistory('{"version":99,"entries":[]}').corrupted
  && parseHistory(null).entries.length === 0
  && !parseHistory(null).corrupted);
const many = Array.from({ length: 200 }, (_, i) => ({
  at: "2026-12-23T10:00:00Z", tool: "source", findings: i,
}));
check("history capped at max entries (oldest evicted)",
  capHistory(many).length === HISTORY_MAX_ENTRIES
  && capHistory(many)[0].findings === 0);
const exported = historyExportJson(migrated.entries, "2026-12-24T00:00:00Z");
check("history export is labelled JSON without secrets",
  JSON.parse(exported).kind === "scan-history"
  && !exported.includes("SHOULD-NOT-SURVIVE"));
check("storage usage + format",
  storageUsageBytes([["sp-a", "1234"]]) === (4 + 4) * 2
  && formatBytes(512) === "512 B"
  && formatBytes(2048) === "2.0 KB");

/* --- intel freshness --- */
check("freshness: empty shipped DB labelled empty",
  intelFreshness([]).state === "empty");
const meta = (importedAt, sourceUpdatedAt) => ({
  name: "x", format: "kev", version: "1", importedAt,
  sourceUpdatedAt, recordCount: 1, kevCount: 1, indicatorCount: 0,
  rejected: 0, duplicates: 0, sha256: "0".repeat(64),
});
check("freshness: recent fresh, old stale with age",
  intelFreshness([meta("2026-12-23T00:00:00Z", "2026-12-22T00:00:00Z")],
    new Date("2026-12-24T00:00:00Z")).state === "fresh"
  && intelFreshness([meta("2026-10-01T00:00:00Z", "2026-10-01T00:00:00Z")],
    new Date("2026-12-24T00:00:00Z")).state === "stale");

/* --- intel sync (mocked fetch; fixtures only, clearly test data) --- */
const kevFixture = JSON.stringify({
  title: "CISA Catalog of Known Exploited Vulnerabilities (TEST FIXTURE)",
  catalogVersion: "2099.01.01", dateReleased: "2026-12-23T00:00:00Z",
  count: 1,
  vulnerabilities: [{
    cveID: "CVE-2099-0001", vendorProject: "FixtureVendor",
    product: "FixtureProduct", vulnerabilityName: "Fixture issue",
    dateAdded: "2026-12-23", shortDescription: "Test fixture record.",
    requiredAction: "Apply fixture update.", dueDate: "2027-01-01",
    knownRansomwareCampaignUse: "Unknown", cwes: ["CWE-79"],
  }],
});
const kev = INTEL_SYNC_SOURCES.find((s) => s.id === "kev");
check("sync sources: KEV fetch, OSV/NVD/GHSA import-only with reasons",
  kev.mode === "fetch" && kev.url.startsWith("https://www.cisa.gov/")
  && INTEL_SYNC_SOURCES.filter((s) => s.mode === "import-only").length === 3
  && INTEL_SYNC_SOURCES.every((s) => s.reason.bn && s.reason.en));
const okFetch = async () => ({
  ok: true, status: 200,
  headers: { get: () => String(kevFixture.length) },
  text: async () => kevFixture,
});
{
  const store = new IntelStore();
  const res = await syncIntelSource(kev, store, okFetch, { online: true });
  check("sync ok: validated, merged, hash+version recorded",
    res.status === "ok" && res.records === 1 && store.size === 1
    && /^[0-9a-f]{64}$/.test(res.sha256)
    && res.datasetVersion === "2099.01.01"
    && store.stats().datasets[0].name === "CISA KEV");
  const again = await syncIntelSource(kev, store, okFetch, { online: true });
  check("re-sync dedupes (no duplicate records)",
    again.status === "ok" && store.size === 1);
}
{
  const store = new IntelStore();
  let called = 0;
  const res = await syncIntelSource(kev, store,
    async () => { called++; return okFetch(); }, { online: false });
  check("sync offline: not attempted, DB unchanged, not labelled current",
    res.status === "offline" && called === 0 && store.size === 0);
}
{
  const store = new IntelStore();
  const bad = await syncIntelSource(kev, store, async () => ({
    ok: true, status: 200, headers: { get: () => null },
    text: async () => "{broken json",
  }), { online: true });
  const wrong = await syncIntelSource(kev, store, async () => ({
    ok: true, status: 200, headers: { get: () => null },
    text: async () => JSON.stringify({ hello: "world" }),
  }), { online: true });
  check("sync malformed/wrong-format rejected, nothing merged",
    bad.status === "invalid" && wrong.status === "invalid"
    && store.size === 0);
}
{
  const store = new IntelStore();
  const big = await syncIntelSource(kev, store, async () => ({
    ok: true, status: 200,
    headers: { get: () => "99999999" },
    text: async () => kevFixture,
  }), { online: true, maxBytes: 1024 });
  const http = await syncIntelSource(kev, store, async () => ({
    ok: false, status: 503, headers: { get: () => null },
    text: async () => "",
  }), { online: true });
  check("sync oversized + HTTP error handled, nothing merged",
    big.status === "too-large" && http.status === "http-error"
    && store.size === 0);
}
{
  const store = new IntelStore();
  const slow = await syncIntelSource(kev, store,
    () => new Promise(() => {}), { online: true, timeoutMs: 30 });
  check("sync timeout handled, DB unchanged",
    slow.status === "timeout" && store.size === 0);
  const osv = INTEL_SYNC_SOURCES.find((s) => s.id === "osv");
  const imp = await syncIntelSource(osv, store, okFetch, { online: true });
  check("import-only source never fetches",
    imp.status === "import-only" && store.size === 0);
}

/* --- zero-network scan path --- */
{
  let fetchCalls = 0;
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => { fetchCalls++; throw new Error("net"); };
  try {
    const result = await runUniversalScan([
      { name: "app.py", text: "import os\nos.system(user_input)\n" },
      { name: "Dockerfile", text: "FROM node:latest\nUSER root\n" },
      { name: "q.sql", text: "SELECT * FROM t WHERE id = '1' OR 1=1;\n" },
    ], {});
    check("universal scan offline: findings produced, zero fetch calls",
      fetchCalls === 0 && result.findings.length > 0,
      `findings=${result.findings.length} fetch=${fetchCalls}`);
  } finally {
    globalThis.fetch = originalFetch;
  }
}

/* --- static policy: SW, manifest, build lists, i18n, no polling --- */
const sw = readFileSync(join(here, "public/sw.js"), "utf8");
check("SW precaches offline.js + navigation fallback + cross-origin bypass",
  sw.includes('"offline.js"') && sw.includes('mode === "navigate"')
  && sw.includes("url.origin !== self.location.origin")
  && sw.includes('method !== "GET"'));
const manifest = JSON.parse(
  readFileSync(join(here, "public/manifest.webmanifest"), "utf8"));
check("manifest valid: standalone, maskable+any icons, theme",
  manifest.display === "standalone"
  && manifest.icons.some((i) => i.purpose === "maskable")
  && manifest.icons.some((i) => i.sizes === "192x192")
  && manifest.theme_color === "#0b0c0d");
const build = readFileSync(join(here, "build.mjs"), "utf8");
const preview = readFileSync(join(here, "build-preview.mjs"), "utf8");
check("build + preview include offline module",
  build.includes('"offline"') && preview.includes('"offline"'));
const main = readFileSync(join(here, "src/main.ts"), "utf8");
check("no interval polling for connectivity (events only)",
  !/setInterval\([^)]*(online|connectiv)/i.test(main)
  && main.includes('addEventListener("online"')
  && main.includes('addEventListener("offline"'));
check("online ops gated in UI (dns/api/lab/fleet/dr/sync)",
  ["liveDnsBtn", "apiSendBtn", "labActiveBtn", "fleetConnectBtn",
    "drConnectBtn", "intelSyncKevBtn"].every((id) =>
    main.includes(`"${id}"`))
  && main.includes("gateOnlineOperation(isOnline())"));
const i18n = readFileSync(join(here, "src/i18n-ui.ts"), "utf8");
const KEYS = ["navOffline", "connOnline", "connOffline", "connSyncing",
  "connIntelStale", "connNotChecked", "offlineTitle", "offlineSub",
  "offlineMatrixTitle", "offlineStorageTitle", "offlineIntelTitle",
  "offlineIntelEmpty", "offlineIntelSyncKev", "offlineLimits",
  "settingsOffline"];
check("i18n BN+EN present for offline keys",
  KEYS.every((k) => new RegExp(`${k}: \\{ bn: "[^"]+", en: "[^"]+" \\}`)
    .test(i18n)));
const html = readFileSync(join(here, "index.html"), "utf8");
check("offline view + conn pill + sidebar entry in HTML",
  html.includes('id="view-offline"') && html.includes('id="connPill"')
  && html.includes('id="sideOfflineBtn"')
  && html.includes('id="offlineMatrix"'));

console.log(`\noffline: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);
