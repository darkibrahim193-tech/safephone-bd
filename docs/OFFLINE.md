# SafePhone BD — Offline-First Architecture

Developer: DARK IBRAHIM · Version 2.0.0 · Part of Phase 60 (final
roadmap phase; no Phase 61).

SafePhone BD is offline-first: local analysis is the default, the
network is used only for operations the user explicitly starts, and
an unavailable online check is reported as **NOT CHECKED** — never
as safe. This document states exactly what works offline, what
needs internet, and what is still blocked. No 100% offline claim is
made.

## Summary (বাংলা)

- 31টি tool-এর 25টি সম্পূর্ণ অফলাইনে চলে (VERIFIED OFFLINE),
  4টি আংশিক (DNS, Threat Intelligence, API, Lab — লোকাল অংশ
  অফলাইনে, live/active অংশে internet), 2টি online-required
  (Fleet ও DR server connect)।
- Universal Scanner, 16 ভাষার analyzer, 196-rule infrastructure
  analyzer, report export, scan ইতিহাস — সব লোকালে; scan path-এ
  network call শূন্য (test দিয়ে প্রমাণিত)।
- Threat intel shipped অবস্থায় খালি। CISA KEV শুধু বোতাম চাপলে
  sync হয়; OSV/NVD/GHSA file import-ভিত্তিক। অফলাইনে শেষ লোকাল
  database ব্যবহৃত হয় এবং তার বয়স দেখানো হয়।
- Android runtime/airplane-mode test এই পরিবেশে হয়নি (BLOCKED) —
  আসল ফোনে যাচাই বাকি।

## Classification

The live registry is `web/src/offline.ts` (`OFFLINE_FEATURES`,
41 rows: 31 tools + 10 cross-cutting features) and is rendered in
the app under **Offline capabilities** (sidebar / Settings /
connectivity pill). Counts: VERIFIED OFFLINE 30, PARTIALLY
OFFLINE 5, ONLINE REQUIRED 4, NOT IMPLEMENTED 0, BLOCKED 2.

- **VERIFIED OFFLINE** — whole workflow on-device, no network call
  (audited call sites + zero-network scan test + CDP offline E2E).
- **PARTIALLY OFFLINE** — local core works offline; a named
  live/active/refresh operation needs internet (DNS live lookup,
  intel refresh, API active request, lab active check, intel sync).
- **ONLINE REQUIRED** — fleet/DR server connection, live DNS (DoH),
  developer external links.
- **BLOCKED** — Android device scan and Android live check: designed
  local/user-pressed, but no Java/Gradle/device in the build
  environment, so runtime and airplane-mode behavior are unverified.

Language analyzers are own-parser AST engines (PARTIALLY SUPPORTED
for semantic depth); offline classification describes network
dependence, not analysis depth. Dependency advisories come only
from the local intelligence database; when it is empty or stale the
UI says so instead of implying safety.

## Connectivity UX

Topbar pill + sidebar state, driven by `navigator.onLine` and
`online`/`offline` events only (no polling). States: Online,
Offline, Syncing, Intel outdated, each with "local analysis ready"
where true. The browser signal reports interface state, not proven
internet reachability — the UI states this. Green is never used for
an unperformed check: online is neutral, offline/stale is amber,
syncing pulses (disabled under `prefers-reduced-motion`).

Online-only buttons (live DNS, API send, lab active, fleet/DR
connect, KEV sync) are disabled offline with a NOT CHECKED
explanation, and their handlers re-check the gate. Local operations
stay enabled. Returning online re-enables them (retry path).

## Threat-intelligence synchronization

Optional and user-initiated only; nothing syncs automatically.

| Source | Mode | Why |
|---|---|---|
| CISA KEV | Fetch on button press | Official JSON feed: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` |
| OSV | File import | Bulk data is per-ecosystem ZIP archives; direct browser sync unreliable |
| NVD | File import | API rate limits/API key; browser CORS unreliable |
| GHSA | File import | API requires authentication; no token is stored in the app |

Sync validates before merging: online gate, 30 s timeout
(AbortController), 16 MB size cap (declared and actual), JSON
parse, expected dataset format, non-empty records. Malformed or
oversized payloads merge nothing. Merges dedupe by record id
(existing `IntelStore` semantics), and source, dataset version,
SHA-256, fetch timestamp and record counts are recorded. Freshness
uses the newest source-update/import date; older than 30 days is
labelled outdated with its age. Offline, the last local database is
used and labelled with its age; the shipped database is empty and
the UI says advisory checks have not run.

Sync is verified with mocked-fetch tests (valid, malformed,
wrong-format, oversized, HTTP error, timeout, offline,
import-only). A live fetch of the CISA feed was **not** performed
from the test environment, so live endpoint/CORS behavior in a
given browser remains to be confirmed by the user pressing sync;
failure leaves the local database unchanged and is reported
honestly.

## Local storage

Web/PWA platform databases are `localStorage` (app stores,
`sp-*` keys) and IndexedDB (`safephone-bd-crypto` key store).
SQLite does not exist in the browser and is not faked; Android and
the optional self-hosted server have their own storage (server
SQLite was audited in Phase 59).

- Scan history schema v2 (`{version, entries}`), migrated from the
  v1 bare array on first load. Entries keep only
  `at`/`tool`/`findings`; evidence, source and secret-shaped extra
  fields are stripped. Cap: 50 entries / 64 KB, oldest evicted.
  Corrupted payloads reset safely with a visible notice.
- History export (JSON) and full local-data deletion (all `sp-*`
  local/session keys, service-worker caches, crypto IndexedDB,
  in-memory intel/cache) are in the Offline section and dashboard.
- Universal-scan incremental cache entries expire after 30 days and
  are re-redacted/shape-validated on load (Phase 59).
- No passwords, API secrets or private keys are stored in
  plaintext by the offline features; the identity token lives in
  `sessionStorage` only and is removed by clear-data.

## PWA / service worker

- Valid manifest (standalone, any + maskable icons, matte theme).
- App-shell + static-asset precache, including `offline.js`;
  completeness is test-asserted.
- Cache name is stamped with a content hash at build time; a new
  version activates, purges every older `safephone-bd-*` cache,
  and the UI shows an update note.
- Runtime policy: only same-origin GET requests are served from
  cache. Cross-origin requests (DoH, intel sync, active tests) and
  non-GET requests always go to the network and are never cached,
  so no auth secret, sensitive API response or intelligence payload
  can be replayed as current data.
- Offline navigation falls back to the cached app shell; uncached
  non-navigation resources return an honest 503 offline response.
- The single-file offline preview has no service worker (file://);
  its connectivity indicator and local analysis still work, and
  this limitation is stated in the report.

Verified headlessly (CDP): SW active with versioned cache, offline
emulation flips the indicator, reload renders the shell from cache
(31 tool cards), Universal Scan runs offline with redacted secret
and enabled exports, history persists and migrates, online-only
controls disable with NOT CHECKED, returning online re-enables
them, mobile 360px layout has zero overflow.

## Browser limits

The browser sandbox cannot enumerate installed apps or read
arbitrary device files — installed-app audit is Android work
(`QUERY_ALL_PACKAGES`, on-device). CORS prevents some intel sources
from syncing directly. Source code is never uploaded; network
happens only for user-pressed live checks, active tests, server
connections and intel sync. No telemetry, no background network,
no polling.

## Android

Permissions are minimal: `QUERY_ALL_PACKAGES` (on-device installed
-app audit) and `INTERNET` (only the user-pressed live DNS/TLS/HTTP
check, stated in the manifest). Backup and cleartext are disabled,
with a network security config. Android runtime, launcher,
airplane-mode and ARM64 device behavior are **BLOCKED** in this
environment (no Java/Gradle/adb/emulator) and must be verified on
the Redmi 14C before any Android offline claim is made.

## Resource behavior

Bounded scan limits, cooperative cancellation and incremental
caching come from the Universal Scanner (Phase 57/59). Connectivity
uses events only — no timers, no background service, no added
native runtime. Measured numbers are in
`OFFLINE-FIRST-REPORT.md` (deliverables folder).
