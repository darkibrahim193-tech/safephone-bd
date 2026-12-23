# SafePhone BD — Privacy & Data Retention / গোপনীয়তা ও ডেটা সংরক্ষণ

Developer: DARK IBRAHIM · Version 2.0.0 · Local-first by design.
The Android-specific policy is in `../PRIVACY.md`; this page covers
the web/PWA data flows (audited Phase 59).

## English

### What leaves your device
- **Scanned source code, files, findings, reports and secrets never
  leave the device.** All analyzers run locally; the scan engines
  contain no network API (asserted by tests).
- The only network calls are ones **you tap**: the live DNS check
  sends the domain you typed to the DNS-over-HTTPS provider you
  selected (Cloudflare or Google), and live header/TLS checks fetch
  the URL you supplied. Nothing runs in the background.
- There is no analytics, advertising, tracker or telemetry.

### What is stored locally (web/PWA)
- `localStorage` keys prefixed `sp-`: language/theme, favorites and
  recent tools, scan history (time, tool, finding count only),
  imported threat-intel datasets, and per-module records you create
  (risk/SOC/research/enterprise local records).
- `sp-universal-cache`: incremental-scan cache — file paths, content
  hashes and findings with **redacted evidence only**, capped at
  2 MiB / 1000 entries, **expires after 30 days**. Tampered or
  corrupted cache entries are re-redacted/dropped on load.
- `sessionStorage` `sp-identity-token`: local identity session
  token, gone when the tab session ends.
- IndexedDB `safephone-bd-crypto`: keys you explicitly create in the
  crypto tool (WebCrypto; private keys stay in the browser).
- Service-worker cache `safephone-bd-*`: the app's own static files
  for offline use. No user data or report downloads are cached.

### Deleting your data
Settings → **Delete all local data** removes all of the above:
`sp-*` local/session keys, service-worker caches, and the crypto
IndexedDB, and drops in-memory copies so cleared findings cannot
re-persist. Exported reports are files you chose to download;
delete them like any file. Reports may contain file paths and
redacted evidence lines — treat them as sensitive and share only
by your own explicit action.

### Retention summary
History keeps the last 20 entries. The universal cache expires in
30 days. Everything else stays until you delete it or clear site
data. The self-hosted server (optional, your own machine) stores
its database locally with parameterized SQLite, WAL mode, and
optional AES-256-GCM encrypted backups; it never receives scanned
source code from the web app.

## বাংলা

### কোন ডেটা ডিভাইসের বাইরে যায়
- **Scan করা source code, file, finding, report বা secret কখনো
  ডিভাইসের বাইরে যায় না।** সব analyzer লোকালেই চলে; scan
  engine-এ কোনো network API নেই (test দিয়ে যাচাই করা)।
- Network call শুধু **তুমি নিজে tap করলে**: live DNS check-এ
  তোমার লেখা domain তোমার বাছাই করা DNS provider-এর কাছে যায়,
  live header/TLS check তোমার দেওয়া URL আনে। Background-এ কিছু
  চলে না।
- কোনো analytics, বিজ্ঞাপন, tracker বা telemetry নেই।

### লোকালে যা থাকে (web/PWA)
- `sp-` দিয়ে শুরু `localStorage` key: ভাষা/theme, favorite ও
  recent tool, scan history (শুধু সময়, tool, finding সংখ্যা),
  import করা threat-intel, আর তোমার তৈরি module record।
- `sp-universal-cache`: incremental scan-এর cache — file path,
  content hash আর **ঢাকা (redacted) evidence**সহ finding,
  সর্বোচ্চ 2 MiB / 1000 entry, **30 দিনে expire** হয়। নষ্ট বা
  বদলানো cache load-এর সময় আবার redact/বাদ হয়।
- `sessionStorage`-এ `sp-identity-token`: local identity session
  token, tab বন্ধ হলেই শেষ।
- IndexedDB `safephone-bd-crypto`: crypto tool-এ তুমি নিজে
  বানানো key (browser-এর ভিতরেই থাকে)।
- Service-worker cache `safephone-bd-*`: offline ব্যবহারের জন্য
  app-এর নিজের static file। User data বা report cache হয় না।

### ডেটা মোছা
Settings → **সব local data মুছুন** দিলে উপরের সব মুছে যায়:
`sp-*` local/session key, service-worker cache, crypto
IndexedDB, আর memory-তে থাকা copy-ও — যাতে মোছা finding আবার
ফিরে না আসে। Export করা report তোমার download করা file; সাধারণ
file-এর মতোই মুছতে হয়। Report-এ file path আর redacted evidence
থাকতে পারে — সংবেদনশীল ধরে নিজের সিদ্ধান্ত ছাড়া share করো না।

### সংরক্ষণের সারাংশ
History শেষ 20টা থাকে। Universal cache 30 দিনে expire হয়।
বাকি সব তুমি না মোছা পর্যন্ত থাকে। Self-hosted server (ঐচ্ছিক,
নিজের machine-এ) database লোকালেই রাখে; web app থেকে scan করা
source code সেখানে কখনো যায় না।
