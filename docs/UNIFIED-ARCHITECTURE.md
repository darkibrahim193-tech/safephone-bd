# Unified Architecture (Phase 22)

SafePhone BD 2.0.0 is a local-first monorepo. No module requires a
server, account, paid API or LLM. This document records the module
boundaries and contracts verified in the Phase 22 baseline audit.

## Modules and dependency direction

```
Android (Kotlin/Compose) ──JNI──> Rust core ──┐
        │                      C++ binary     │
        │                      Go network     │
        └── shared schema (schema/result.schema.json, v1.0.0)
Web/PWA (TypeScript) ──WASM──> Rust core      │
        ├── analyzers (16 languages, own-parser AST + taint/data-flow)
        ├── intel / sbom / supply / api / forensics / plugins / risk
        └── plugin Worker sandbox (third-party code)
tools/plugin-cli (Python stdlib) — plugin authoring
tools/secret-scan.py, tools/generate-sbom.mjs — repo hygiene
```

- Dependencies point inward: UI layers depend on engines and the
  shared schema; engines never depend on UI. No circular imports in
  `web/src` (verified by module graph inspection, Phase 22).
- Rust, C++ and Go engines are zero/low-dependency by design
  (Rust: no crates; Go: stdlib only; C++: stdlib only). The web app
  has zero npm dependencies; TypeScript is compiled with Node's
  built-in type stripping.
- Android third-party dependencies are AndroidX/Compose only
  (see the generated SBOM). Versionless BOM-managed artifacts
  (e.g. material3) and test-only junit are not captured by the
  manifest parser — a documented SBOM limitation.

## Contracts

- **Finding schema** (`schema/result.schema.json`, schemaVersion
  1.0.0, independent of product version): every producer emits
  `findingId`, `scannerId` (module), category, severity, confidence,
  reference (affected asset/component), redacted evidence,
  BN/EN explanation + remediation, `engineVersion`. Optional,
  backward-compatible extensions: `verification`
  (CONFIRMED/POTENTIAL), `cwe`, `intel` (CVE/CVSS/KEV from imported
  datasets only), `priority`, and since Phase 22
  `firstDetectedAt`/`lastDetectedAt` (ISO 8601 UTC, set by
  registers that persist findings).
- **Evidence rule**: secrets, passwords, tokens and private keys
  must never appear in evidence/explanation/reference; producers
  redact, the schema validator self-tests redaction, and the risk
  register re-redacts on ingest and load.
- **Intel API v1** and **Plugin SDK 1.0.0** are independent
  versioned contracts; host compatibility is checked against
  product version 2.0.0.
- **Error handling**: parsers throw typed, user-safe errors or count
  rejected records; corrupt stored state degrades to an empty store,
  never a crash loop. No module logs user content.

## Storage

- Android: AES-256-GCM encrypted storage with an Android Keystore
  key; backup disabled (`allowBackup=false`), cleartext disabled.
- Web: localStorage keys `sp-lang`, `sp-history` (time/tool/count
  only), `sp-intel`, `sp-forensics` (hashes/metadata/custody — never
  evidence bytes), `sp-plugins`, `sp-plugin-data:*`, `sp-risk`,
  `sp-risk-role`. Web data is **not encrypted at rest** (documented
  limitation). The privacy card offers "Delete all SafePhone data
  stored in this browser" (Phase 22), removing every `sp-*` key.
- No SQLite/database server is used; local-first files and
  localStorage only. Nothing is uploaded automatically. The only
  network paths are user-triggered: live DNS-over-HTTPS (web, two
  named providers, CSP-restricted) and the Android live
  DNS/TLS/HTTP check.

## Security boundaries

- Web UI renders user content with `textContent` only (no
  innerHTML); CSP meta restricts script/connect/worker sources;
  `referrer: no-referrer` (Phase 22). Hosting must additionally send
  `frame-ancestors` and HSTS headers (cannot be set via meta) —
  see RELEASE.md.
- Third-party plugins run only in a Blob Web Worker with network
  APIs removed, permission-gated input, timeouts and output schema
  validation. Browser Worker isolation, not an OS sandbox.
- Active API testing requires explicit authorization, an
  exact-origin allowlist and a separate destructive flag;
  private/metadata targets are blocked by default.
- Service worker precaches same-origin static assets only; its
  cache name is a content hash stamped at build time (Phase 22),
  so updates cannot serve a stale shell.
