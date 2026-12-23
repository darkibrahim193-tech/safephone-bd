# SafePhone BD — Testing Guide (Phase 60)

Developer: DARK IBRAHIM. Version 2.0.0, local only. Nothing here
deploys, publishes, or contacts a live service. Scanned fixture
code is never executed.

## Run everything (web + server + CLI/LSP + SDK)

```bash
cd web && node build.mjs
for t in test-wasm test-tools test-analyzers test-design \
    test-premium test-phase40 test-a11y-pwa test-responsive \
    test-phase42 test-phase43 test-phase44 test-phase45 \
    test-phase46 test-phase47 test-phase48 test-phase49 \
    test-phase50 test-phase51 test-phase52 test-phase53 \
    test-phase54 test-phase55 test-phase56 test-phase57 \
    test-phase58 test-phase59 test-phase60; do node "$t.mjs" || exit 1; done
cd ..
node server/test-server.mjs
node tools/safephone-cli/test-cli.mjs
python3 -m unittest discover -s sdk/python -p "test_*.py"
python3 tools/plugin-cli/test_plugin_cli.py
python3 tools/secret-scan.py
```

Headless UI QA (needs a Chromium binary; labelled SKIP, not a
pass, when absent):

```bash
cd web && node test-phase58-ui.mjs "" /tmp/safephone-shots
node test-phase60-ui.mjs "" /tmp/safephone-shots
```

Typecheck (TypeScript via npx; web has zero npm dependencies):

```bash
cd web && npx -p typescript tsc -p tsconfig.json
```

Offline single-file preview:

```bash
cd web && node build-preview.mjs
```

## Suite map

| Suite | Covers | Baseline (Phase 58) |
|---|---|---|
| test-tools | 31 web tools | 1027 |
| test-analyzers | legacy analyzer registry | 88 |
| test-design / test-premium / test-phase40 | UI design system | 102 / 43 / 43 |
| test-a11y-pwa | accessibility + PWA | 35 |
| test-responsive | overflow 360–1440 + in-page smoke | all OK |
| test-phase42…55 | 16 language AST analyzers | 128…258 each |
| test-phase56 | infrastructure (196 rules) | 294 |
| test-phase57 | universal scanner | 98 |
| test-phase58 | E2E: every analyzer via universal engine, security fixtures, determinism/cancel/concurrent/incremental, report schemas, benchmarks | 133 |
| test-phase58-ui | headless Chromium: startup, console errors, BN/EN, Universal UI, SW offline, manifest, a11y DOM sample | 14 |
| test-phase60 / test-phase60-ui | design reconstruction, contrast, i18n parity, release docs, click-through | 63 / 16 |
| server/test-server | self-hosted server/fleet/BCDR | 102 |
| tools/safephone-cli/test-cli | CLI + LSP | 48 |
| sdk/python, tools/plugin-cli | Python SDK / plugin CLI | 3 / 9 |

## CI

`.github/workflows/web.yml` runs the full web regression set,
server/CLI/SDK, secret scan, SBOM, and an ARM64 job
(`ubuntu-24.04-arm`, core suites). Other workflows: `build.yml`
(Android APK + Rust/C++), `native.yml` (C++/Go), `rust.yml`,
`pages.yml` (manual only, approval required — GitHub Pages is
static hosting; no backend runs there), `release-candidate.yml`
(manual, no publish). CI execution requires a push, which needs
the developer's explicit approval; until then CI status is
NOT RUN, never claimed green.

## Honest limits

- Android runtime (startup/navigation/crash/ARM64 device) is
  NOT TESTED in environments without Java/Gradle/adb/emulator;
  static manifest/Gradle/source audit only. Real-device test on
  the developer's Redmi 14C is still pending.
- Rust `cargo test`, Go `go test`, C++ native tests need their
  toolchains; absent toolchain = NOT RUN, stated in reports.
- SARIF validation is structural (offline), not the official
  validator. Coverage is not measured unless a report says so.
- Shipped threat-intel data is empty; dependency vulnerability
  correlation uses user-imported intel only.
