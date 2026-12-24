# SafePhone BD v2.0.0 — by DARK IBRAHIM

<img src="assets/branding/play-store-icon-512.png" alt="SafePhone BD S-Monogram app icon" width="96">

Privacy-first security platform for Bangladesh: an Android app plus a
local-first Web App/PWA with **31 security tools**, real AST analyzers
for **16 languages**, a **196-rule** infrastructure/configuration
analyzer, and a Universal Scanner that runs them together on a whole
project. Bengali by default, English available. Everything runs on
your device; scanned code is never executed and never uploaded.

**Developer:** DARK IBRAHIM · Telegram: [@Hunter_1B4H14](https://t.me/Hunter_1B4H14)

> **Status: public source release, version 2.0.0.** The Web/PWA is
> built and tested (5,304 checks passing; see
> [CHANGELOG.md](CHANGELOG.md)), and GitHub Actions CI passes for the
> Web/PWA, Rust, C++/Go native, and Android debug APK builds. The
> Android app (Kotlin/Jetpack Compose, API 26+, target API 36) is
> built in CI and signed with the developer's own release key. It has
> been **installed and verified working on a real device (Redmi
> 14C)**, and the official signed APKs are published in
> [GitHub Releases](https://github.com/darkibrahim193-tech/safephone-bd/releases/tag/v2.0.0).
> Signing certificate SHA-256 fingerprint:
> `5E:0B:42:EE:A1:AF:A5:05:FD:1D:D0:39:08:2B:B0:E6:25:24:3E:12:98:D1:82:F2:AE:7F:E7:D8:75:60:2C:F7`.
> Licensed under the owner's
> custom proprietary license — *SafePhone BD — Free Personal Use,
> Source-Available Proprietary License* (`CUSTOM-PROPRIETARY`, see
> [LICENSE](LICENSE)): source is available for inspection and free
> personal use; it is not OSI-approved Open Source. Commercial use,
> redistribution, republishing and derivative distributions require
> prior written permission from DARK IBRAHIM. It is not an
> open-source license.

## What it does

- **Universal Scanner** — select files or a project ZIP; project type
  is detected from file evidence, each file is routed to the right
  analyzer, progress reflects real completed files/analyzers, and
  findings are normalized (file, line, evidence with secrets
  redacted, severity, confidence, CWE/OWASP, remediation in Bengali
  and English). Duplicate findings are correlated, risk scoring is
  explained factor by factor, and reports export as JSON, SARIF
  2.1.0, CSV, HTML and PDF. Modes: full, directory, files,
  language, config-only, dependency-only, incremental (content-hash
  cache). Scans are cancellable.
- **16 language analyzers** — Java, Kotlin, JavaScript, TypeScript,
  Python, PHP, Go, C, C++, Rust, C#, Swift, Dart, Ruby, SQL and
  Bash/POSIX Shell. Each is an own TypeScript lexer/parser producing
  a real AST with taint/data-flow tracking, framework rules and
  dependency-manifest analysis. They are **not** the upstream
  compilers (no JavaParser, Kotlin PSI, TypeScript compiler, CPython
  `ast`, Clang, rustc, Roslyn, SwiftSyntax, Dart Analyzer or Prism)
  and do not claim full semantic/type resolution — every language is
  honestly **PARTIALLY SUPPORTED**. See
  [docs/LANGUAGE-SUPPORT-MATRIX.md](docs/LANGUAGE-SUPPORT-MATRIX.md).
- **Infrastructure analyzer (196 rules)** — Dockerfile, Compose,
  Kubernetes/RBAC/NetworkPolicy, Terraform/OpenTofu, CloudFormation
  (JSON/YAML), Bicep subset, CDK/Pulumi patterns, Helm, Ansible,
  GitHub Actions/GitLab CI/Jenkins, AWS/Azure/GCP IAM and cloud
  configuration, SBOM and image metadata. Static only: nothing is
  built, deployed, pulled or connected to a cloud account.
- **31 tools** — URL/scam checking, HTTP headers, certificates, DNS,
  source analysis, hash/file integrity, password strength, risk
  prioritization, threat intelligence (import your own dataset; the
  shipped dataset is empty and no advisories are fabricated), API
  security, forensics, supply chain/SBOM, plugins, risk/compliance,
  research, SOC/IR, identity/zero-trust, cryptography/PQC readiness,
  network defense, malware analysis, cloud/container/Kubernetes,
  automation/SOAR, security intelligence, testing laboratory,
  developer workspace/CLI/LSP, release engineering, enterprise
  administration (local mode), self-hosted server/fleet, and
  disaster recovery. Partial tools state their limits in the UI;
  18 are Ready and 13 are Partial.
- **Android app** — permission audit, scam URL checker, device
  recommendations, file integrity (Rust hasher), binary structure
  check (C++ engine), encrypted local history/lists (Android
  Keystore AES-256-GCM), Bengali/English. Permissions:
  `QUERY_ALL_PACKAGES` (core app-audit function) and `INTERNET`
  (only for user-tapped live DNS/TLS/HTTP checks).
  **Device-verified on Redmi 14C and release-signed** — official
  signed APKs are in GitHub Releases; see status above.
- **No LLM/AI**: explanations are rule-based and on-device. No model,
  no API key, no analytics, no telemetry.

## Privacy

Local-first by design. The only network use is a live check the user
explicitly taps (DNS-over-HTTPS to Cloudflare/Google, or a header/TLS
check of a domain the user typed), with a warning first, plus
optional sync to the user's own self-hosted server if configured.
Source code, secrets and reports never leave the device without an
explicit user action (e.g. downloading a report). Evidence secrets
are always redacted. See [PRIVACY.md](PRIVACY.md) and
[docs/PRIVACY.md](docs/PRIVACY.md).

## Run the Web App / PWA

Zero npm dependencies; Node >= 22.13 for the build scripts.

```bash
# Fresh clone only: build the Rust WASM engine first
# (web/public/safephone_engine.wasm is not committed).
bash rust-engine/build-wasm.sh
cd web
node build.mjs          # builds web/dist (static files)
node build-preview.mjs  # single-file offline preview
```

Serve `web/dist/` with any static file server, or open the generated
single-file preview. It is a PWA (manifest + service worker, offline
shell) and is compatible with static hosting such as GitHub Pages —
which cannot run a backend; server features need the optional
self-hosted server in `server/`. Nothing is hosted by default.

## Build the Android app

Requirements: JDK 17, Android SDK platform 36, build-tools 36.0.0.
Prebuilt native libraries (arm64-v8a, x86_64) are in
`app/src/main/jniLibs/`.

```bash
chmod +x gradlew
./gradlew testDebugUnitTest assembleDebug
```

Release signing uses your own keystore via `keystore.properties`
(never commit it) or `SAFEPHONE_*` environment variables — see
`keystore.properties.example`. Without signing configuration,
`assembleRelease` produces an unsigned APK that cannot be published.

## Tests

```bash
cd web
node build.mjs
node test-tools.mjs        # and the other test-*.mjs suites
node test-phase60.mjs      # design reconstruction + release checks
```

The full suite list is in [docs/TESTING.md](docs/TESTING.md) and in
`.github/workflows/web.yml` (including an ARM64 job; GitHub Actions
CI runs on push and passes for Web/PWA, Rust, native, and the Android
debug APK build). C++ native tests run under ASan/UBSan;
Rust/Go/Android tests need their toolchains.

## Repository layout

| Path | Contents |
|---|---|
| `app/` | Android app (Kotlin/Jetpack Compose) |
| `web/` | Web App/PWA (TypeScript, zero dependencies) |
| `rust-engine/` | Rust shared core (Android JNI + WebAssembly) |
| `cpp-engine/` | C++ binary-inspection engine |
| `go-engine/` | Go network engine |
| `server/` | Optional self-hosted server |
| `sdk/`, `tools/` | Python/TS SDKs, plugin CLI |
| `schema/` | Shared result schema |
| `docs/` | 120+ design/feature documents |
| `analyzers/` | Analyzer registry metadata |

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — modules and design
- [docs/DESIGN-SYSTEM.md](docs/DESIGN-SYSTEM.md) — UI design system
- [docs/LANGUAGE-SUPPORT-MATRIX.md](docs/LANGUAGE-SUPPORT-MATRIX.md)
- [docs/UNIVERSAL-SCANNER.md](docs/UNIVERSAL-SCANNER.md)
- [docs/KNOWN-LIMITATIONS.md](docs/KNOWN-LIMITATIONS.md)
- [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md)
- [CHANGELOG.md](CHANGELOG.md) · [PRIVACY.md](PRIVACY.md)

## Programming languages (actual repository inventory)

Measured from tracked files at the current commit (lines include
tests and fixtures; see
[docs/PROGRAMMING-LANGUAGES.md](docs/PROGRAMMING-LANGUAGES.md) for
the full method and table):

- **TypeScript** — Web/PWA application and analyzers (56 files)
- **JavaScript** — tests, build and ownership tooling (64 files)
- **Kotlin** — Android app, Jetpack Compose (27 files)
- **Rust** — shared native/WASM security core (21 files)
- **Go** — native network-check engine (8 files)
- **C++** — native binary-inspection engine (3 files + header)
- **Python** — SDK and tooling (8 files)
- HTML/CSS/XML/YAML/JSON/Markdown — UI shell, Android resources,
  configuration, CI and documentation

## Release documentation

- [docs/FEATURES.md](docs/FEATURES.md) — implemented / partial /
  planned / unsupported
- [docs/INSTALLATION.md](docs/INSTALLATION.md)
- [docs/ANDROID-APK-VERIFICATION.md](docs/ANDROID-APK-VERIFICATION.md)
- [docs/OFFLINE-MODE.md](docs/OFFLINE-MODE.md) ·
  [docs/PRIVACY.md](docs/PRIVACY.md) ·
  [docs/ROADMAP.md](docs/ROADMAP.md)
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)

## Known limitations (summary)

Own bounded parsers instead of compiler frontends; no full semantic
proof; shipped threat-intelligence data is empty until the user
imports a dataset; SARIF validation is structural; post-quantum
algorithms (ML-KEM/ML-DSA/SLH-DSA) are not implemented; hosting is a
pending developer decision. The source is public, CI passes, and
the **official signed APK release (v2.0.0)** is verified working on
a real Redmi 14C.

## Copyright & license

Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
Developed by DARK IBRAHIM. SafePhone BD is an independent software
project.

SafePhone BD is distributed under a custom proprietary license
(`CUSTOM-PROPRIETARY`) — see [LICENSE](LICENSE). Free personal use is
permitted. Commercial use, redistribution, republishing (modified or
unmodified) and derivative distributions require prior written
permission from DARK IBRAHIM. Developer attribution and copyright
notices must not be removed or altered, and SafePhone BD must not be
presented as another person's original product. This is not the MIT,
Apache-2.0, GPL or BSD license.

Third-party components remain under their own licenses — see
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). Ownership records,
the machine-readable [COPYRIGHT-MANIFEST.json](COPYRIGHT-MANIFEST.json)
and release-signing/verification instructions are documented in
[docs/OWNERSHIP-AND-SIGNING.md](docs/OWNERSHIP-AND-SIGNING.md). Only a
copy whose release signature and checksums verify against values
published by DARK IBRAHIM is an official verified release.

---

© DARK IBRAHIM — All Rights Reserved. SafePhone BD v2.0.0 · License: CUSTOM-PROPRIETARY.
