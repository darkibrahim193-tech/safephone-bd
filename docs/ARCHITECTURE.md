# SafePhone BD — Architecture

Developer: DARK IBRAHIM. Version 2.0.0. This is the short map; the
full design record is [../ARCHITECTURE.md](../ARCHITECTURE.md) and
[UNIFIED-ARCHITECTURE.md](UNIFIED-ARCHITECTURE.md).

## Components

- **Web App / PWA** (`web/`, TypeScript, zero runtime dependencies):
  31 security tools, 16 own-lexer/parser/AST language analyzers,
  a 196-rule infrastructure/configuration analyzer, Universal
  Scanner, reports (JSON/SARIF/CSV/HTML/PDF), offline-first service
  worker. Analysis runs locally in the browser; scanned code is
  never executed or uploaded.
- **Android app** (`app/`, Kotlin/Jetpack Compose, package
  `com.darkibrahim.safephone`, min API 26, target API 36):
  on-device app/permission auditing and security tools. Permissions:
  `QUERY_ALL_PACKAGES` and `INTERNET` (internet only for
  user-tapped live DNS/TLS/HTTP checks).
- **Rust core** (`rust-engine/`): shared security primitives,
  compiled to WASM for the PWA and JNI for Android.
- **Go engine** (`go-engine/`): native live network checks.
- **C++ engine** (`cpp-engine/`): native binary inspection.
- **Server/CLI/SDK** (`server/`, `tools/safephone-cli/`, `sdk/`):
  self-hosted server, command-line scanner, TypeScript and Python
  SDKs over the same engines.
- **Ownership tooling** (`tools/ownership/`): copyright-header,
  manifest, checksum and signature verification. See
  [OWNERSHIP-AND-SIGNING.md](OWNERSHIP-AND-SIGNING.md).

## Data flow and privacy boundary

Local analysis by default. The only network operations are
explicitly user-triggered live checks and optional user-pressed
threat-intelligence sync (CISA KEV); OSV/NVD/GHSA are import-only.
No analytics, no account, no source-code upload, no LLM/AI features.
See [PRIVACY.md](PRIVACY.md) and [OFFLINE-MODE.md](OFFLINE-MODE.md).

## Honest boundaries

Analyzers use bounded own parsers, not compiler frontends: all 16
languages are PARTIALLY SUPPORTED (see
[LANGUAGE-SUPPORT-MATRIX.md](LANGUAGE-SUPPORT-MATRIX.md)). Shipped
threat-intelligence data is empty until the user imports a dataset.
Android runtime and release signing are not yet device-verified.

---

© DARK IBRAHIM — All Rights Reserved. SafePhone BD v2.0.0 · License: CUSTOM-PROPRIETARY.
