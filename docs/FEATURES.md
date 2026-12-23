# SafePhone BD — Feature Inventory

Developer: DARK IBRAHIM. Version 2.0.0. Status labels are evidence
based: a feature is "Implemented" only where code and tests exist
in this repository. Full regression at the current commit:
5,304 checks passing (Web/PWA, server, CLI, SDKs).

## Implemented

- Web App/PWA with **31 security tools** (Bengali/English), grouped
  navigation, search/filters, favorites/recent persistence.
- **16 language analyzers** with own lexer/parser/AST and taint/
  data-flow rules: Java (51 rules), Kotlin (60), JavaScript/
  TypeScript (66), Python (66), PHP (80), Go (66), C/C++ (71),
  Rust (77), C# (105), Swift (99), Dart (113), Ruby (126),
  SQL (126), Bash/POSIX Shell (89). Secrets are redacted in
  evidence and reports. Scanned code is never executed.
- **Infrastructure analyzer**: 196 rules over Dockerfile/Compose,
  Kubernetes/RBAC/NetworkPolicy, Terraform, CloudFormation, Bicep
  subset, Ansible, Helm, CI definitions, cloud IAM configuration,
  SBOM and image archives. Static only; nothing is deployed.
- **Universal Scanner**: evidence-based project detection,
  mixed-language routing, incremental caching, cancellation,
  duplicate correlation, transparent risk scoring, unified
  JSON/SARIF 2.1.0/CSV/HTML/PDF reports with ownership watermark.
- **Offline-first PWA**: classification registry (30 verified
  offline / 5 partial / 4 online-required / 2 blocked of 41 rows),
  connectivity indicator, NOT CHECKED gating for live operations,
  service-worker offline relaunch, local history with migration,
  corruption handling, caps and export.
- Optional user-pressed CISA KEV threat-intel sync with validation;
  OSV/NVD/GHSA import-only. Shipped intel data is empty by design.
- Developer Center, copyright/license panel, tamper-evident
  attribution status, footer watermark, S-Monogram icon set.
- CLI scanner, self-hosted server, TypeScript/Python SDKs,
  VS Code extension, plugin tooling.
- Ownership system: proprietary LICENSE, 221 source headers,
  COPYRIGHT-MANIFEST.json (485+ files, SHA-256), third-party
  notices, release checksums, Ed25519 manifest sign/verify tooling.

## Partially implemented

- All 16 language analyzers: PARTIALLY SUPPORTED — bounded parsers,
  not compiler frontends, no full semantic/type resolution.
- Android app: source complete for its scope (Compose UI, native
  engines, About/attribution) but **not compile/device verified**
  in the current environment; no signed release APK exists.
- DNS/Intel/API/Lab tools: local parts work offline, live
  operations require internet and are labelled NOT CHECKED offline.
- SARIF output: structural validation only (official validator
  unavailable offline).
- Crypto/PQC readiness analysis exists; ML-KEM, ML-DSA, SLH-DSA,
  ChaCha20-Poly1305 and Argon2id are **not** implemented.
- Enterprise/fleet/DR workspaces exist in Web; fleet/DR require a
  server connection (online-required).

## Planned (not implemented)

- Signed Android release APK/AAB with the developer's own keystore,
  real-device (Redmi 14C class) verification.
- Legal review of the proprietary LICENSE before public
  distribution.
- CI execution on GitHub (workflows exist, not yet run).
- Real scam-blocklist/threat-intel datasets.
- PowerShell analyzer (evaluated as strongest next candidate;
  not started). Android ports of remaining web workspaces,
  BiometricPrompt/WebAuthn enrollment, tablet layout.

## Unsupported / permanently excluded

- LLM/AI/chatbot features and model downloads — permanently
  excluded by developer decision.
- Executing scanned code, scripts or containers; deploying scanned
  infrastructure; automatic source-code upload.
- Fake/demo findings, fabricated CVEs or statistics.
- OSI-approved open-source licensing — this project is
  source-available proprietary (see ../LICENSE).

---

© DARK IBRAHIM — All Rights Reserved. SafePhone BD v2.0.0 · License: CUSTOM-PROPRIETARY.
