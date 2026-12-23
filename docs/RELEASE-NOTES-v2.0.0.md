# SafePhone BD v2.0.0 — Release Notes (DRAFT, NOT PUBLISHED)

Developer: DARK IBRAHIM. These notes are prepared locally for a
future release. **Nothing has been published**: no GitHub Release,
no repository visibility change, no GitHub Pages update, no APK
distribution. Publication waits for the developer's explicit
approval, Android device verification and release signing with
the developer's own key, legal review of the license, and a CI run.

Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
© DARK IBRAHIM — All Rights Reserved. Licensed under the custom
proprietary license CUSTOM-PROPRIETARY (see LICENSE in the source
archive): free personal use; commercial use, redistribution,
republishing and derivative distributions require prior written
permission from DARK IBRAHIM. The copyright watermark is
tamper-evident, not impossible to remove. Verify downloads against
SHA256SUMS.txt; official origin requires the developer's published
checksums/signature.

## Highlights

- **31 security tools** in a local-first Web App/PWA (Bengali/English),
  plus an Android app (Kotlin/Jetpack Compose) sharing the same
  identity.
- **Universal Scanner**: whole-project scanning with evidence-based
  project detection, routing to 16 language analyzers, the
  196-rule infrastructure analyzer and dependency audit; normalized
  findings, duplicate correlation, transparent risk scoring,
  incremental caching, cancellation, and JSON/SARIF 2.1.0/CSV/HTML/
  PDF reports.
- **16 AST language analyzers** (Java, Kotlin, JavaScript,
  TypeScript, Python, PHP, Go, C, C++, Rust, C#, Swift, Dart, Ruby,
  SQL, Bash/POSIX Shell) with taint/data-flow, framework and
  dependency rules. Own parsers — honestly PARTIALLY SUPPORTED, not
  compiler frontends.
- **Infrastructure security (196 rules)**: Docker/Compose,
  Kubernetes/RBAC/NetworkPolicy, Terraform/OpenTofu, CloudFormation,
  Bicep subset, CDK/Pulumi patterns, Helm, Ansible, CI/CD
  (GitHub Actions/GitLab/Jenkins), AWS/Azure/GCP IAM and cloud
  configuration, SBOM/image metadata. Static only.
- **Privacy**: local-first, no analytics/telemetry, no LLM/AI,
  scanned code never executed or uploaded, evidence secrets always
  redacted, delete-all-local-data control.
- **Phase 60 UI reconstruction**: matte black/charcoal design
  system, restrained blood-red accent, grouped sidebar navigation,
  dedicated mobile layout with bottom navigation, analyzer overview
  table from the live registry, findings search/sort with
  CONFIRMED/POTENTIAL/OBSERVATION validation chips. The previous
  neon hero imagery and gradient cards were removed.

## Verification at preparation time

- Web/PWA test suites, server, CLI, Python SDK and plugin tests
  pass locally: 5,304 checks, 0 failures (re-verified at final
  release preparation; the Rust WASM suite adds 7 further checks).
- C++ native engine: ASan/UBSan clean (648 checks).
- Headless desktop (1440px) and mobile (360px) visual QA: no
  horizontal overflow, no console errors, Bengali/English rendering,
  offline PWA shell from service-worker cache.

## Known limitations / not included

- **No APK artifact**: the existing APK is stale and unverified on a
  real device; publishing it would be irresponsible. Android build,
  runtime and Redmi 14C-class device QA are pending (no
  Java/Gradle/Android SDK in the preparation environment).
- **License legal review pending**: the license is the custom
  proprietary CUSTOM-PROPRIETARY license (free personal use,
  source-available, not OSI-approved Open Source); independent
  legal review and a governing-law clause are still pending.
- Rust/Go native tests and CI execution have not run for this state
  (toolchains/push approval pending). GitHub Actions are pinned by
  major tag, not commit SHA (SHAs could not be verified offline).
- Shipped threat-intelligence data is empty by design; import your
  own dataset. No advisories are fabricated.
- Own bounded parsers: no full compiler semantic/type proof; SARIF
  validation is structural; post-quantum algorithms are not
  implemented; bundle is unminified (~5.4 MB) with eager imports.
- Static hosting (e.g. GitHub Pages) cannot run the optional server;
  enterprise/identity features are local-mode unless the user runs
  their own server.

## Artifacts prepared locally (not published)

Web/PWA dist ZIP, source ZIP, documentation bundle, SBOM and
SHA256SUMS are generated under the local release folder with hashes
recorded in the Phase 60 final report. Verify hashes before any
future publication.
