# Contributing to SafePhone BD

Developer and maintainer: DARK IBRAHIM.

SafePhone BD is currently developed locally and has not been
publicly released. It is copyright (c) 2026 DARK IBRAHIM under a
custom proprietary license (`CUSTOM-PROPRIETARY`, see
[LICENSE](LICENSE)) — free personal use, but commercial use,
redistribution and derivative distributions require the owner's
prior written permission. It is not an open-source project and
contributions are not accepted under open-source terms. If you want
to contribute, contact the maintainer first (Telegram:
[@Hunter_1B4H14](https://t.me/Hunter_1B4H14)) so written terms are
agreed before you invest work. Copyright headers on first-party
source files and developer attribution must be preserved.

## Ground rules for any future contribution

- **Honesty over marketing.** No fabricated findings, statistics,
  CVEs, benchmarks or capabilities. Partial features are labelled
  partial; unavailable features are labelled unavailable.
- **Local-first and privacy-first.** Scanned code is never executed
  or uploaded. No analytics, telemetry, mandatory cloud or paid API.
  No LLM/AI features.
- **Secrets are always redacted** in evidence, reports, logs and UI.
  Test fixtures must use synthetic secrets only.
- **Bengali and English** for all user-visible text. Tool internals
  (code, menus, CLI output) are English-only.
- **Tests before claims.** Every rule needs a positive and a safe
  negative fixture; run the relevant suites in `web/` (see
  [docs/TESTING.md](docs/TESTING.md)) and report exact counts.
  Never disable a failing test to make a suite pass.
- **No dead controls.** Every visible button must work or be
  removed/labelled unavailable.
- **Design system.** Follow [docs/DESIGN-SYSTEM.md](docs/DESIGN-SYSTEM.md):
  matte black/charcoal, restrained blood-red accent, flat surfaces,
  no neon glow or decorative gradients.
- **Authorized use only.** Security checks run only on files and
  targets the user supplies and is authorized to test.

## Development setup

Web/PWA (zero npm dependencies, Node >= 22.13):

```bash
cd web
node build.mjs
node test-tools.mjs
```

Android: JDK 17 + Android SDK 36, `./gradlew testDebugUnitTest
assembleDebug`. Native engines: see `rust-engine/`, `cpp-engine/`,
`go-engine/` READMEs/build scripts.

## Reporting bugs

Use the channel in [SECURITY.md](SECURITY.md) for security issues.
For ordinary bugs, include the component, steps, expected vs actual
behavior, and a synthetic fixture — never real secrets or personal
data.

---

© DARK IBRAHIM — All Rights Reserved. SafePhone BD v2.0.0 · License: CUSTOM-PROPRIETARY.
