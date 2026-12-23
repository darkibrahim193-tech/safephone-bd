# SafePhone BD — Roadmap

Developer: DARK IBRAHIM. Current version: 2.0.0.
Phases 1–60 are complete as a local build (Phase 41 was skipped by
the developer; numbering was not changed). There is no Phase 61;
remaining work is release hardening, not new feature phases.

## Before any public release (blockers)

1. Legal review of the proprietary LICENSE (governing-law clause is
   intentionally omitted until review).
2. Developer's own Android release keystore + Ed25519 manifest key:
   generation, offline backup, published fingerprints/public key.
3. Android release build (APK/AAB) + install/launch/offline test on
   a real device (Redmi 14C class), launcher icon check.
4. GitHub repository creation and first CI execution (workflows
   exist locally; publication needs the developer's explicit
   approval of destination and visibility).
5. PWA hosting decision (separate approval from repository
   publication).

## Planned after release hardening

- Real scam-blocklist / threat-intelligence datasets (currently
  shipped empty, import/sync only).
- PowerShell analyzer (strongest evaluated candidate; not started).
- Android parity for remaining web workspaces, BiometricPrompt and
  WebAuthn enrollment, tablet layout.
- Bundle lazy-loading to reduce PWA startup size (measured, not yet
  done; no performance claim is made).
- Post-quantum algorithms (ML-KEM/ML-DSA/SLH-DSA) only when a
  trusted, auditable implementation path exists; currently not
  implemented and not claimed.

## Permanently excluded

- LLM/AI/chatbot features and model downloads.
- Executing scanned code/containers, automatic source upload,
  mandatory paid APIs or cloud accounts.
- Fake findings, fabricated CVEs/statistics, demo functionality
  presented as real.
- Open-source relicensing without the developer's explicit decision;
  the project is source-available proprietary (see ../LICENSE).

---

© DARK IBRAHIM — All Rights Reserved. SafePhone BD v2.0.0 · License: CUSTOM-PROPRIETARY.
