# Security Regression Testing (Phase 32)

A baseline stores a previously verified finding reference, its
category, severity, state (open/resolved) and evidence hash, with
a full revalidation history. Revalidation re-runs the approved
safe check for that category against fresh supplied evidence:

- `confirmed` while open -> `still-open`
- `confirmed` after resolved -> `regression` (state reopens)
- `not-reproduced` -> `resolved` (the only path to resolved)
- `inconclusive` / `not-tested` -> state unchanged; a finding is
  never auto-resolved without successful verification

Regression runs accept per-category inputs; baselines without
supplied input are reported `not-tested`, not skipped silently.
Evidence history is preserved in validations and baseline history.
Phase 30 automation exposes `lab.regression-run`, `lab.revalidate`
and `lab.aggregate` (safe-local only, fail-closed without the lab
store, approval gates remain available in workflows). Scheduled
execution happens only while the app is open; there is no
background testing.
