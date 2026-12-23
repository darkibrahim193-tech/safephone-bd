# Security Testing Laboratory (Phase 32)

SafePhone BD v2.0.0, Web/PWA 26th tool (`web/src/lab.ts`).
Deterministic, local-first. No LLM, no generative AI, no chatbot,
no mandatory paid APIs, no unauthorized testing, no destructive
default operations, no fabricated results, and untrusted samples
are never executed on the host system.

## Workspaces

A lab workspace carries a name, research objective, configuration
profile (execution/request/timeout/dataset limits), environment
metadata, lifecycle (active/paused/archived), exact-origin
allowlist, authorization records, datasets, custom test cases,
validations, executions, regression baselines, approvals and a
hash-chained audit log. Cleanup removes only old finished
executions; deletion requires archiving first. A run left pending
by a closed app is recovered as `interrupted`, never completed.

## Test modes

- **Static analysis** — Phase 28 file analysis over supplied bytes.
- **Safe local validation** — existing offline engines over supplied
  evidence/configuration text (headers, TLS, DNS, API spec, JWT,
  cloud/container/Kubernetes config, supply chain, policy text).
- **Controlled active testing** — one safe GET/HEAD through the
  Phase 17 guard stack to an allowlisted origin covered by an
  explicit unexpired authorization record.
- **Unsupported** — dynamic sample execution and destructive
  methods are refused and recorded as blocked, never simulated.

## Dashboard and reports

Every counter derives from persisted records; empty workspaces show
honest empty states. Reports are JSON, CSV and Markdown. PDF is
not supported by this static architecture and is not claimed.
Reports are research records, not certification or formal
penetration-testing assurance. The Android laboratory workspace is
roadmap-only.
