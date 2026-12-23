# Lab Isolation Architecture (Phase 32)

Workspace separation in SafePhone BD is **application-layer data
separation inside the app**: each workspace owns its allowlist,
authorizations, datasets, test cases, validations, executions,
baselines, approvals and audit log, and records from one workspace
are never read by another (test-asserted).

It is explicitly **not** operating-system isolation, a virtual
machine, a container, a sandbox or a separate process, and no such
claim is made anywhere in the UI, reports or documentation.

## Controls

- Local roles: administrator (authorize/cleanup), researcher
  (manage/execute/export), auditor/viewer (read-only). Roles are
  application-layer profiles, not server-enforced authorization.
- Resource limits per workspace profile: executions, active
  requests, timeout, dataset bytes; hard caps in `LAB_LIMITS`.
- Input size caps (2 MiB), evidence redaction, hash-chained audit.
- Cancellation and timeout handling for test-case runs; a
  synchronous analysis already running cannot be force-killed in
  the browser (stated, not faked).
- Safe cleanup preserves datasets, baselines, validations and
  audit history.
- Storage is browser localStorage JSON, not SQLite. Tampered
  custom test cases are dropped on load.
