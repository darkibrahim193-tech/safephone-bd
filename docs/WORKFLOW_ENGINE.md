# Workflow Engine

A workflow is versioned JSON: `{id, name, version, description,
steps, trigger, enabled}`. Each step is `{id, action, input,
dependsOn, condition, timeoutMs, retries, continueOnError,
requiresApproval, approverRoles}`.

- Validation rejects unknown actions, unknown dependencies/input
  references, duplicate steps, dependency cycles, invalid timeouts,
  and retries on non-idempotent actions.
- Step inputs are literals or `{"$ref": "input.field"}` /
  `{"$ref": "steps.stepId.field"}` references resolved from the run
  input and earlier step outputs. No code is evaluated.
- Conditions are structured (`eq/ne/gt/gte/lt/lte/in/exists/truthy`
  on a reference). A missing/skipped step output never satisfies a
  condition, so conditional steps do not run on absent evidence.
- Execution is deterministic: dependency order, parallel branches
  under a concurrency limit (max 8), per-step timeout (default 60s),
  cancellation checked before steps and inside pacing waits, bounded
  retry with backoff for idempotent steps only, failure isolation
  with partial-failure status.
- Step timeouts stop waiting for a step; a synchronous analysis
  already running cannot be force-killed in the browser.
- Idempotency keys prevent duplicate runs: the same key returns the
  existing run; reuse across workflows is an error.
- Triggers: manual, schedule (next-run records evaluated while the
  app is open — no background service), and event (matching ingested
  event type enqueues the workflow).
- Workflows import/export as JSON with a SHA-256 integrity field;
  tampered imports are rejected. Built-in playbooks are immutable;
  registering an update requires a higher version.
