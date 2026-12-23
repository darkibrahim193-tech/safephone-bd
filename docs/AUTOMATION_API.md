# Automation Internal API

`createAutomationApi(store)` exposes a typed in-app API. No network
endpoints are exposed; every call takes an actor `{id, role}` and is
authorized and validated by the engine.

- `listActions()` / `listWorkflows()` / `listPlaybooks()`
- `registerWorkflow(actor, workflowJson)`
- `runWorkflow(actor, workflowId, input, {idempotencyKey})`
- `cancelRun(actor, runId)` / `runStatus(runId)` / `history()`
- `enqueue(actor, workflowId, input, {priority, idempotencyKey,
  maxAttempts})` / `processQueue(concurrency)`
- `ingestEvent(actor, event)` / `listEvents()`
- `pendingApprovals()` / `decideApproval(actor, id, decision, reason)`
- `summary()` (dashboard counts from persisted records)
- `verifyAudit()` (hash-chain integrity)

Inputs are size-capped (8 MiB) and never persisted; outputs are
bounded and secret-redacted before persistence.
