# API Authorization (local SDK/CLI surface)

There is no HTTP API server. The tenant-aware API surface is the
SDK/CLI operations, all taking an actor resolved from a Phase 25
session (Web) or an explicit `--actor` (CLI, local trust model)
and passing through `EnterpriseStore.require`. Object-level
authorization: records are fetched by `(orgId, recordId)` and
project/classification ABAC is re-checked; other tenants' objects
return `not-found`. Pagination is bounded (limit ≤500). Exports
require `findings:export`/`audit:export` plus tenant policy.
Background jobs carry a validated tenant context and re-validate
membership at run time, so revocation after queueing blocks
execution. Local per-actor rate limits come from tenant policy.
Errors never reveal other tenants' data. A future HTTP API must
move all of this server-side; see DEPLOYMENT_REQUIREMENTS.md.
