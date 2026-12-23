# Multi-Tenant Architecture (local model)

Tenancy hierarchy: Organization → Workspace → Project; Teams group
members across projects. Every tenant record carries `orgId`;
search, list, cache keys (`orgId::key`), exports and audit are
tenant-filtered in the engine. A caller-supplied tenant ID grants
nothing: membership is validated against stored member records on
every operation, and cross-tenant object access returns
`not-found` (no existence leak).

Isolation boundary honesty: namespaces are enforced by application
code over local storage (localStorage JSON / CLI state file). This
prevents accidental cross-tenant access through the app, CLI and
SDK, and is covered by isolation/IDOR tests. It does not resist a
person who can edit the underlying storage. True tenant isolation
requires a backend resolving tenant context from an authenticated
server session and enforcing it in database queries.
