# Enterprise Architecture (Phase 35)

SafePhone BD has **no backend/server**. Phase 35 adds a local-first
enterprise administration engine (`web/src/enterprise.ts`) used
identically by the Web/PWA UI, the CLI (`safephone enterprise …`)
and the TypeScript/Python SDKs. One central authorization service
(`EnterpriseStore.authorize/require`) makes every decision; there
are no scattered UI-only checks.

**This is application-layer local enforcement, not secure cloud
multi-tenancy and not backend-enforced authorization.** Anyone
with device or browser-storage access can edit local data and
bypass checks. See `DEPLOYMENT_REQUIREMENTS.md` for what a real
multi-tenant backend must provide.

Implemented: organizations, workspaces, teams, projects, members,
invitations, RBAC (8 roles) + ABAC (restricted/confidential
projects, explicit denies, time-bound break-glass grants), tenant
policies, tenant-scoped records/search/cache/export, access
reviews, approval workflows with separation of duties, dormant
detection, hash-chained audit, local rate limits/quotas, job
tenant-context propagation, versioned local migration.

Planned/blocked (needs backend): server-side tenant isolation,
SSO/OIDC/SAML, server-enforced RBAC, email invitations, cross-
device sync, server audit retention. Personal/free local mode is
unchanged and never requires an organization.
