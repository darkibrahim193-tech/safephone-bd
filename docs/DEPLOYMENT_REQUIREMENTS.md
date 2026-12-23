# Deployment Requirements for True Multi-Tenancy

Not implemented (no backend exists). A production multi-tenant
deployment requires, at minimum: an authenticated backend that
resolves tenant context from server-side sessions (never from
client-supplied tenant IDs); tenant-scoped database queries with
row-level security or equivalent; server-enforced RBAC/ABAC on
every endpoint including exports and background jobs; encrypted
storage and transport; server-side audit retention; invitation
delivery; SSO/OIDC/SAML via a real identity provider; rate
limiting and abuse controls at the edge; backups and incident
response. GitHub Pages is a static frontend host only and must
never be presented as a secure multi-tenant backend. Until such a
backend exists and is independently tested, SafePhone BD
enterprise features are local-first application-layer controls.
