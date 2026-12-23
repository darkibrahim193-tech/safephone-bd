# Known Limitations & False-Positive Guidance

- Pattern/taint-lite only: no full AST, no inter-procedural or
  cross-function data flow, no type inference. Sanitizers the
  analyzer cannot see may cause false positives; obfuscated or
  indirect flows cause false negatives.
- A finding means "review this line", not "proven exploitable".
  Check whether untrusted input can really reach the sink and
  whether validation/escaping exists nearby.
- Clean-code fixtures guard common safe patterns (parameterized
  queries, textContent, shell=False, snprintf, etc.), but no
  fixture set is complete.
- Dependency audit: built-in vulnerability DB is intentionally
  empty (no invented entries). Import a JSON DB
  `{updatedAt, entries:[{name, affected, id, severity}]}` to match
  known-vulnerable versions; check its freshness date.
- ZIP: stored/deflate only; nested archives rejected.
- Android app does not yet embed the source scanner UI; the
  analyzer interface is Android-compatible via the shared schema.
- Enterprise Administration (Phase 35) is local-first
  application-layer enforcement only: no backend, no secure cloud
  multi-tenancy, no SSO/OIDC/SAML, no server-enforced RBAC.
  Anyone with device/browser-storage access can bypass local
  checks. See docs/DEPLOYMENT_REQUIREMENTS.md.
- Self-hosted server (Phase 36) exists and is integration-tested
  locally, but nothing is deployed: Profile B is implemented,
  Profile C partial (single node), Profile D distributed not
  supported (SQLite single-writer). Docker/Podman images were
  statically validated only — no container runtime in the dev
  VM. No SSO/OIDC/SAML, no Android Device Owner features, no
  in-app enrollment screen yet. See docs/SELF_HOSTED_INSTALLATION.md.
