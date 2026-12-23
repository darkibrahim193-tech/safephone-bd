# Controlled Web Security Lab (Phase 32)

Safe local validation covers security headers, TLS configuration,
cookie security, CORS, authentication configuration, authorization
policy text, input-validation configuration, session cookies, API
schema and common OWASP misconfigurations from supplied evidence.

Controlled active testing is deliberately narrow:

- Explicit authorization record (scope, authorizer, expiry,
  revocable) **and** exact-origin allowlist entry are both required;
  either alone is insufficient (test-asserted).
- Safe GET/HEAD only. POST/PUT/PATCH/DELETE are not implemented in
  the lab and are refused even with authorization.
- Phase 17 guards apply: scheme, embedded credentials,
  localhost/private/link-local/metadata/encoded-IP blocks, plain
  HTTP to public hosts refused, redirect re-guarding (a redirect
  off the allowlist is blocked), timeouts and request caps.
- Per-workspace request budget; blocked attempts are recorded and
  send nothing.
- No credential attacks, no brute force, no payload execution, no
  unauthorized access.

In the offline preview and in automated tests, active testing uses
mocked fetch only and contacts no external target.
