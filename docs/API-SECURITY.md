# API Security & Testing Platform (Phase 17)

Developer: DARK IBRAHIM · SafePhone BD v2.0.0 · Web/PWA (`web/src/api.ts`)

Passive-first. Spec/JWT/GraphQL/response analysis runs entirely
on-device and offline. Header, CORS and cookie checks reuse the
canonical HDR rules (`web/src/tools.ts`, `schema/hdr-rules.json`)
instead of duplicating them. Findings use the shared result schema
plus two backward-compatible annotations: `verification`
(`CONFIRMED` = evidence in the supplied spec/response,
`POTENTIAL` = indicator needing manual verification) and `cwe`.
Findings feed the Risk Prioritization Queue (reference kind `api`).

## Implemented

- **Inventory**: OpenAPI 3.x + Swagger 2.0 import, JSON and a safe
  YAML subset parser (2 MiB cap, depth/node caps, no custom tags,
  merge keys rejected, anchors/aliases counted and capped and
  *never expanded*, so alias-expansion attacks are impossible).
  Endpoints with method/path/params/request+response fields, auth
  requirement per endpoint, tag/method counts, documentation
  coverage from real spec data, spec-vs-spec diff
  (added/removed/auth/param/response changes).
- **Passive rules API-001…030** (subset per input): unauthenticated
  mutating/admin/sensitive endpoints, BOLA/IDOR indicators
  (POTENTIAL), excessive data exposure, missing rate-limit signal,
  unsafe methods, http servers, apiKey-in-query, secrets embedded
  in the spec (redacted), unbounded string/array inputs, verbose
  error fields, OAuth implicit/password flows, http OAuth URLs,
  PKCE absence hint (POTENTIAL), Basic auth, cookie auth, secrets
  in query params, missing pagination, deprecated endpoints, low
  documentation coverage, pasted-response checks (rate-limit
  headers, sensitive fields, stack traces, schema mismatch).
  A clean-spec fixture produces zero findings.
- **JWT analyzer JWT-001…010**: alg none/weak, missing signature,
  exp missing/expired/too-long, iss/aud, sensitive claim names
  (values never shown), kid/jku/x5u indicators, typ. Optional
  on-device HS256 verification with a user-supplied key via
  WebCrypto; the key and token are cleared from the page and never
  stored or echoed (test-asserted).
- **GraphQL analyzer GQL-001…007**: SDL sensitive fields, list
  fields without pagination, mutation surface, introspection
  guidance; static query depth/complexity/alias estimation and
  introspection-field detection. No live probing, no flooding.
- **Controlled testing engine**: request skeletons from inventory,
  Postman collection v2.1 export (placeholder `{{token}}` only),
  pasted-response inspector with schema validation, Markdown and
  JSON reports.

## Active-test safety controls

Active requests are impossible by default. All of these must hold:

1. The user ticks an explicit authorization confirmation.
2. The target origin is on a user-entered allowlist (exact origin).
3. POST/PUT/PATCH/DELETE need a second, separate authorization.
4. Localhost, `.local`, loopback, RFC1918 private, link-local /
   cloud-metadata (169.254.0.0/16, `metadata.google.internal`),
   private IPv6 and encoded-IP hosts are blocked unless the user
   explicitly enables an authorized local testing environment.
5. Plain http to a public host is refused; credentials embedded
   in URLs are refused; only http/https schemes.
6. Redirects are followed manually (max 3) and every hop is
   re-checked against the same guards — a redirect to a metadata
   address is blocked (unit-tested with a mocked fetch).
7. 10 s default timeout (30 s cap), session request cap
   (default 20), `credentials: "omit"`, response snippet redacted.

Tests exercise the engine only against mocked fetch functions.
No third-party system is contacted by the test suite.

Note: the shipped page CSP (`connect-src 'self'` + DNS providers)
also blocks arbitrary active requests in the hosted build; the
guard logic still runs first and failures surface honestly.
Widening CSP is a deliberate decision for MD, not done silently.

## Not implemented

- PDF report (existing report engine is JSON/HTML; Markdown added
  here). Android API workspace (roadmap; web interface is the
  shared contract). DNS-rebinding defense beyond hostname checks
  (a browser cannot pin resolved IPs). Full YAML 1.2 (safe subset
  only — exotic YAML is rejected, not mis-parsed). Live GraphQL
  introspection probing (by design). Brute force, credential
  stuffing and auth bypass (never).
