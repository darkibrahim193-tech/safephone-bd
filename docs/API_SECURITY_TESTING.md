# API Security Test Lab (Phase 32)

Integrates the Phase 17 API Security Engine: OpenAPI 3.x / Swagger
2.0 import, endpoint inventory, static authentication/authorization
configuration rules, JWT structure and algorithm validation, CORS
checks via supplied headers, rate-limit configuration checks, and
regression revalidation of API findings through lab baselines.

Request/response schema validation reuses the Phase 17
`validateAgainstSchema` implementation. Authorization test
planning is declarative (policy text checks); controlled test
accounts and environments are the user's responsibility and are
recorded as authorization scope. Brute-force attacks and
destructive API operations are never performed. Active requests,
when authorized at all, go through the same guard stack described
in WEB_SECURITY_TESTING.md.
