# Security Rules

Rules live in `web/src/source.ts` (`RULES` registry). Each rule has a
stable ID (SRC-xxx / DEP-xxx / SRC-TAINT / SRC-XFILE), category,
severity, confidence, languages, and Bengali+English explanation and
remediation. Categories: hardcoded-secret, sql-injection,
command-injection, code-injection, xss, path-traversal, weak-crypto,
unsafe-deserialization, tls-verification, ssrf, unsafe-memory,
dangerous-shell, weak-config, file-upload, xxe, dependency,
taint-flow, cross-file.

Evidence is always redacted: secret values never appear in findings.
Comments are stripped (position-preserving) before matching so
patterns mentioned in comments do not fire.

## Web configuration rules (HDR-xxx)

Header/config rules live in `web/src/tools.ts` (`analyzeHeaders`),
returning the shared schema v1.0.0 result. HDR-001…014 cover HSTS,
CSP basics, clickjacking, MIME sniffing, referrer/permissions
policy, cookie Secure/HttpOnly/SameSite flags and version banners.
HDR-015…031 (Ultimate Directive increment 1) add CORS
misconfiguration, cookie __Host-/__Secure- prefix, broad Domain,
Max-Age lifetime and Partitioned checks, CSP data:/blob:/http:
script sources, missing base-uri, report-only CSP, HSTS preload
requirements, shared-cache exposure with Set-Cookie, legacy
X-XSS-Protection and COOP/CORP isolation. Cookie values never
appear in evidence.

HDR IDs are canonical across engines (unified 2026-12-23): one ID
means one thing in the web tool, the Go engine, Android and docs.
The registry is `schema/hdr-rules.json` (37 rules, HDR-000…036) and
`python3 schema/test_hdr_registry.py` fails if any engine emits an
ID whose meaning differs from the registry. Web IDs HDR-001…031 were
kept canonical; Go-only meanings were renumbered (old Go → canonical:
HDR-003→HDR-032 hsts_no_subdomains, HDR-004→HDR-003 csp_missing,
HDR-005→HDR-004, HDR-006→HDR-005, HDR-007→HDR-006, HDR-008→HDR-007,
HDR-009→HDR-033 xfo_allow, HDR-010→HDR-008, HDR-011→HDR-009,
HDR-012→HDR-010, HDR-013→HDR-034 cookie_no_secure,
HDR-014→HDR-035 cookie_no_httponly, HDR-015→HDR-036
cookie_no_samesite, HDR-016→HDR-013 server_disclosure,
HDR-017→HDR-014 powered_by_disclosure; HDR-000/001/002 unchanged).
Full mapping table: `legacyMapping` in the registry JSON.
