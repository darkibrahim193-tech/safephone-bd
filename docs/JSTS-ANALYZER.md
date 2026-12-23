# JavaScript & TypeScript Source Code Security Analyzer (Phase 44)

SafePhone BD v2.0.0 — `web/src/jsts.ts`, integrated into the
Universal Multi-Language Source Code Security Analyzer
(`web/src/source.ts`), the CLI (compiled-engine reuse) and the
research rule catalog (JSTS family, 66 rules).

## Parser decision

The TypeScript Compiler API and Babel are external dependencies.
Bundling them would break the zero-dependency offline PWA (multi-MB)
on the phone and require a network install. Phase 44 therefore
ships a genuine JavaScript/TypeScript lexer + recursive-descent /
Pratt parser written in TypeScript, producing an ESTree-like AST:

- ES modules + CommonJS, classes, async/await, promises, dynamic
  `import()`, template literals, destructuring, spread/rest,
  optional chaining/nullish, generators, labels, regex literals
- JSX + TSX (elements, attributes, expression containers, fragments)
- TypeScript interfaces, type aliases, generics, enums, namespaces,
  decorators, type assertions (`as`/`satisfies`/non-null/angle),
  declaration files (`.d.ts` parsed, no findings from types alone)
- Scope analysis (bindings/shadowing), import/export analysis,
  function/method/call analysis, variable tracking
- Error recovery with diagnostics; malformed files never crash;
  unparseable fragments fall back to clearly-labelled token rules

**Not claimed:** full TypeScript type checking (annotations + known
framework APIs only), complete module resolution (name-based
summaries), or coverage of every ECMAScript proposal syntax.

## Taint analysis

Sources: `req.params/query/body/headers/cookies`, `ctx.request.*`,
`location.search/hash/href`, `document.referrer/cookie`,
`postMessage` `event.data`, `localStorage/sessionStorage` reads
(stored), `searchParams/headers/cookies.get()`, fetch/axios response
bodies, form element `.value`.

Propagation: assignments, destructuring, template literals,
concatenation, arrays/objects, `await`, function returns via
intra- and inter-file method summaries.

Sanitizers: DOMPurify/sanitize/escape functions,
`encodeURIComponent`, parameterized-query placeholders, numeric
casts (`Number`/`parseInt`), zod/schema `.parse`, allowlist
`includes` checks, path containment `startsWith` checks.

Sinks: `innerHTML`/`document.write`/`insertAdjacentHTML`,
`dangerouslySetInnerHTML`, `v-html`, `bypassSecurityTrust*`,
SQL/NoSQL/LDAP/XPath/template construction, shell execution,
`eval`/`Function`/`vm`, filesystem paths, outbound fetch (SSRF),
redirects, prototype-pollution merges.

## Rules — 66

12 upgraded SRC IDs (SRC-001/002/013/020–027/034) plus
JS-101…132 (NoSQL/LDAP/XPath/SSTI injection, prototype pollution,
open redirect, CORS, CSRF, cookies, security headers, session,
JWT, token storage, missing authorization, sensitive logging,
plaintext passwords, hardcoded keys, weak ciphers, `shell:true`,
temp files, deserialization, postMessage, `javascript:` URLs,
iframe sandbox, public env secrets, cleartext HTTP, error leakage,
body/rate limits, file write paths, ReDoS, secrets in URLs),
FW-201…215 framework rules, JS-301…307 dependency rules.
CWE + OWASP Top 10 2021 mapping, CONFIRMED/POTENTIAL/informational/
manual-review classification, BN+EN remediation, enable/disable,
declarative custom rules (no code execution), suppression with
justification.

## Framework coverage (context-detected, individually tested)

- **React:** `dangerouslySetInnerHTML` taint, unsafe `href`/`src`,
  client-side-only authorization observation
- **Next.js:** Server Actions without auth, API routes without
  auth/validation, middleware matcher gaps, tainted redirects,
  authenticated-response force-caching, `NEXT_PUBLIC_` secrets
- **Express:** middleware ordering, CORS, cookies, session, helmet/
  body-limit/rate-limit observations, error leakage, CSRF context
- **Vue:** `v-html`, unsafe `:href`/`:src` bindings (template strings)
- **Angular:** `bypassSecurityTrust*`, `[innerHTML]` bindings
- **NestJS / Fastify / Koa:** route/controller authorization
  patterns only (guards, `preHandler` hooks) — deeper framework
  semantics are **not** claimed

Plain JavaScript without framework context does not receive
framework findings.

## Dependencies

`package.json`, `package-lock.json`, `npm-shrinkwrap.json`,
`yarn.lock`, `pnpm-lock.yaml`, workspaces; direct + transitive
(lockfile) resolution; install-script observation; lockfile
inconsistency; dynamic versions; risky git/http/file sources;
typosquat indicators (one-edit near-names of popular packages,
labelled potential); deprecated/advisory matches **only** from
user-imported intel (OSV-format import supported by the Threat
Intelligence module) with source/freshness shown. The shipped
dataset is empty — no CVE is ever invented. Install/project
scripts are never executed.

## Reports

Shared finding schema; SARIF 2.1.0 (structurally validated; the
official schema validator is unavailable offline), JSON, CSV,
HTML. PDF is not supported by the existing report engine and is
not faked.

## Limits

Local-first, no source upload, analyzed code never executed.
Android APK rebuild is blocked (no Java in the build environment)
and the Redmi 14C phone test is pending, so ARM64 performance is
claimed only as "plain browser JS, no native dependency" until
verified on the phone. Status: PARTIALLY COMPLETE.
