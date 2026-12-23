# SafePhone BD Web App / PWA

Static TypeScript web app — no server, no paid dependency, zero npm
packages. Phase 08 tools, all running in the browser:

1. **URL Analyzer** — Rust shared core as WebAssembly; links sent nowhere.
2. **HTTP Header / Web Configuration Analyzer** — paste response
   headers (browsers cannot fetch other sites' headers due to CORS;
   the UI says so). Checks HSTS (incl. preload requirements), CSP
   depth (unsafe-inline/eval, wildcard, data:/blob:/http: script
   sources, base-uri, report-only), clickjacking, MIME sniffing,
   referrer/permissions policy, cookie flags plus __Host-/__Secure-
   prefix rules, overly broad Domain, Max-Age lifetime and
   Partitioned requirements, CORS misconfiguration (wildcard/null
   origin with credentials, missing Vary: Origin, wildcard
   methods/headers), shared-cache exposure of Set-Cookie responses,
   legacy X-XSS-Protection and cross-origin isolation (COOP/CORP).
   Cookie values never appear in evidence.
3. **TLS Certificate Inspector** — paste a PEM certificate; a bounded
   ASN.1 parser reads metadata. Chain of trust is NOT verified offline.
4. **DNS Checker** — paste SPF/DMARC/DKIM records, or optional live
   DNS-over-HTTPS lookup (Cloudflare/Google, user-triggered only, with
   an advance warning that the domain goes to that provider).
5. **Source Code Analyzer** — 16 languages. Java (Phase 42) uses a
   real lexer + recursive-descent AST + taint engine (`src/java.ts`,
   51 rules incl. Spring Security and Maven/Gradle dependency
   analysis; see `docs/JAVA-ANALYZER.md`). The other 15 languages
   use token-aware pattern + taint-lite analysis (`src/source.ts`,
   95 SRC rules). Quick/Deep/Dependency Audit modes and safe ZIP
   project scan. Code is never executed; evidence is redacted;
   findings are CONFIRMED (tainted/constant evidence) or POTENTIAL
   (manual review).
6. **File Hash** — WebCrypto SHA-256/384/512 and SHA-1, expected-hash
   comparison.
7. **File Metadata** — signature-based real file type + extension
   mismatch (the Android app has deeper C++ binary inspection).
8. **Password Strength Checker** — fully offline common/l33t/mobile-
   number/keyboard-walk/sequence checks with an explainable score.
   The password is never stored, sent or printed; no breach lookup.
9. **Risk Prioritization Queue** — every session finding in one
   fix-first queue (`src/priority.ts`). Score = severity base
   (CRITICAL 80 / HIGH 60 / MEDIUM 40 / LOW 20 / INFO 0) + confidence
   (0–9) + exposure (0/3/5) + recurrence (0–5), range 0–99; bonuses
   sum to at most 19 so a severity band never overtakes the band
   above. Identical findings deduplicate with an occurrence count;
   findings with identical remediation group into one fix action.
   BN/EN "why this order" per item, effort hint labelled as estimate.
   Triage ordering only — not a CVSS/exploitability claim.
10. **Report Generator** — JSON + printable HTML from real session
    findings, shared schema (`../schema/`), including the
    prioritized queue (findings annotated with the optional
    `priority` schema extension).

Dashboard shows real session findings and local history (time/tool/count
only — never the checked input). Bengali + English, persistent choice.
PWA: manifest + icons, service worker offline shell (same-origin static
assets only; scan data is never cached), update notification, install
prompt when the browser offers it.

Security: restrictive CSP (connect-src limited to self + the two DoH
providers), all user data rendered via `textContent` (no innerHTML),
input size limits everywhere, no tracking, no account.

- `src/` — TypeScript sources. `npm run build` → `dist/` (Node type
  stripping, zero dependencies). `npm run preview` → single-file offline
  HTML. `npm test` → WASM + tool tests. `node test-responsive.mjs` →
  headless-Chromium overflow/smoke test at 360/390/768/1024/1440.
- Strict type check: `npx -p typescript tsc -p tsconfig.json`
  (TypeScript is a dev-time check only, not a runtime dependency).

GitHub Pages compatible: fully static, relative paths, no server code.
Hosting is **not** decided yet — nothing is deployed until DARK IBRAHIM
approves after preview.
