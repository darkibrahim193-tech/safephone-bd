# Security Intelligence Engine (Phase 31)

SafePhone BD v2.0.0, Web/PWA 25th tool (`web/src/secintel.ts`).
Deterministic, local-first. No LLM, no generative AI, no chatbot,
no fabricated intelligence, no paid APIs, no network calls, no
monitoring, no exploitation functionality.

## Unified data model

Twelve normalized record kinds: asset, vulnerability, finding,
indicator, event, incident, technique, dependency, cloud-resource,
network-exposure, identity-risk, evidence. Every record carries:
unique id, source module, detection/first/last observed timestamps,
raw severity, confidence (0-100), evidence references, asset
relationships, verification status (verified/unverified/potential),
remediation status, occurrence count, provenance and bounded
attributes (CVE/CWE/CVSS/KEV/package/exposure/importance only when
present in source data). Deduplication uses
kind+source+externalId (or kind+source+title+assets) and tracks
occurrences instead of duplicating records.

## Inputs (real records only)

- Session analysis results from this app.
- Phase 21 risk register (assets + entries).
- Phase 24 SOC events and incidents.
- Phase 16 imported threat intelligence (NVD/CISA KEV/OSV/SafePhone
  threat format) via its public serialization. Shipped data is
  empty; an empty store imports nothing and reports
  `no-intel-imported`.
- User-supplied normalized JSON (2 MB / 5,000-record caps, string
  redaction, per-record validation with rejection samples).

## Dashboard and explorer

Every number derives from stored records; empty stores show honest
empty states. The explorer provides record search, provenance and
freshness detail, correlation explanations, potential-path listing,
a capped SVG exposure graph (40 nodes shown in the UI; engine caps
200 nodes / 400 edges) and a timeline, so low-memory Android
devices stay responsive.

## Automation integration (Phase 30)

Four catalog actions, all local record-keeping, fail-closed without
the store: `intel.risk-recalculate`, `intel.correlate`,
`intel.threshold-alert`, `intel.case-create`. Scheduling follows
Phase 30 rules (app-open only, approval gates unchanged). No
destructive or external action exists.

## Platform status (honest PARTIAL)

Web/PWA: implemented and tested. Android workspace, SQLite storage,
background scheduling and live intel feeds are NOT implemented in
this phase; storage is browser localStorage JSON (existing pattern).
Rust/Go/C++ offload was not justified: correlation and scoring over
the capped local dataset run in milliseconds in TypeScript (see the
Phase 31 report performance measurement), so no extra runtime was
added.
