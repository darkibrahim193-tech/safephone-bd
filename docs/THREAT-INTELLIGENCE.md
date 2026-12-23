# Threat Intelligence & Vulnerability Intelligence (Phase 16)

Developer: DARK IBRAHIM · SafePhone BD v2.0.0 · Intel API v1.0.0

## Principle: import-only, nothing invented

The shipped dataset is **empty**. SafePhone BD does not bundle CVE
records, blocklists or indicators, and never downloads NVD, CISA KEV
or OSV feeds automatically. The user imports dataset files they
choose; all matching then works fully offline. A dependency is
reported vulnerable **only** when the package matches **and** its
pinned version falls inside a recorded affected range. Unpinned
version specs (`^1.2.3`, `*`, `latest`, URLs) are never matched.

## What existed before Phase 16 (reused, not duplicated)

- Android `ThreatIntel.kt`: user-imported threat-data JSON
  (blocked domains/hashes) in encrypted on-device storage, with
  allow/block list policy in `ScamChecker`.
- Web dependency audit (`web/src/source.ts`): manifest parsing for
  11 manifest types, empty built-in vuln DB, simple user JSON import.
- Risk Prioritization Queue (`web/src/priority.ts`): fix-first
  ordering of session findings.

## Implemented in Phase 16 (web/PWA, `web/src/intel.ts`)

### Importers (strict validation, counted rejections)

| Format | Detection | Notes |
|---|---|---|
| NVD API 2.0 JSON | `vulnerabilities[].cve` | CVSS v3.1/v3.0/v2 metrics, CWE, CPE configurations → affected ranges, references, published/modified, status |
| CISA KEV JSON | `vulnerabilities[].cveID` | known-exploited date, due date, ransomware use, required action; catalog version tracked |
| OSV JSON | record / array / `{vulns:[...]}` | aliases, CVSS_V3 vector → base score computed with the FIRST CVSS 3.1 formula, affected ranges from events, explicit version lists, CWE from `database_specific` |
| SafePhone threat data | `blockedDomains`/`blockedHashes` | same format Android imports; domain + hash indicators |

Limits: 32 MiB per file, 50,000 records per import, text/reference
caps, control-character stripping, duplicate IDs deduplicated
(newest `modifiedAt` wins, KEV evidence merged). Invalid records
are rejected with a count and sample reasons — never guessed at.

### Integrity & freshness

Every import records the dataset SHA-256 (self-contained
implementation, FIPS 180-4 vectors tested, works offline where
`crypto.subtle` is unavailable). The user may paste an expected
SHA-256; a mismatch cancels the import. Dataset name, format,
version, source-updated timestamp, record/KEV/indicator counts and
import history are shown in the dashboard. A newest-dataset age
over 30 days shows a staleness warning.

### Store & merge semantics (incremental updates)

`IntelStore` keeps in-memory indexes (by ID, alias, package,
domain, hash) and serializes to JSON. The web UI persists it in
`localStorage` (the app's existing storage pattern) when it fits;
larger datasets stay session-only and the UI says so. SQLite is
not available in a static PWA and is **not faked**.

Merge rules: same ID replaces only when the incoming `modifiedAt`
is newer and carries version ranges; KEV evidence is always merged
into an existing record; indicators merge by type+value keeping
earliest first-seen. Re-importing the same dataset is a no-op
(counted as unchanged).

### Correlation

- **Dependencies** (`INT-001`): manifest dependencies matched by
  ecosystem+package (confidence 95) or documented product-name
  match for CPE/vendor records (confidence 85, e.g. dependency
  `…:log4j-core` vs record product `log4j-core`). Version must be
  inside an affected range (introduced inclusive, fixed exclusive,
  last-affected inclusive) or in the explicit version list.
  Evidence names the CVE/record, matched range, dataset name and
  version, CVSS and KEV status when present.
- **Domain indicators** (`INT-003`): exact or subdomain of a
  blocked registrable domain.
- **Hash indicators** (`INT-004`): exact hash match.

Findings use the shared schema (v1.0.0) with the optional
backward-compatible `intel` annotation
(`cveId`, `cvssScore`, `knownExploited`, `dataset`).

### Risk prioritization integration

Queue formula: `severityBase(80/60/40/20/0) + min(19, confidence
0–9 + exposure 0/3/5 + recurrence 0–5 + intel 0/2/3/5)`, where
intel points come only from imported evidence: KEV known-exploited
= 5, else CVSS ≥ 9.0 = 3, CVSS ≥ 7.0 = 2. The 19-point bonus cap
means a severity band can never overtake the band above. Without
an imported dataset the intel bonus is always 0.

## Versioned interface (Intel API v1.0.0)

`IntelApiV1` in `web/src/intel.ts` is the contract other platforms
implement:

- `lookupVuln(id)` — CVE/vuln lookup by ID or alias
- `searchVulns(query, limit?)` — ID/alias/title/package search
- `matchDependencies(deps)` — package+version-range matching
- `lookupDomain(domain)` / `lookupHash(hash)` — indicator lookup
- `importDataset(text, name?)` — parse, validate, merge, report
- `stats()` — counts, KEV count, datasets, staleness

## NOT IMPLEMENTED (honest list)

- **Android UI/store for CVE data** — Android keeps its existing
  threat-data import. Design: Room/SQLite tables mirroring
  `VulnRecord`/`Indicator`/`DatasetMeta`, same merge rules, same
  `IntelApiV1` semantics in Kotlin. Not built yet.
- **PostgreSQL backend** — interface above is storage-agnostic;
  no server exists and none is required for local features.
- **Automatic feed download/update** — deliberately absent; the
  user chooses sources and imports files. Incremental *merge* of
  imported files is implemented.
- **APK/source/network correlation beyond the above** — dependency,
  domain and hash correlation are implemented; APK signer/hash and
  source-scanner findings can feed the same queue, but automatic
  CVE correlation for APK packages is not built.
- Version comparison is semver-ish; ecosystem-specific schemes
  (Maven qualifiers, Debian epochs, Go pseudo-versions) are
  approximated. NVD `versionStartExcluding` is treated as
  inclusive (documented approximation).
- KEV records carry no version ranges, so KEV alone never creates
  a dependency finding; it enriches a matched CVE record.

## Security & privacy

Imported files are parsed as data only — never executed, never
sent anywhere. No scan result leaves the device. Evidence passes
through the same redaction as every other tool. Resource limits
above bound memory/CPU for hostile dataset files.
