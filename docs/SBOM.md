# SBOM Export (CycloneDX / SPDX)

Developer: DARK IBRAHIM · SafePhone BD v2.0.0 · Web/PWA (`web/src/sbom.ts`)

Roadmap increment 3 from `FEATURE-EXPANSION-AUDIT.md`. The SBOM is
generated from the existing dependency-audit manifest parsing
(Phase 10, 11 manifest types) plus Phase 16 intel correlation.
Nothing is downloaded; everything runs locally/offline.

## Formats

| Format | Version | Notes |
|---|---|---|
| CycloneDX JSON | specVersion 1.5 | `bomFormat`, `serialNumber` (urn:uuid), `metadata.tools` = SafePhone BD 2.0.0, `components[]`, `vulnerabilities[]` only on intel match |
| SPDX JSON | SPDX-2.3 | `dataLicense: CC0-1.0`, `SPDXRef-DOCUMENT`, unique `documentNamespace`, `creationInfo`, `packages[]`, `relationships` (CONTAINS) |

## Field mapping

Components come only from what the manifest parser actually found:
package.json / requirements.txt / Pipfile / composer.json / go.mod /
Cargo.toml / pubspec.yaml / Gemfile / pom.xml / build.gradle(.kts) /
*.csproj / Package.swift.

| Field | Source |
|---|---|
| name / group | Parsed name; npm scope, Maven groupId and Composer vendor split into `group` |
| version / versionInfo | Only when the manifest pins one concrete version |
| purl | Built per ecosystem (npm, pypi, maven, composer, golang, cargo, pub, gem, nuget, swift) when name + ecosystem allow it honestly |
| safephone:ecosystem / safephone:manifest | CycloneDX properties / SPDX comment |
| safephone:version-spec | Raw spec, when unpinned |
| vulnerabilities / annotations | Phase 16 evidence-backed matches only, with dataset provenance, matched range, CVSS and KEV state |

## Honesty rules (never invent component data)

- License, supplier, hashes and copyright are unknown from a
  manifest: omitted in CycloneDX, `NOASSERTION` in SPDX
  (`downloadLocation: NOASSERTION`, `filesAnalyzed: false`).
- Unpinned/range specs (`^1.2.3`, `>=2.0`, `*`, URLs) assert no
  exact version: the component is versionless and carries the raw
  spec. The purl, when present, has no version either.
- A purl is omitted when it cannot be built honestly — e.g. a
  pom.xml `artifactId` with no `groupId`, or Composer platform
  packages (`php`, `ext-*`).
- Scope (direct/transitive, prod/dev) is not known from these
  manifests, so it is omitted. Only declared dependencies appear;
  no transitive resolution is claimed.
- Vulnerabilities appear only when an imported dataset matched
  package + pinned version inside an affected range. No dataset or
  no match → no `vulnerabilities` section and no SPDX annotations.
  SPDX 2.3 has no vulnerability section, so matches are recorded
  as package annotations.
- Duplicates (same ecosystem + name + version/spec) are merged,
  keeping every declaring manifest. Ordering is deterministic;
  only timestamp and serial/namespace UUID vary between runs.

## Validation

`validateCycloneDx` / `validateSpdx` in `web/src/sbom.ts` perform
structural self-validation: required fields, bom-ref/SPDXID
uniqueness, purl shape, affects/relationship references resolving,
and absence of invented license/hash/supplier fields. This is
**not** official CycloneDX/SPDX schema validation — no official
validator is bundled offline, and none is claimed.

## Known parser limits

- pubspec.yaml: the `^` in `http: ^0.13.6` is consumed by the
  manifest parser, so the version looks pinned (`0.13.6`).
- Cargo.toml `serde = "1.0"` is a version requirement in Cargo
  semantics; it is reported as written.
- pom.xml: only `artifactId` is parsed (no groupId/version), so
  those components are versionless and purl-less.
- Lockfiles (package-lock.json, Cargo.lock, go.sum, …) are not
  parsed yet, so resolved transitive versions are not included.

## UI

Threat Intelligence panel → SBOM Export: component count and
matched-vulnerability count from the pasted manifest (or the
project files chosen in the Source tool), CycloneDX / SPDX
download buttons, honest empty state when no manifest is present.
BN/EN labels.

## Phase 19 — Supply Chain workspace (2026-12-23)

The 14th web tool analyses manifests, lockfiles, imported SBOMs and
GitHub Actions workflows entirely offline (nothing is executed or
fetched). Supported lockfiles: `package-lock.json` (v1 + v2/v3),
`yarn.lock` (v1), `pnpm-lock.yaml`, `Cargo.lock`, `go.sum`,
`Pipfile.lock`, `poetry.lock`, `composer.lock`, `Gemfile.lock`,
`pubspec.lock`. It builds the direct/transitive dependency graph,
detects duplicate versions, diffs two inventories
(added/removed/upgraded/downgraded), imports CycloneDX/SPDX JSON
back into the inventory (imported vulnerability sections are not
trusted — correlation re-runs against the Phase 16 dataset),
correlates pinned versions with imported NVD/KEV/OSV data, and
reports license indicators (SUP-001…015, manual review only, no
legal conclusions), typosquat/dependency-confusion indicators
(POTENTIAL, never a malicious verdict), missing or malformed
integrity hashes, manifest↔lockfile mismatches, and GitHub Actions
issues (CICD-001…008). Generated CycloneDX 1.5 / SPDX 2.3 now
include the dependencies/DEPENDS_ON graph plus licenses and hashes
only when present in the supplied files; unknown licenses stay
`NOASSERTION`. Exports: CycloneDX, SPDX, inventory CSV, Markdown
and JSON reports (no PDF). Snapshot/diff state is session-only.
