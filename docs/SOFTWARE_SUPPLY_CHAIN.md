# Software Supply Chain

Release SBOMs (CycloneDX and SPDX) are generated with the
project's own tooling from parsed manifests/lockfiles; imported
vulnerability sections are never trusted and correlation re-runs
against imported intel only. The shipped intel dataset is empty,
so dependency vulnerability assessment is NOT_ASSESSED — never
reported as clean. Licenses are inventoried in the SBOM; no
legal review has been done.

Every release artifact carries a SHA-256 in the release
manifest and `SHA256SUMS.txt`. `provenance.json` is an honest
local build record: it is NOT SLSA provenance and NOT a
Sigstore/cosign signature, and claims neither. CI workflows use
least-privilege permissions; actions are tag-pinned, not yet
SHA-pinned (recorded as a PARTIAL gate).
