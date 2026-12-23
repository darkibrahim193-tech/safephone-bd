# Release Engineering (Phase 34)

SafePhone BD 2.0.0 is a local version, not a public release.
Nothing in this infrastructure publishes, uploads, hosts or tags
anything without the developer's explicit authorization.

## Local release preparation

```
node web/build.mjs
node tools/safephone-cli/safephone.mjs release check
node tools/release/prepare-release.mjs --out release-out
node tools/safephone-cli/safephone.mjs release manifest release-out/release-manifest.json
node tools/safephone-cli/safephone.mjs release gates release-out/release-gates.json
```

`prepare-release.mjs` produces deterministic CLI/SDK/Web packages,
a release manifest, `SHA256SUMS.txt`, an honest local provenance
record and a gate report. Android artifacts are inventoried
exactly as built (debug-signed or unsigned); preparation never
re-signs them.

## Gates

Local-preparation gates (tests, version consistency, SBOM, secret
scan, integrity, docs) are separate from public-release gates
(real-phone test, developer keystore signing, update signing key,
hosting decision, real intel data, CI execution). A failed
critical local gate blocks preparation; public release stays
NOT READY until every public gate passes. See
`release-out/release-gates.json` after a preparation run.

## Build environment

Node.js >= 22.13 (web/CLI/SDK, zero npm dependencies), JDK 17 +
Android SDK 36 (Android), Rust stable + wasm32 target (WASM
engine), Go (network engine). Dependencies are pinned in
Gradle/Cargo/Go files; the web build has no dependencies to pin.
