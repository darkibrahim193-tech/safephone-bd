# Release Process (Phase 22)

Current version: **2.0.0** (set by the developer 2026-12-23, local
only — not publicly released). No new version is assigned by
engineering phases; the developer states the version.

## Versioning

- Product version (Android `versionName`, web package, UI strings,
  Rust crate, plugin host version) moves together.
- Independent contracts keep their own versions: shared schema
  1.0.0, Intel API 1.0.0, Plugin SDK 1.0.0.
- Android `versionCode`: base = release number; ABI splits add
  offsets (arm64 +1000, x86_64 +2000, universal +0) so updates stay
  monotonic. 2.0.0 codes: universal 2, arm64 1002, x86_64 2002.

## Release checklist (gate evidence required)

1. Full regression: web tools/analyzers/WASM/a11y-PWA, schema +
   HDR registry validators, plugin CLI, Rust, C++, Go, Kotlin.
2. Android debug + release builds; verify `versionName`/
   `versionCode`/native libs inside APKs with `aapt2 dump badging`.
3. Web production build + offline preview regeneration.
4. Own SBOM: `node tools/generate-sbom.mjs` (CycloneDX).
5. SHA-256 checksums for every deliverable artifact.
6. CHANGELOG entry; release notes state known limitations plainly.
7. Developer approval before any upload, tag, hosting or publish.
   Hosting approval is separate from build approval.

## Outstanding before any public release

- Real-phone (Redmi 14C) test + screenshots.
- Release signing with the developer's own keystore (current
  release APK is unsigned; no AAB).
- Hosting decision (PWA install, service worker and live DoH are
  only verifiable on real HTTPS). Hosting must send HSTS and
  `frame-ancestors 'none'` (or a chosen policy) plus the CSP
  already in the page meta.
- Real scam blocklist / threat-intel data (shipped data is
  example-only / empty by design).
- CI execution (workflows are defined and locally validated;
  they have never run on GitHub — push approval required).
  Actions are tag-pinned; SHA pinning needs the real SHAs from
  GitHub and is tracked as technical debt.

## Rollback

Every phase keeps a checkpoint copy under
`~/workspace/safephone-bd/pre-<phase>-rollback/` and a local git
commit. To roll back: restore the checkpoint tree or
`git checkout <previous-commit>`; deliverable APK/ZIP files are
version-named and never overwritten in place. User data is never
migrated destructively; corrupt stored state degrades to empty.
