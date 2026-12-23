<!-- Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
     Project: SafePhone BD. License: Proprietary - See LICENSE. -->

# Ownership, Licensing & Release Signing — SafePhone BD

Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
Developed by DARK IBRAHIM. SafePhone BD is an independent software
project.

## The owner's licensing decision

- Free personal use is permitted.
- Commercial use requires prior written permission from DARK IBRAHIM.
- Redistribution and republishing (modified or unmodified) are
  prohibited without explicit written authorization.
- Modification and derivative distributions are prohibited without
  authorization. Personal inspection/security research of a lawfully
  obtained copy is not prohibited; publishing a modified version is.
- Removing, replacing or falsifying developer attribution, copyright
  or license notices is prohibited.
- Claiming ownership, or presenting SafePhone BD as another person's
  original product, is prohibited.

The full text is in [LICENSE](../LICENSE) — a custom proprietary
license (`CUSTOM-PROPRIETARY`), not MIT/Apache/GPL/BSD. It records
the owner's policy and should be reviewed by a qualified legal
professional before public distribution; the governing-law clause is
intentionally omitted until that review. A license and technical
measures do not make copying impossible: unauthorized copying,
redistribution, rebranding and commercial use are addressed through
the license and applicable copyright law.

Third-party components (AndroidX, Kotlin, Rust/Go standard
libraries, build tools) remain under their own licenses; see
[THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md).

## How ownership is recorded in the project

1. **LICENSE** at the repository root.
2. **Copyright headers** on first-party source files, applied and
   checked by `tools/ownership/apply-headers.mjs` and
   `tools/ownership/verify-ownership.mjs`. Excluded on purpose:
   third-party code (Gradle wrapper), generated output, and analyzer
   test fixtures/examples that simulate other people's code.
3. **COPYRIGHT-MANIFEST.json** — deterministic, machine-readable
   inventory: owner, version, license id, every first-party file with
   SHA-256 and size, header coverage, release metadata and the
   third-party component summary. Secrets, keystores and environment
   files are excluded by construction (inventory comes from
   `git ls-files`). Regenerate after any intentional file change:

   ```bash
   node tools/ownership/verify-ownership.mjs --write-manifest
   ```

4. **Embedded attribution** — Web/PWA Developer section shows the
   developer profile, copyright and license panel, version, official
   website/GitHub/Telegram and the attribution-verification status
   (`web/src/ownership.ts`). The Android About screen shows the
   developer credit and copyright/license line. No surveillance, no
   extra network requests, no extra permissions are involved.
5. **Tamper-evident status, honestly labelled** — intact embedded
   attribution without a verified release signature reports
   "ATTRIBUTION INTACT — RELEASE SIGNATURE NOT VERIFIED". Altered
   attribution reports "MODIFIED OR UNVERIFIED COPY".
   "OFFICIAL VERIFIED RELEASE" is shown only after an actual release
   signature verification. The check is informational and never makes
   the app unusable; there is no destructive anti-tamper mechanism
   and legitimate inspection/analysis is not prevented.

## Release signing (owner's keys stay outside the repository)

Never commit a keystore, private key, password or signing credential.
`.gitignore` already excludes `*.jks`, `*.keystore`,
`keystore.properties`, `.env` and `local.properties`, and
`verify-ownership.mjs` fails if key material appears in the tree or
git history.

### Android APK/AAB signing

Release signing is configured in `app/build.gradle.kts` from
`keystore.properties` (never committed) or `SAFEPHONE_*` environment
variables; see `keystore.properties.example`. The owner generates his
own keystore once, keeps at least two offline backups, and records
the certificate fingerprint. Users verify an official APK with:

```bash
apksigner verify --print-certs safephone-bd.apk
sha256sum safephone-bd.apk
```

and compare both against the values DARK IBRAHIM publishes through
official channels. A modified copy re-signed with a different key
will not match and must not be presented as an official release.
Android also prevents installing a differently-signed update over an
official install.

### Signed ownership manifest

For source/web releases, sign `COPYRIGHT-MANIFEST.json` with an
Ed25519 key stored outside the repository:

```bash
# One-time, on the owner's machine, outside the repository:
openssl genpkey -algorithm Ed25519 -out ~/safephone-release-key.pem
openssl pkey -in ~/safephone-release-key.pem -pubout \
  -out ~/safephone-release-key.pub.pem

# Per release:
node tools/ownership/verify-ownership.mjs --write-manifest
node tools/ownership/sign-manifest.mjs sign \
  COPYRIGHT-MANIFEST.json ~/safephone-release-key.pem

# Anyone can verify against the published public key:
node tools/ownership/sign-manifest.mjs verify \
  COPYRIGHT-MANIFEST.json COPYRIGHT-MANIFEST.json.sig.json \
  safephone-release-key.pub.pem
```

Publish the public key and its fingerprint through official channels
(website, Telegram channel, GitHub profile) so verification does not
depend on the download itself. The signing tool refuses private-key
paths inside the repository.

### Key backup and rotation

- Keep the Android keystore and the Ed25519 private key in at least
  two offline locations, encrypted, with passwords stored separately.
- Losing the Android keystore means future updates cannot be signed
  as the same app — treat backup as part of the release process.
- To rotate the manifest key: generate the new key, publish the new
  public key through official channels with a signed transition note
  from the old key where possible, sign new releases with the new
  key, and keep the old public key published so old releases remain
  verifiable.
- If a key is compromised: publish a revocation notice through
  official channels immediately, rotate, and re-sign current
  releases. Signatures made before compromise remain historically
  verifiable but must be treated with caution.

## GitHub ownership evidence (when the owner publishes)

Prepared locally: LICENSE, SECURITY.md, README attribution,
CHANGELOG.md release history, COPYRIGHT-MANIFEST.json and this
document. Still requiring the owner's account and explicit approval
before anything is uploaded:

- Create the repository (public or private is the owner's decision;
  public visibility does not grant reuse rights beyond LICENSE).
- Enable branch protection on the default branch (require pull
  requests / reviews as appropriate, block force-push and deletion)
  and restrict who can push. Note honestly: branch protection
  controls this repository only; it cannot control independent copies
  other people download.
- Sign commits and release tags with the owner's SSH/GPG signing key
  (`git config commit.gpgsign true`, `git tag -s`) and register the
  public key on GitHub so commits/tags show as Verified.
- Publish releases with SHA256SUMS and the signed manifest; keep
  private source backups outside GitHub as well.
- Never store signing keys or credentials in GitHub, including in
  Actions secrets beyond what a release workflow strictly needs, and
  prefer manual, owner-run release signing.

## Verification checklist

```bash
node tools/ownership/apply-headers.mjs --dry-run   # header coverage plan
node tools/ownership/verify-ownership.mjs          # full ownership checks
node web/test-ownership.mjs                        # attribution logic tests
```

All three must pass before a release is prepared. Remaining honest
limitations are listed in the Phase 60 ownership report: legal
review of LICENSE, owner's signing keys, Android device/build
verification and GitHub publication are owner decisions that no
script can complete for him.

---

© DARK IBRAHIM — All Rights Reserved. SafePhone BD v2.0.0 · License: CUSTOM-PROPRIETARY.
