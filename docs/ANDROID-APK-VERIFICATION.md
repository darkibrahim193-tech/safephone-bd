# SafePhone BD — Android APK Verification

Developer: DARK IBRAHIM. Version 2.0.0.

## Current status (honest)

**No official signed APK has been published yet.** Android build
and device verification are pending the developer's own release
keystore and real-device testing. Any APK claiming to be an
official SafePhone BD release before the developer publishes the
signing-certificate fingerprint and SHA-256 checksum through his
official channels must be treated as **UNVERIFIED / MODIFIED COPY**.

## Official identity (when released)

- Package ID: `com.darkibrahim.safephone`
- Version: 2.0.0
- Min API 26 (Android 8.0), target API 36
- Permissions: `QUERY_ALL_PACKAGES`, `INTERNET` (internet only for
  user-tapped live checks). Any extra permission is a red flag.
- Developer: DARK IBRAHIM
- Official website: https://darkibrahim193-tech.github.io/
- Official GitHub: https://github.com/darkibrahim193-tech
- Personal Telegram: https://t.me/Hunter_1B4H14

## Verification steps (for the future official APK)

1. Download only from the official GitHub Release linked by the
   developer.
2. Check the SHA-256 checksum against the published
   `SHA256SUMS.txt`:

   ```bash
   sha256sum safephone-bd-2.0.0.apk
   node tools/ownership/release-checksums.mjs verify <release-dir>
   ```

3. Verify the signing certificate with Android SDK build-tools:

   ```bash
   apksigner verify --print-certs safephone-bd-2.0.0.apk
   ```

   The certificate SHA-256 fingerprint must match the fingerprint
   published by DARK IBRAHIM. A debug-signed APK, a different
   fingerprint, or a failed verification means the copy is not an
   official release.
4. Confirm package ID and version:

   ```bash
   aapt2 dump badging safephone-bd-2.0.0.apk | head
   ```

5. After install, open Settings → About in the app: it must show
   "Developed by DARK IBRAHIM", the copyright/watermark line
   "© DARK IBRAHIM — All Rights Reserved.", version 2.0.0 and the
   CUSTOM-PROPRIETARY license summary.

## Signing-key strategy

- The release keystore is generated and custodied only by
  DARK IBRAHIM, stored offline outside this repository, with
  encrypted backups. Private keys, passwords and `keystore.properties`
  are never committed (`.gitignore` + ownership verification enforce
  this; the repository and its history are scanned for key material).
- Release manifests can additionally be signed with an Ed25519 key
  (`tools/ownership/sign-manifest.mjs`); verification counts only
  against the developer's published public key.
- Key rotation/compromise procedure: see
  [OWNERSHIP-AND-SIGNING.md](OWNERSHIP-AND-SIGNING.md).

## Compatibility

Android 8.0+ (API 26+). Native engines (Rust/Go/C++) are built per
ABI by the Android build; the exact ABI list of an official APK
will be stated in its release notes and can be inspected with
`unzip -l <apk> | grep lib/`. Offline: local tools work without
internet; live DNS/TLS/HTTP checks are user-tapped only and are
labelled NOT CHECKED when offline.

---

© DARK IBRAHIM — All Rights Reserved. SafePhone BD v2.0.0 · License: CUSTOM-PROPRIETARY.
