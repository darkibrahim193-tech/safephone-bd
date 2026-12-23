# SafePhone BD — Installation

Developer: DARK IBRAHIM. Version 2.0.0.
License: SafePhone BD — Free Personal Use, Source-Available
Proprietary License (see ../LICENSE). Free personal use; commercial
use, redistribution and derivative distributions require prior
written permission.

## Web App / PWA (available from source)

Requirements: Node.js >= 22.13. No npm dependencies to install.

```bash
# Fresh clone only: build the Rust WASM engine first
# (web/public/safephone_engine.wasm is not committed).
bash rust-engine/build-wasm.sh
cd web
node build.mjs          # builds web/dist
```

Serve `web/dist/` over HTTPS (or `http://localhost` for local
testing) with any static file server, then open it in a modern
browser. To install as a PWA, use the browser's "Install app" /
"Add to Home screen" action; after the first load the app shell and
local tools work offline (see [OFFLINE-MODE.md](OFFLINE-MODE.md)).

A single-file offline preview can be built for review:

```bash
node web/build-preview.mjs web-preview.html
```

The preview has no service worker, so true offline relaunch needs
the hosted/installed PWA.

## Android app (source build; no official APK published yet)

Package: `com.darkibrahim.safephone`, version 2.0.0,
min API 26 (Android 8.0), target API 36.

**No verified official APK is published yet.** The Android source
is in `app/` (Kotlin/Jetpack Compose) with Rust/Go/C++ native
engines, but a release build still requires the developer's own
signing keystore and real-device verification. Do not install
"SafePhone BD" APKs from unofficial sources; when an official APK
is released, verify it with
[ANDROID-APK-VERIFICATION.md](ANDROID-APK-VERIFICATION.md).

Building from source (for personal inspection under the license)
requires JDK 17+, Android SDK and Gradle:

```bash
chmod +x gradlew
./gradlew assembleRelease
```

Release signing is configured through `keystore.properties`
(see `keystore.properties.example`); never commit a keystore or
its passwords.

## CLI / server / SDKs

- CLI: `node tools/safephone-cli/safephone.mjs --help`
- Server: see [SELF_HOSTED_INSTALLATION.md](SELF_HOSTED_INSTALLATION.md)
- SDKs: see [SDK-GUIDE.md](SDK-GUIDE.md)

## Verifying a download

Release artifacts ship with `SHA256SUMS.txt`. Verify before use:

```bash
node tools/ownership/release-checksums.mjs verify <release-dir>
```

Any mismatch reports `UNVERIFIED / MODIFIED COPY`. Checksums prove
files match the checksum list; official origin additionally
requires values/signature published by DARK IBRAHIM.

---

© DARK IBRAHIM — All Rights Reserved. SafePhone BD v2.0.0 · License: CUSTOM-PROPRIETARY.
