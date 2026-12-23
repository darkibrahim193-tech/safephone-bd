# SafePhone BD — Offline Mode

Developer: DARK IBRAHIM. Version 2.0.0. Full technical record:
[OFFLINE.md](OFFLINE.md).

SafePhone BD is offline-first: local analysis never needs internet,
source code is never uploaded, and nothing connects in the
background.

## Verified classification (41 registry rows)

- **30 VERIFIED OFFLINE** — including source-code analysis for all
  16 languages, infrastructure analysis, Universal Scanner, hash/
  encoding/crypto utilities, local reports, history and settings.
- **5 PARTIALLY OFFLINE** — DNS/Intel/API/Lab style tools: local
  parts work offline; live operations need internet and are
  disabled + labelled **NOT CHECKED** offline (never shown as safe).
- **4 ONLINE REQUIRED** — fleet/disaster-recovery server features.
- **2 BLOCKED** — Android runtime/airplane-mode verification
  (toolchain/device pending).
- **0 NOT IMPLEMENTED** rows in the registry.

## Web/PWA behaviour

After first load, the service worker serves the app shell offline;
navigation falls back to the cached shell, cross-origin and non-GET
requests are never cached. A connectivity indicator shows
Online/Offline/Syncing/Intel-outdated from browser events only (no
polling). Threat-intel sync is optional and user-pressed (CISA KEV);
shipped intel data is empty and labelled as such. Scan history is
stored locally with schema migration, corruption handling, size
caps, secret stripping, export and clear-data.

Verified by headless Chromium offline end-to-end tests (12/12):
offline relaunch, offline Universal Scan with correct findings,
history persistence/migration, live-check gating, back-online
retry, mobile layout. Real-device airplane-mode testing on the
developer's phone is still pending.

## Android behaviour

Local device checks, file analysis, hashing, encoding, reports,
history and settings are designed to work fully offline (airplane
mode). `INTERNET` permission is used only for user-tapped live
DNS/TLS/HTTP checks. Device verification is pending (see
[ANDROID-APK-VERIFICATION.md](ANDROID-APK-VERIFICATION.md)).

---

© DARK IBRAHIM — All Rights Reserved. SafePhone BD v2.0.0 · License: CUSTOM-PROPRIETARY.
