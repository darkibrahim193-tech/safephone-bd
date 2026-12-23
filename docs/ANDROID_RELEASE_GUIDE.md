# Android Release Guide

Builds: `./gradlew assembleDebug assembleRelease bundleRelease`
(debug APK, release APK, AAB; arm64-v8a primary, x86_64 and
universal retained). Permissions are only QUERY_ALL_PACKAGES and
INTERNET (user-tapped live checks), audited in tests.

## Signing (developer's key, never committed)

Release signing is read from `keystore.properties` (git-ignored,
see `keystore.properties.example`) or environment variables
`SAFEPHONE_STORE_FILE`, `SAFEPHONE_STORE_PASSWORD`,
`SAFEPHONE_KEY_ALIAS`, `SAFEPHONE_KEY_PASSWORD`. No key or
password is stored in this repository, and no tool here creates
or replaces the developer's signing identity.

Until the developer creates his own keystore, release APK/AAB
artifacts are unsigned and must not be distributed. The release
gate reports this as FAIL.

## Key backup and recovery

The developer creates the keystore himself, keeps at least two
offline backups, and stores passwords in his own password
manager — never in chat, never in git. Losing the key means
existing installs cannot be updated under the same identity;
there is no recovery by the tooling. Play publication is manual
and never automatic.
