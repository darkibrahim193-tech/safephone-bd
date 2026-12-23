# Android UI Architecture

Kotlin + Jetpack Compose + Material 3 (existing; no migration).
SafePhoneTheme (dark/light/system) in Design.kt now reads brand colors,
radius, control height and touch target from generated DesignTokens.kt
(design/tokens.json), so Android and Web share one palette. Reusable
components: BrandCard, PrimaryAction, SecondaryAction, ScoreRing
(contentDescription + stateDescription), SeverityChip (text label, not
color alone), StateMessage, SectionHeader (heading semantics).

Phase 38 Android changes are token wiring only — no new permissions
(aapt2: QUERY_ALL_PACKAGES + INTERNET, unchanged), versionName 2.0.0 /
versionCode 1002 (arm64), debug APK rebuilt and verified. Visual
verification on a real device/emulator was NOT performed (none
available here) — pending MD's Redmi 14C phone test; do not claim
otherwise. Light-theme and risk-on-dark literal colors (15) remain in
Design.kt/AppIcon.kt/MainActivity.kt, documented in DESIGN_TOKENS.md.

## Premium token migration

Android `Brand` colors now read the premium tokens (blood red primary
with white text at 5.88:1, border token for outline, light/risk
colors token-bound where a token exists; on-dark risk variants remain
documented literals). Bottom navigation (Material 3 NavigationBar),
touch targets and status-bar integration were already present and are
unchanged. In this run `assembleDebug` was blocked by Gradle plugin
resolution over the network (plugin not in cache, proxy SSL failure),
so the APK was not rebuilt; manifest permissions/version were verified
on the existing APK with aapt2 (QUERY_ALL_PACKAGES + INTERNET,
versionName 2.0.0, versionCode 1002). Visual verification still
requires the real-phone test.
