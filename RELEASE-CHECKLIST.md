# SafePhone BD — Release Checklist

Version 2.0.0 · `com.darkibrahim.safephone`

## Before building a release

- [ ] `./gradlew testDebugUnitTest` passes (110 Kotlin tests at Phase 05.5).
- [ ] `cargo test` in `rust-engine/` passes (52 Rust tests, unchanged in Phase 05.5).
- [ ] C++ host tests pass: `cmake -S cpp-engine -B build-cpp && cmake --build build-cpp && ./build-cpp/binary_inspect_tests` (647 checks).
- [ ] Native libraries rebuilt if Rust changed: `rust-engine/build-native.sh`; if C++ changed: `cpp-engine/build-native.sh` (arm64-v8a + x86_64, 16 KB aligned).
      (arm64-v8a + x86_64 in `app/src/main/jniLibs/`, 16 KB LOAD alignment
      verified with `llvm-readelf -lW`).
- [ ] On the phone, About shows "Native Rust engine চালু আছে" and the link
      checker verdict shows the Rust engine line (fallback line otherwise).
- [ ] Debug APK installed and checked on a real phone (scan, app list,
      link checker, solutions, about, dark/light, Bengali/English).
- [ ] Version code/name confirmed for this release.
- [ ] Blocklist reviewed: entries only from a verified source, source noted
      in SECURITY-DETECTION.md (the shipped seed is example domains only).
- [ ] Privacy policy hosted at a public URL and linked in the store listing
      (PRIVACY.md content matches actual app behaviour).

## Signing

- [ ] Release keystore created once with `keytool` (see README) and backed
      up in at least two safe places. Losing it ends Play Store updates.
- [ ] `keystore.properties` filled in locally (never committed) or
      `SAFEPHONE_*` environment variables set.
- [ ] `./gradlew bundleRelease` produces
      `app/build/outputs/bundle/release/app-release.aab`.
- [ ] AAB verified with `bundletool` / Play Console internal testing track
      before production.

## Play Store: QUERY_ALL_PACKAGES declaration (draft)

> SafePhone BD's core function is auditing the permissions and special
> access of apps installed on the user's device, to warn about risky
> permission combinations (for example SMS + contacts), accessibility or
> device-admin abuse, and sideloaded apps. This requires visibility of the
> installed package list, which is why the app declares
> QUERY_ALL_PACKAGES. Analysis happens on the device. The app also
> declares INTERNET solely for a user-triggered live DNS/TLS/HTTP check
> of a domain the user enters; no other data leaves the phone. The
> package list is never stored or transmitted.

- [ ] Declaration form submitted with the text above (adjusted if Play asks
      for a demo video: record Dashboard scan → Apps list → app detail).
- [ ] Data safety form: no data collected/shared by the developer; note
      the user-triggered live check sends the entered domain to DNS and
      that domain's server (declare accordingly).
- [ ] Store listing: screenshots from a real device, Bengali + English
      descriptions, developer contact Telegram @Hunter_1B4H14.
- [ ] Content rating questionnaire completed.

## Phase 6 checks

- [ ] Phone test: Settings → My data & privacy counts are correct;
      each delete (history/lists/threat/all) empties the UI and survives
      an app restart.
- [ ] Phone test: upgrade install over the previous version keeps
      history/lists (plaintext → encrypted migration) with no reset
      notice.
- [ ] Phone test: screenshot-protection toggle blocks screenshots when
      on and allows them when off.
- [ ] Data safety form unchanged: no data collected, no data shared.

## After release

- [ ] Tag the release in version control and archive the exact AAB + mapping
      file (`app/build/outputs/mapping/release/mapping.txt`).
- [ ] Keep the keystore and passwords out of the repository forever.


## Phase 06.5 checks

- [ ] Phone test: About shows Go network engine active; live check of a
      known domain returns DNS/TLS/HTTP findings; paste modes work
      offline (airplane mode); private IP target is refused.
- [ ] Play declaration updated for INTERNET use (live check only).
