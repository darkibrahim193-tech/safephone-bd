# Android Application (Kotlin)

Kotlin + Jetpack Compose app: UI (6 tabs), lifecycle, permissions,
device/app audit orchestration, encrypted local storage, PDF reports,
Bengali/English. Native engines are integrated through JNI:
Rust (`../rust-engine`), C++ (`../cpp-engine`), Go (`../go-engine`),
with prebuilt `.so` files in `src/main/jniLibs/` (arm64-v8a, x86_64).

This module intentionally stays at `app/` (not moved under `android/`)
so the proven Gradle build, signing and CI paths are not broken by a
directory rename. See `../ARCHITECTURE.md`.

Build: `./gradlew assembleDebug` from the repository root.
