# Dart & Flutter Source Code Security Analyzer (Phase 52)

SafePhone BD v2.0.0 · Developer: DARK IBRAHIM · Local only.

## What it is

A genuine Dart lexer + recursive-descent/Pratt parser in TypeScript
(`web/src/dart.ts`, ~5,750 lines) producing a real AST — classes /
mixins / extensions / enhanced enums, generics, async/await and
Futures, Streams, isolates (`Isolate.spawn`, `SendPort` /
`ReceivePort`), null safety (`?`, `!`, `late`, `required`),
exception handling, annotations/metadata, imports/exports
(`show`/`hide`/`deferred`, `part`/`part of`), Dart 3 records and
patterns (record types, switch expressions, pattern matching,
sealed classes, `base`/`interface`/`final`/`mixin class`
modifiers), cascades (`..`, `?..`), spread and collection-if/for,
string interpolation (holes parsed as expressions), named/optional
parameters, getters/setters, operators, typedefs, and FFI
(`dart:ffi`). On top of the AST: flow-sensitive AST data-flow
(branch clone/merge, interprocedural and cross-file summaries),
Flutter platform configuration analysis (AndroidManifest.xml,
network_security_config.xml, Info.plist, entitlements,
PrivacyInfo.xcprivacy, Firestore/Storage rules, Firebase config)
with code/config correlation, and static pub / Gradle / CocoaPods
dependency intelligence.

It runs fully offline in the browser PWA and CLI (JS engine, so the
same code runs on Android ARM64 through the PWA). Scanned code,
`pub get`, `flutter build`, project scripts and dependency scripts
are **never executed**; packages are never installed; source is
never uploaded. No LLM, no paid APIs, no Dart/Flutter SDK bundled
into Android, no new runtime dependencies.

## Parser decision (honest)

The Dart Analyzer package, Analysis Server and element/type
analysis need the Dart SDK runtime. They cannot run in the offline
browser PWA on a phone, and bundling a Dart/Flutter SDK into the
Android app is not justified, so **Dart Analyzer is not used**
(`dartAnalyzerPackageVersion = "not used"` in reports; no version
is invented). A desktop/remote analysis service would need a
separate hosting decision and is only a future option. This is a
clearly labelled supported analysis mode, **not** compiler-grade
semantic analysis:

- No semantic model, no full type inference, no element
  resolution: name-based symbol resolution + declared-type tracking
  within the supplied files.
- Flutter coverage is framework API patterns (WebView, platform
  channels, secure storage, local_auth, Firebase, go_router,
  Dio/http, sqflite, permission_handler, file_picker,
  WorkManager) — no Flutter SDK version is claimed.
- Configuration findings are inspection evidence, not runtime
  exploitation proof; absence/uncertain cases are labelled
  POTENTIAL/OBSERVATION.
- Error recovery with a clearly labelled token-pattern fallback
  only when a file is genuinely unparseable.

Dart syntax fixture-tested: 2.12 null safety (`?`, `!`, `late`,
`required`), 2.17 super parameters and enhanced enums, 3.0 records
/ patterns / sealed classes / class modifiers / switch
expressions, plus cascades, collection-if/for/spread, isolates,
FFI and platform channels. The pubspec SDK constraint, when
supplied, is reported as the project's declared constraint.

## Rules

113 rules (42 CWE, 23 categories): the 9 pre-existing Dart SRC IDs
preserved and upgraded (SRC-001/002 secrets, SRC-013 md5/sha1,
SRC-034 TLS validation, SRC-130 Process shell, SRC-131 sqflite
rawQuery, SRC-132 badCertificateCallback, SRC-133 weak Random,
SRC-134 innerHtml), DART-101…144 (SQL variants, Process, path,
SSRF, launchUrl, cleartext, AES ECB/static IV, DES/RC4, password
hashing, hardcoded keys, SharedPreferences/Hive/sqflite storage,
sensitive logs/clipboard, deserialization, mirrors/Function.apply/
spawnUri/FFI, exception handling, JWT, predictable temp/seed,
Dio logging, hardcoded Authorization, fromEnvironment secrets,
assert-only auth, XML, zip slip, plaintext password compare,
token-in-URL, cookies, CORS, PBKDF2/RSA strength, plain-file
secrets, print, kDebugMode auth bypass), FLUTTER-201…240
(AndroidManifest cleartext/debuggable/backup/exported/deep
links/permissions/legacy storage, network config, ATS, URL
schemes, get-task-allow, usage-description correlation, WebView
JavaScript/channels/trust/eval/file-access/mixed content, secure
storage options, biometrics, upload validation, Firebase,
route arguments, go_router redirects, permissions, platform
channels, deep-link navigation, onGenerateRoute, privacy
manifest, lifecycle exposure, WorkManager inputData, associated
domains) and DEP-301…320 (pubspec/pubspec.lock provenance,
git/path/hosted sources, overrides, unbounded constraints, lock
integrity, SDK constraint, Gradle dynamic versions and http
Maven, Podfile git pods, imported-intel advisories/outdated,
lock/constraint mismatch, `.env` bundled as asset, prerelease
dependencies).

Every rule carries severity, evidence-based confidence, CWE,
OWASP MASVS, Bengali + English name/description/remediation, and a
positive + safe-negative fixture (`web/test-phase52.mjs`, 266
checks; measured fixture matrix: source 75/75 positive and 75/75
safe clean, config 18/18 and 18/18, dependency 20/20 and 20/20 —
known-fixture results, not a real-world false-positive rate).

## Firebase distinction (critical)

Firebase public client configuration (`apiKey`, `projectId`,
`appId` in `firebase_options.dart`, `google-services.json`,
`GoogleService-Info.plist`) is **public by design** and is reported
only as an INFO observation (FLUTTER-223: protect with security
rules, App Check and API-key restrictions) — never as a hardcoded
secret. A service-account private key or server key is a secret
finding (SRC-001/SRC-002/FLUTTER-221). This distinction is
test-asserted. Firestore/Storage rules supplied as files are
checked for `allow …: if true` (FLUTTER-222).

## Dependency intelligence

Static parsing only: `pubspec.yaml` (dependencies/dev, git
url/ref, path, hosted custom URL, `dependency_overrides`, SDK
constraints, Flutter assets), `pubspec.lock` (direct/transitive,
hosted/git/path source, version, sha256 presence), Android Gradle
dependencies and Maven repositories in the Flutter project, and
iOS `Podfile`/`Podfile.lock`. SBOM purls use `pkg:pub/`,
`pkg:maven/`, `pkg:cocoapods/`. Advisories and outdated status
come **only** from imported genuine OSV/NVD/GitHub Advisory intel
with source and freshness shown; the shipped dataset is empty and
no CVE or version is ever fabricated.

## Taint

Sources: deep-link URI/query parameters, platform-channel
arguments, WebView JS messages, network responses, clipboard,
route/settings arguments, `Platform.environment`, stdin, file
picker content. Sinks: SQL, `Process`, file paths, WebView
load/evaluate, HTTP URL (SSRF), `launchUrl`, logs, clipboard,
deserialization, dynamic invocation. Sanitizers recognized:
bound SQL arguments (`whereArgs`/placeholders), `int.parse` and
numeric parsing, `Uri.encode*`, `basename`, canonical app-private
directories, `Uri.https` with constant host, sanitize/escape/
validate/canonicalize helpers, HTML escaping. Interprocedural
summaries cover return taint and sink parameters within the
supplied files.

## Reports

JSON, SARIF 2.1.0 (structural validation only — the official
validator is unavailable offline), CSV, HTML and a real generated
PDF 1.4, with severity counts, evidence (secrets always redacted),
CWE/MASVS references, dependency + advisory freshness, platform
findings, limitations and timestamp. Findings use the unified
SafePhone schema and appear in the existing Source module UI
(Bengali + English, Phase 40 premium design).

## Known limitations

- Own parser, not Dart Analyzer: no semantic/element proof,
  name-based resolution; reflection (`dart:mirrors`), dynamic
  dispatch and generated code (build_runner output not supplied)
  can hide flows.
- Native Android/iOS code behind platform channels is not
  analyzed by this engine (Kotlin/Swift engines cover supplied
  native files separately).
- Runtime behavior (actual TLS, WebView navigation, Firebase
  rules deployed server-side) cannot be proven from supplied
  files; such findings stay POTENTIAL/OBSERVATION.
- Advisory coverage depends entirely on imported intel; shipped
  dataset is empty.
- Android APK rebuild and Redmi 14C phone test are still pending
  (no Java/Gradle in the build environment); ARM64 support is by
  design through the JS PWA, not yet phone-verified for this
  phase.
