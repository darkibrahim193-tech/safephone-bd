# Swift Source Code Security Analyzer (Phase 51)

SafePhone BD v2.0.0 · Developer: DARK IBRAHIM · Local only.

## What it is

A genuine Swift lexer + recursive-descent/Pratt parser in TypeScript
(`web/src/swift.ts`, ~5,260 lines) producing a real AST — classes /
structs / enums (associated values, raw values) / protocols /
extensions / actors, generics with constraints, opaque `some` /
existential `any`, closures (trailing and labelled trailing closures,
capture lists such as `[weak self]`), property wrappers (`@State`,
`@Published`, `@AppStorage`, `@Environment`, custom wrappers),
async/await, throws / do-catch / typed throws, optionals (force
unwrap, optional chaining, nil coalescing, `guard let` / `if let`),
unsafe pointer operations, imports and access control, attributes
(`@objc`, `@available`, `@MainActor`, `@Sendable`), result builders
(SwiftUI `body`), string interpolation (holes parsed as expressions),
key paths, raw and multiline strings, nested block comments, and
macro declarations/invocations as syntax. On top of the AST:
flow-sensitive AST data-flow (branch clone/merge, guard
sanitization, interprocedural and cross-file summaries), iOS/macOS
configuration analysis (Info.plist, entitlements,
PrivacyInfo.xcprivacy, `project.pbxproj`) with code/config
correlation, and static SwiftPM / CocoaPods / Carthage dependency
intelligence.

It runs fully offline in the browser PWA and CLI (JS engine, so the
same code runs on Android ARM64 through the PWA). Scanned code,
`Package.swift`, Xcode build script phases and CocoaPods hooks are
**never executed**; dependencies are never installed; source is
never uploaded. No LLM, no paid APIs, no Swift compiler/Xcode
bundled into Android, no new runtime dependencies.

## Parser decision (honest)

SwiftSyntax, the Swift compiler AST and SourceKit need the Swift
toolchain (SourceKit effectively Apple platforms). They cannot run
in the offline browser PWA on a phone, and bundling a Swift
toolchain into the Android app is not justified, so **SwiftSyntax /
SourceKit are not used** (`swiftSyntaxVersion = "not used"` in
reports; no version is invented). A desktop/remote analysis service
would need a separate hosting decision and is only a future option.
This is a clearly labelled supported analysis mode, **not**
compiler-grade semantic analysis:

- No semantic model, no full type inference, no Swift 6
  concurrency-checking proof: name-based symbol resolution +
  declared-type tracking within the supplied files.
- Macros are parsed as invocation/declaration syntax only — never
  expanded or executed — so macro-generated code can be missed.
- Configuration-absence findings (missing permission description,
  missing associated domains, missing privacy declaration) are
  reported as POTENTIAL/OBSERVATION where the effective
  configuration cannot be proven from the supplied files; an absent
  key alone is never auto-reported as a confirmed vulnerability.
- Error recovery with a clearly labelled token-pattern fallback
  only when a file is genuinely unparseable.

Swift syntax fixture-tested: core Swift 5.x (actors, async/await,
property wrappers, result builders, opaque/existential types),
Swift 5.9 macro declarations/invocations, parameter packs and
`~Copyable`/`@Observable` syntax as parsed, and Swift 6
language-mode syntax (`sending`/`isolated` parameters,
`@preconcurrency`, `nonisolated(unsafe)`, typed throws) — syntax
only, with no compiler concurrency-checking claim. No Swift
5.10-specific feature is separately claimed.

## Rules

99 rules, 51 CWE, 11 categories (core, unsafe, memory, lifetime,
concurrency, network, crypto, ios-config, storage, webview,
dependency):

- 9 upgraded SRC IDs preserved from the earlier token-aware Swift
  analyzer (`SRC-001`, `SRC-002`, `SRC-013`, `SRC-034`, `SRC-120`
  … `SRC-124`), now AST/data-flow based.
- `SW-101` … `SW-158` (58): SQL/command/path/URL injection,
  open redirect and SSRF, host-validation bypass patterns, TLS
  challenge/redirect handling, sensitive logs, weak crypto and
  random, static IV / AES-GCM nonce reuse, PBKDF2 rounds, unsafe
  pointers and memory lifetime, retain cycles, `unowned`,
  insecure deserialization, Keychain accessibility/access control,
  Secure Enclave patterns, Data Protection, sensitive storage
  (UserDefaults/`@AppStorage`/plain file), pasteboard, biometrics,
  deep-link and WKWebView/JavaScriptCore handling, concurrency
  observations.
- `IOS-201` … `IOS-220` (20): ATS exceptions, file sharing,
  custom URL schemes, get-task-allow, macOS sandbox, hardened
  runtime and its exceptions, keychain access groups, default
  Data Protection, associated-domain wildcards, deployment target,
  Swift version, Xcode script phases (presence only, never
  executed), legacy bitcode, web-content ATS, and code/config
  correlations (permission usage descriptions, privacy
  required-reason APIs, encryption declaration mismatch,
  Universal Link handler without associated domains).
- `DEP-301` … `DEP-312` (12): SwiftPM branch/unpinned/http/binary
  checksum, CocoaPods git/path sources, `post_install` presence
  (observation only, never executed), private spec repos, missing
  `Package.resolved`, Carthage branch pins, branch pins in
  `Package.resolved`, and imported-intel advisory/outdated
  correlation.

Every rule has a positive and a safe-negative fixture, severity,
evidence-based confidence (CONFIRMED / POTENTIAL / OBSERVATION),
CWE, OWASP MASVS mapping where applicable, Bengali + English name
and remediation, references, enable/disable, declarative custom
rules and suppressions. Evidence secrets are always redacted.

Safe patterns are recognized and not flagged: bound SQL parameters,
`[weak self]`, `SecRandomCopyBytes` /
`SystemRandomNumberGenerator`, AES-GCM with a random nonce,
Keychain `WhenUnlockedThisDeviceOnly` with access control, strict
ATS, default URLSession TLS, `NSKeyedUnarchiver` secure coding,
WKWebView origin checks, canonicalized paths, host allowlists.

## Dependencies and intel (honest)

Static parsing only: `Package.swift` (declarative `.package(...)`
and binary-target extraction — the manifest is Swift code and is
never executed), `Package.resolved`, `Podfile`, `Podfile.lock`,
`Cartfile`, `Cartfile.resolved`, `project.pbxproj` build settings,
Info.plist / entitlements / PrivacyInfo.xcprivacy XML. SBOM purls
use `pkg:swift/` and `pkg:cocoapods/`. Advisory and outdated
correlation uses **imported** OSV/NVD/GitHub Advisory intel only,
with source/date/freshness shown; the shipped dataset is empty and
no CVE or version is ever fabricated. Nothing is installed.

## Reports

JSON, SARIF 2.1.0, CSV, HTML and a real zero-dependency PDF, with
summary, Swift/tools version where declared, files, iOS/macOS
platform detection, findings by severity with evidence and line,
dependency results with advisory source/freshness, limitations and
timestamp. SARIF is structurally validated only; the official
validator is unavailable offline.

## Tests

`web/test-phase51.mjs`: 240 passed, 0 failed. Fixture matrix
(known-fixture results, not real-world rates): source positives
66/66, safe clean 66/66; config positives 21/21, safe clean 21/21;
dependency positives 12/12, safe clean 12/12. Secure sample project
produces zero findings. Coverage is not measured. Benchmark is
measured on the build machine only; ARM64 runs through the JS/PWA
engine and the Redmi 14C phone test is still pending.

## Limitations

Own TypeScript parser, not SwiftSyntax/SourceKit: no semantic
model, no Swift 6 concurrency proof, name-based resolution within
supplied files, macros never expanded, configuration-absence
findings are POTENTIAL/OBSERVATION where unprovable, advisory
correlation is imported-intel only with an empty shipped dataset,
SARIF structural validation only, Android APK rebuild blocked (no
Java/Gradle in the build environment; existing APK predates this
analyzer), phone test pending. Honest status: **PARTIALLY
COMPLETE**, local only, version stays 2.0.0.
