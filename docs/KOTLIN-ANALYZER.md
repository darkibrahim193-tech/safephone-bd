# Kotlin + Android Source Code Security Analyzer (Phase 43)

SafePhone BD v2.0.0 — `web/src/kotlin.ts`, integrated into the
Universal Multi-Language Source Code Security Analyzer
(`web/src/source.ts`), the CLI (compiled-engine reuse) and the
research rule catalog (KOTLIN family).

## Parser decision

The Kotlin compiler PSI and Analysis API are JVM libraries. They
cannot run in the offline browser PWA or on a phone without a
server/JVM, and uploading source code to an external service would
break the local-first privacy model. Phase 43 therefore ships a
genuine Kotlin lexer + recursive-descent parser written in
TypeScript:

- Package, imports (incl. aliases/wildcards), file annotations
- Class/interface/data/sealed/enum/annotation/value classes,
  object/companion object, nested types, primary/secondary
  constructors, supertypes, enum entries
- Extension functions/properties, suspend functions, generics
  (parsed, not type-checked), annotations (incl. use-site targets)
- Delegated properties (`by lazy`, `by Delegates.observable`),
  property accessors, destructuring
- Lambdas incl. trailing lambda and implicit `it`, null-safety
  (`?.`, `!!`, Elvis), `when`/`if`/`try` as expressions, string
  templates, ranges, infix calls, DSL builder calls
- Error recovery with parse diagnostics; malformed files never crash
  the analyzer. Unparseable fragments fall back to clearly-labelled
  token-pattern rules.
- Multiplatform source sets (`commonMain`, `androidMain`, …) are
  recognized in project import.

**Not claimed:** full Kotlin compiler compliance, classpath symbol
resolution, complete type inference (declared types + known
Android/framework API names only), overload resolution (name-based),
or full race-condition detection.

## Analysis

- Intra-procedural taint: sources include Intent extras/deep-link
  data, `arguments`/`savedInstanceState` bundles, EditText text,
  clipboard, request parameters; sanitizers include parameterized
  queries, encoders, validators and numeric parsing. String
  templates/concatenation and scope functions (`let`/`run`/`apply`)
  propagate taint.
- Basic inter-file method summaries and cross-file shared-secret
  detection.
- Findings: file/line/column, redacted evidence, rule ID, severity,
  confidence, CWE, OWASP Top 10 / MASVS mapping, BN+EN explanation
  and remediation, classification CONFIRMED / POTENTIAL /
  informational / manual-review.
- Rule management: structured registry (version, CWE/OWASP/MASVS,
  false-positive notes, evidence requirements), `disabledRules` /
  `enabledOnly`, declarative custom rules (sink method / annotation /
  string — no arbitrary code execution).
- Reports: shared-schema JSON, SARIF 2.1.0, CSV, HTML. PDF is not
  supported by the existing report engine and is not faked. SARIF is
  structurally validated in tests; the official validator is
  unavailable offline.
- Cancellation (`shouldCancel`), per-file/total caps preserved.

## Rules — 60

11 upgraded SRC IDs (SRC-001/002/013/034/058/060–065) plus:

- KOTLIN-101…125: LDAP/XPath/expression-eval/dynamic-query
  injection, sensitive logging, plaintext local storage, unsafe
  serialization, hardcoded key/IV, fast password hashing, permissive
  TLS, SSRF, open redirect/deep-link misuse, cleartext HTTP,
  reflection, DexClassLoader dynamic loading, unsafe `!!` on
  security data, GlobalScope/shared-mutable-auth/coroutine-context
  issues (potential/manual-review only), insecure temp/external
  files, Zip Slip, XXE, JWT weakness, plaintext password handling,
  clipboard/share leakage.
- ANDROID-201…218: exported components/providers (permission +
  intent-filter + source correlation; launcher not flagged, exported
  alone is not automatically vulnerable), intent redirection,
  PendingIntent mutability, deep links/App Links, WebView JavaScript
  interface/file access/tainted loadUrl/SSL-error proceed,
  FileProvider paths, runtime permissions, allowBackup,
  cleartext/user-CA network config, debuggable, biometric without
  CryptoObject, insecure IPC, external-storage secrets, weak
  ProGuard/R8 config.
- KOTLIN-301…306: Gradle dependencies (below).

Every rule has a positive fixture and a safe-code fixture
(`web/test-phase43.mjs`); safe patterns (parameterized Room queries,
EncryptedSharedPreferences/Keystore, `exported=false`,
`FLAG_IMMUTABLE`, WebView JavaScript off, SecureRandom, platform
TLS) do not flag.

## Android project analysis

Project import analyzes Kotlin sources together with
`AndroidManifest.xml`, network-security XML, FileProvider paths XML,
`strings.xml` secret names, ProGuard/R8 rules and Gradle files,
using the existing ZIP/file protections (path traversal, size caps).
Imported project code and build scripts are never executed.
Manifest components are correlated with Kotlin classes of the same
name: an exported component whose class handles intent extras /
WebView / SQL / files is reported confirmed; exported with an
intent-filter but no sensitive handling is potential; a launcher
activity is not flagged.

## Dependency analysis

`build.gradle`, `build.gradle.kts` (Kotlin DSL, declarative parsing
only — never executed), `gradle/libs.versions.toml` version
catalogs and `gradle.lockfile` are parsed via the shared Phase 42
dependency parser plus Kotlin/Android plugin checks: dynamic
versions, plain-HTTP repositories, unresolvable/inconsistent
versions, file/flatDir/system sources, outdated/inconsistent Kotlin
plugin versions, and known-vulnerable matching **only** against
user-imported threat-intelligence data (advisory ID, affected range,
source, dataset freshness shown). The shipped dataset is empty — no
CVE is ever invented (test-asserted). Integrates with the existing
Threat Intelligence import and SBOM modules.

## Honest status

PARTIALLY COMPLETE: Web/PWA + CLI engine complete and verified
locally; Android APK rebuild blocked (no Java/JVM in the build
environment), Redmi 14C phone test pending, shipped intel dataset
empty by design, no hosting/upload/push without the developer's
explicit decision. Version stays 2.0.0.
