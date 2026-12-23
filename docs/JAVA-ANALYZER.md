# Java Source Code Security Analyzer (Phase 42)

SafePhone BD v2.0.0 — `web/src/java.ts`, integrated into the
Universal Multi-Language Source Code Security Analyzer
(`web/src/source.ts`), the CLI (compiled-engine reuse) and the
research rule catalog.

## Parser decision

JavaParser, Eclipse JDT and Spoon are JVM libraries. They cannot
run in the offline browser PWA or on a phone without a server/JVM,
and uploading source code to an external service would break the
local-first privacy model. Phase 42 therefore ships a genuine
Java lexer + recursive-descent parser written in TypeScript:

- Compilation unit, package, imports (incl. static/wildcard)
- Class/interface/enum/record/annotation declarations, nested types
- Fields, methods, constructors, initializer blocks, enum constants
- Annotations with named/array element values
- Generics (parsed, not type-checked), lambdas, method references
- Statements (if/for/while/do/try-with-resources/switch/yield/…)
- Expressions with Java precedence, casts, ternary, array creation
  and initializers, anonymous classes, switch expressions
- Error recovery with parse diagnostics; malformed files never crash
  the analyzer. Unparseable fragments fall back to clearly-labelled
  token-pattern rules.

Tested syntax fixtures: Java 8 (lambdas, streams, method refs),
Java 11 (`var`, nested classes), Java 17 (records, sealed types,
text blocks, pattern-matching `instanceof`, switch expressions),
Java 21 (switch pattern matching, record patterns, `case null`).
This is **not** full JLS compliance: there is no classpath symbol
resolution, overload resolution is name-based, and type inference
is limited to declared types.

## Analysis

- Intra-procedural taint: sources include `@RequestParam`,
  `@PathVariable`, `@RequestBody`, `@RequestHeader`, `@CookieValue`,
  servlet `getParameter/getHeader/...`, `Scanner`/`readLine`,
  environment access; controller method parameters are treated as
  user input. Sanitizers include HTML/LDAP encoders and numeric
  parsing. `StringBuilder.append` and string concatenation propagate
  taint; constant folding resolves literal/`static final` strings.
- Inter-file: method summaries (returns tainted parameter / returns
  source / sanitizes) and cross-file shared-secret detection.
- Findings carry file, line, column, redacted evidence, rule ID,
  severity, CWE, OWASP mapping, confidence, BN+EN explanation and
  remediation, and a classification: CONFIRMED (tainted/constant
  evidence), POTENTIAL / manual-review, or informational.
- 51 rules: 11 upgraded SRC IDs (SRC-001/002/013/050–058) plus
  JAVA-101…126 (injection, file, auth, crypto, Java-specific,
  application security), JAVA-201…209 (Spring Security) and
  JAVA-301…305 (dependencies). Every rule has a positive and a
  safe-code fixture in `web/test-phase42.mjs`.
- Spring: `SecurityFilterChain`, `requestMatchers`/`permitAll`
  (sensitive paths and `anyRequest`), CSRF-disable judged in context
  (session auth = potential finding; stateless token API =
  informational manual-review, never auto-vulnerable), CORS
  wildcard+credentials, `NoOpPasswordEncoder`, actuator exposure
  (code + `application.properties`/YAML), method-level authorization
  gaps (potential), disabled security headers, hardcoded
  remember-me keys.
- Dependencies: `pom.xml` (properties, parent/BOM,
  dependencyManagement, scopes, repositories), `build.gradle` /
  `build.gradle.kts` (string/map notation, platform BOMs,
  repositories, file dependencies) and `libs.versions.toml`
  version catalogs are parsed declaratively — build scripts are
  **never executed**. Vulnerability matching uses only
  user-imported threat-intelligence data (advisory ID, affected
  range, source and dataset freshness are shown); the shipped
  dataset is empty and no CVE is ever invented.
- Rule management: structured registry with version, CWE/OWASP,
  false-positive notes and evidence requirements;
  `disabledRules`/`enabledOnly` configuration; declarative custom
  rules (sink method / annotation / string match) — custom rules
  cannot execute arbitrary code.
- Reports: shared SafePhone finding schema JSON, SARIF 2.1.0,
  CSV and HTML (`javaReportSarif/Csv/Html/Json`). PDF is not
  supported by the existing report engine and is not faked.
  SARIF is structurally validated in tests; the official SARIF
  validator is not available offline.
- Safety/performance: analyzed code and build scripts are never
  executed, nothing is uploaded, ZIP path-traversal protections in
  the project scanner are preserved, per-file/total size caps and
  cancellation (`shouldCancel`) are supported. Benchmarks in the
  Phase 42 report are measured, not estimated.

## Known limitations

- No JVM parser, no classpath/type resolution (see above).
- Android APK rebuild is blocked in the build environment (no
  Java/Gradle); Android visual QA needs the Redmi 14C phone test.
- Shipped threat-intelligence dataset is empty by design.
- Public release remains NOT READY (phone test, keystore, hosting
  decision, real intel data, CI execution).
