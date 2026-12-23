# C# / .NET Source Code Security Analyzer (Phase 50)

SafePhone BD v2.0.0 · Developer: DARK IBRAHIM · Local only.

## What it is

A genuine C# lexer + recursive-descent/Pratt parser in TypeScript
(`web/src/csharp.ts`, ~6,000 lines) producing a real AST —
namespaces (block + file-scoped, global usings), classes / structs /
records / record structs / interfaces / enums / delegates, generics,
primary constructors, attributes, properties / indexers / events /
operators, extension methods, nullable reference types, async/await,
LINQ query syntax + method chains, lambdas, pattern matching
(`is` patterns, switch expressions, property / list / relational /
and-or-not patterns), top-level statements, collection expressions,
target-typed `new`, interpolated / verbatim / raw string literals,
preprocessor directives (recorded; both `#if` branches are kept and
analyzed), and partial classes merged across files by type name.
On top of the AST: flow-sensitive AST data-flow (branch clone/merge,
guard sanitization, interprocedural and cross-file summaries),
ASP.NET Core and Entity Framework Core context rules, desktop/MAUI
rules, and static NuGet / project / configuration intelligence.

It runs fully offline in the browser PWA and CLI (JS engine, so the
same code runs on Android ARM64 through the PWA). Scanned projects,
MSBuild targets, source generators and NuGet scripts are **never
executed**; packages are never restored; source is never uploaded.
No LLM, no paid APIs, no .NET runtime bundled into Android, no new
runtime dependencies.

## Parser decision (honest)

Roslyn (Microsoft.CodeAnalysis.CSharp — syntax trees, semantic
models, CFG/dataflow, IOperation) needs the .NET runtime. It cannot
run in the offline browser PWA on a phone, and bundling .NET into
the Android app is not justified, so **Roslyn is not used**
(`CSHARP_ROSLYN_VERSION = "not used"`; no version is invented).
This is a clearly labelled supported analysis mode, **not**
compiler-grade semantic analysis:

- No semantic model, no full type inference: name-based symbol
  resolution + declared-type tracking within the supplied files.
- Source generators are static metadata only (analyzer references
  read from `.csproj`); generated code that is not supplied as
  source cannot be analyzed, and `obj/`/`bin/` output is excluded.
- Conditional compilation symbols are recorded, not evaluated;
  code in every `#if` branch is analyzed.
- Error recovery with a clearly labelled token-pattern fallback
  only when a file is genuinely unparseable (no declarations plus
  a parser-recovery diagnostic).
- Missing `[Authorize]` is judged against the effective
  configuration (global `FallbackPolicy` /
  `RequireAuthenticatedUser`, explicit `[AllowAnonymous]`,
  controller vs action) and reported as POTENTIAL/manual-review
  where it cannot be proven — an absent attribute alone is never
  auto-reported as a vulnerability.

Language versions fixture-tested: C# 8 (nullable reference types,
switch expressions, using declarations), 9 (records, top-level
statements, target-typed `new`), 10 (file-scoped namespaces,
global usings, record structs), 11 (raw string literals, list
patterns, `required` members), 12 (primary constructors,
collection expressions), 13 (`params` collections syntax).
Target frameworks are read statically from `.csproj`
(`TargetFramework(s)`, `LangVersion`, `Nullable`, SDK) and
displayed; they are not compiled against.

## Rules

105 rules across 16 categories (injection, web, authentication,
authorization, cryptography, serialization, xml, filesystem,
process, data-protection, aspnet, ef, dependency, configuration,
desktop, mobile), 48 distinct CWE IDs, OWASP mapping, BN+EN
name/description/remediation, false-positive notes, references and
rule versions. The 11 pre-existing token-aware C# rule IDs
(SRC-001, SRC-002, SRC-013, SRC-034, SRC-058, SRC-110…SRC-115) are
preserved and upgraded to AST/data-flow detection; new families are
CS-101…140 (core), ASP-201…214 (ASP.NET Core), EF-301…309
(EF Core / ADO.NET / Dapper), NUGET-401…413 (supply chain),
CFG-501…510 (configuration) and CS-601…608 (desktop/MAUI).
Every rule has a vulnerable positive fixture and a safe negative
fixture (parameterized `SqlCommand` / `FromSqlInterpolated`,
`LocalRedirect`, `HtmlEncoder`, PBKDF2, `RandomNumberGenerator`,
full JWT validation, specific-origin CORS, `[Authorize]` / global
fallback, `DtdProcessing.Prohibit`, `TypeNameHandling.None` are
not flagged). Rules can be disabled, enabled selectively,
suppressed with `// safephone:suppress RULE reason` or options,
and extended with declarative custom regex rules.

Findings are classified CONFIRMED (HTTP / upload / environment /
configuration / external-API / command-line / deep-link source
evidence), POTENTIAL (parameter or dynamic evidence — manual
review) or OBSERVATION, with evidence-based confidence and
source-to-sink evidence. Secret values are always redacted.

## Taint

Sources: `[FromQuery]`/`[FromBody]`/`[FromRoute]`/`[FromHeader]`/
`[FromForm]`/`[FromCookie]` parameters, public controller action
parameters, `Request.Query/Form/Headers/Cookies/RouteValues/Body/
Path`, `IFormFile` uploads, environment variables, `IConfiguration`
values, external API responses, `Console.ReadLine`, `Main` args and
MAUI deep-link URIs. Sinks: SQL, `Process.Start`, filesystem paths,
dynamic compilation, Razor `Html.Raw`, XML parsers, `HttpClient`
URLs, deserializers and sensitive logging. Sanitizers include
parameterized queries, `HtmlEncoder`/`UrlEncode`, `Url.IsLocalUrl`,
path canonicalization + prefix checks, allowlist/host guards,
`Regex.IsMatch` validation and numeric/`Guid` parsing.
Interprocedural summaries (sink parameters, return taint) work
across methods and files for supplied source; this is a practical
summary analysis, not a complete interprocedural proof — aliasing
through unscanned code can still matter.

## ASP.NET Core / EF Core / desktop / MAUI

ASP.NET Core (context-detected): controllers and Minimal APIs
(`MapGet`/`MapPost`, `RequireAuthorization`/`AllowAnonymous`),
middleware ordering (`UseAuthentication` before
`UseAuthorization`), HTTPS/HSTS and security-header observations,
CORS (`AllowAnyOrigin` + `AllowCredentials` is a finding,
specific origins are safe), antiforgery/CSRF, JWT bearer and
OIDC configuration, cookie flags, rate-limiting and request-size
observations, upload validation and open redirect.
EF Core / ADO.NET / Dapper: `FromSqlRaw`/`ExecuteSqlRaw` with
interpolated or concatenated taint vs parameterized
`FromSqlInterpolated`, `SqlCommand` text concatenation vs
parameters, Dapper interpolation vs anonymous-object parameters,
connection-string secrets, `EnableSensitiveDataLogging` outside
development, dynamic stored-procedure SQL and
`TrustServerCertificate`.
Desktop/MAUI rules exist only with dedicated fixtures: named-pipe
ACL observation, plaintext credential storage vs DPAPI/Credential
Manager, MAUI `Preferences` vs `SecureStorage` for tokens, deep
link validation, WebView tainted source/JS bridge,
AndroidManifest exported/cleartext, WCF `SecurityMode.None` and
clipboard secrets. No platform coverage is claimed beyond these
fixtures.

## Project, NuGet and configuration (static only)

`.cs`, `.csproj`, `.sln`/`.slnx` (project mapping),
`Directory.Build.props/targets` (custom targets are an
observation, never executed), `Directory.Packages.props` (central
versions), `global.json` (SDK version), `NuGet.config` (sources,
source mapping), `packages.lock.json` (direct/transitive) and
legacy `packages.config` are parsed statically — MSBuild is never
run and packages are never restored. `obj/` and `bin/` are
excluded. NuGet checks cover floating versions, HTTP sources,
unknown feeds, dependency-confusion potential (internal-name
package without source mapping), lockfile inconsistency, legacy
`packages.config`, clear-text feed credentials and open version
ranges; SBOM purls use `pkg:nuget/`. Advisory and outdated
correlation uses **only imported** OSV/NVD/GitHub Advisory intel
with accurate version ranges (including NuGet interval notation);
the shipped dataset is empty and no advisory is ever fabricated.
Configuration checks cover `appsettings*.json` secrets and
connection strings (always redacted), `DetailedErrors`, logging
levels, `web.config` debug/customErrors/trace, wildcard hosts,
weak signing keys and `launchSettings.json` (development-only
note). Secret values are never displayed.

## Reports

JSON, SARIF 2.1.0 (structural validation in tests; the official
SARIF validator is not available offline), CSV, HTML and a real
zero-dependency PDF 1.4 generator. Reports carry solution/project
metadata, target frameworks, framework detection, severity counts,
evidence, taint paths, NuGet results, limitations and timestamps,
and state plainly that Roslyn is not used.

## Performance and platforms

Measured in `web/test-phase50.mjs` (Node, this machine): a
41-file / 684-LOC synthetic project parses in ~50–140 ms and
analyzes in ~55–130 ms; dependency parsing ~0.2 ms. Semantic-model
overhead is N/A (there is no semantic model). ARM64 support is the
JS engine in the offline PWA — local browser analysis only; there
is no backend full-solution analysis. Linux/Windows/macOS support
is browser/PWA and CLI only; no native build is claimed. Real-phone
(Redmi 14C) testing is still pending, as are the developer's
release keystore, a hosting decision and real intel data — the
analyzer is local-only and not a public release.
