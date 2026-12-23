# Go (Golang) Source Code Security Analyzer (Phase 47)

SafePhone BD v2.0.0 — `web/src/go.ts`, integrated into the
Universal Multi-Language Source Code Security Analyzer
(`web/src/source.ts`), the CLI (compiled-engine reuse) and the
research rule catalog (GO family, 66 rules).

## Parser / data-flow decision

`go/parser`, `go/ast`, `go/types` and
`golang.org/x/tools/go/ssa` need the Go toolchain/runtime, which
cannot run in the offline browser PWA on the phone; bundling a Go
runtime/WASM build would bloat the app, and a server-side parser
would require uploading source code and break local-first
privacy. Phase 47 therefore ships a genuine Go lexer +
recursive-descent/Pratt parser written in TypeScript:

- Semicolon insertion, interpreted/raw strings, rune literals,
  comments, build-tag capture (`//go:build`, `// +build`)
- Package/imports (aliases, dot/blank), functions/methods with
  receivers, interfaces/structs with tags, generics (type
  parameters, constraints incl. `~` and union elements),
  goroutine/defer/select/channel operations, composite literals,
  type assertions/switch, closures, variadic parameters,
  multiple returns, iota/const/var blocks, labels/goto
- Syntax-error diagnostics with recovery; malformed files never
  crash; unparseable fragments fall back to clearly-labelled
  token rules

Data-flow is **flow-sensitive analysis with SSA-like versioned
variable definitions, phi-like merges at branch joins and
def-use tracking**. It is labelled that way everywhere.

**Not claimed:** `go/parser` equivalence, true SSA construction
(`golang.org/x/tools/go/ssa`), complete semantic/type checking,
or full race detection. Type awareness is limited to declared
types and known standard-library/framework signatures; summaries
are name-based within the supplied files.

Syntax fixtures cover Go 1.18 (generics), 1.21 (`min`/`max`/
`clear`), 1.22 (range-over-int) and the 1.23 range-over-func
shape as genuinely parsed.

## Taint analysis

Sources: `r.URL.Query()`, `FormValue`/`PostFormValue`, headers
and cookies, `io.ReadAll(r.Body)`, multipart files
(`FormFile`, uploaded `Filename`), `os.Args`, `os.Getenv`
(context), flags, Gin `ctx.Query/Param/PostForm`, Echo
`c.QueryParam/FormValue`, Fiber `c.Query/Params`, function
parameters (potential). Propagation: assignment, `fmt.Sprintf`,
concatenation, `[]byte`/string conversion, struct fields,
interprocedural + cross-package summaries within supplied
files. Sanitizers: parameterized SQL placeholders,
`html/template` autoescaping (vs `text/template`),
`filepath.Clean` + prefix check, URL parse + allowlist
patterns, `strconv.Atoi` numeric conversion, `ldap.EscapeFilter`,
validators. Sinks: DB query/exec formatting,
`exec.Command` shell construction (`sh -c` tainted; fixed
program + argument array is safe), file paths, template
parsing/execution, SSRF, open redirect, response-header values
(CRLF), log injection (observation). Findings carry
source-to-sink taint-flow evidence; secrets are redacted from
evidence. CONFIRMED = tainted/constant evidence; POTENTIAL =
manual review. Sensitive package/function presence alone is
never a finding.

## Rules (66, 41 CWE)

10 upgraded SRC IDs (SRC-001/002/013/034/090–095) + GO-101..130
core (LDAP/XPath/template/header/log injection, SSRF, cleartext
HTTP, weak TLS, redirect, CORS, JWT, cookie flags, bcrypt cost,
token comparison, hardcoded AES key, GCM nonce, DES/RC4, file
permissions, predictable temp files, zip-slip, shared-map
goroutine access as potential/manual-review, context cancel,
resource leaks, `unsafe.Pointer` arithmetic, reflection,
`plugin.Open`, XML decoder strictness, pprof/expvar exposure,
`http.Server` timeouts, request-body size limits) +
HTTP-201..204 (net/http), GIN-211..215 (Gin), ECHO-221..225
(Echo), FIBER-231..235 (Fiber) + GO-301..307 (module
dependencies). Frameworks are context-detected by imports and
only claimed with dedicated rules + tests; plain Go receives no
framework findings. Every rule has a positive fixture and a
safe negative fixture (parameterized SQL, `exec.Command`
argument array, `html/template`, `InsecureSkipVerify: false`,
bcrypt cost 12, `crypto/rand`, cookie flags set, server
timeouts, mutex-protected map, `defer resp.Body.Close()`,
zip-slip prefix check must not flag). Rules can be
enabled/disabled, suppressed with justification, and extended
with declarative custom rules (sink method / string match; no
code runs).

## Modules / dependency intelligence

Static parsing only — `go get`, `go install`, builds and module
init code are never run. `go.mod` (module, go version, require
direct/indirect, replace incl. local-path and fork observation,
exclude/retract), `go.sum` (hash presence vs go.mod), `go.work`
(use/replace). Advisory correlation happens **only** against
imported genuine OSV/Go vulnerability DB/NVD intel with module
path + version-range matching; source and freshness are shown.
The shipped dataset is empty and no GO-/CVE IDs are ever
fabricated. `vendor/` is excluded by default (documented,
opt-in to include). Project analysis covers single/multi-
package modules and workspaces with package mapping, build-tag
awareness, cancellation, deduplication, size caps and
path-traversal-safe traversal.

## Reports / UI

Unified finding schema (rule, title, severity, confidence,
CWE/OWASP, file, line/column, redacted evidence, data-flow
evidence, BN+EN remediation, references, analyzer version).
Exports: JSON, SARIF 2.1.0 (structural validation; the official
validator is unavailable offline), CSV, HTML and a real
zero-dependency PDF 1.4. Reports include summary, Go version
from go.mod, packages analyzed, severity counts, dependency
results, limitations and timestamp. The analyzer runs in the
existing Source module UI (BN+EN, Phase 40 design): framework
detection, scan configuration, real progress, severity filter,
evidence + data-flow view, dependency view, export.

## Performance / platforms

Measured on the build VM (not a phone guarantee): 50 files /
2,500 LOC ≈ 320–390 ms; one 4,001 LOC file ≈ 20–60 ms. No
type-check/SSA overhead exists to measure (N/A, honestly). The
engine is plain JavaScript in the PWA — ARM64 phone execution
is the same JS engine; Redmi 14C phone test is pending. No Go
runtime is bundled into Android or Web; Android is untouched by
this phase. Analyzed Go programs, build scripts and module
init code are never executed, and no paid APIs or LLM/AI are
used.

## Known limitations

Own TypeScript parser (not `go/parser`), SSA-like data-flow
(not `x/tools/ssa`), no complete type checker, name-based
summaries, shipped intel dataset empty, concurrency findings
are potential/manual-review (no race-detection claim), Android
APK rebuild/phone test pending. Status: PARTIALLY COMPLETE,
local only, version stays 2.0.0.
