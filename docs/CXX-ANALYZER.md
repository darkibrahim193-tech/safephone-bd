# C & C++ Source Code Security Analyzer (Phase 48)

SafePhone BD v2.0.0 · Developer: DARK IBRAHIM · Local only.

## What it is

A genuine C/C++ lexer + bounded preprocessor + recursive-descent/
Pratt parser in TypeScript (`web/src/cxx.ts`) producing a real AST,
with control-flow-aware intraprocedural memory-lifecycle,
buffer-capacity and source-to-sink taint analysis, interprocedural
and cross-file summaries, concurrency observations, Android
NDK/JNI rules, and static build-system / compiler-hardening
analysis. It runs fully offline in the browser PWA and CLI.
Scanned source, binaries and build scripts (CMake, Makefile,
configure, Conan) are **never executed**; dependencies are never
installed; source is never uploaded. No LLM, no paid APIs.

## Parser decision (honest)

Clang LibTooling / Clang AST / Clang Static Analyzer / clang-tidy
and tree-sitter native binaries cannot run in the offline browser
PWA on a phone, and bundling LLVM into Android is unjustified size.
This is a clearly labelled supported analysis mode, **not**
compiler-grade semantic analysis:

- No complete type checking; types are used where declared or
  where known libc/STL/OpenSSL/JNI signatures apply.
- No full points-to/alias analysis. Allocation identity is tracked
  through direct aliases; complex aliasing can hide or duplicate
  lifetime findings, so lifetime findings carry evidence and a
  CONFIRMED/POTENTIAL classification.
- No proven data-race detection. Concurrency findings are
  potential/manual-review.
- Template instantiation is not performed; templates are parsed
  with basic awareness.
- Macro expansion is bounded (depth + total caps); token pasting
  (`##`) and stringification (`#`) are approximated.
- Unknown preprocessor conditions keep both branches (counted in
  the result details as `conditionalBranchesKept`).
- The existing Rust core and C++ binary-inspection engine
  (`cpp-engine/`, Phase 5.5) are separate native modules. This
  analyzer adds no new JNI/FFI boundary to them; integration is
  through the shared finding schema only. Binaries are never
  executed, and binary hardening is never claimed from build
  configuration alone.

## Standards syntax tested (fixtures)

- C99: designated initializers, `restrict`.
- C11: `_Generic`, `_Static_assert`.
- C17: `_Alignas` shape.
- C23: `typeof`, `nullptr`, `constexpr` shape.
- C++11: lambda, `nullptr`, range-for, `enum class`, `override`.
- C++14: generic lambda, digit separators.
- C++17: structured bindings, if-init, `std::string_view`.
- C++20: concepts/`requires`, spaceship `<=>`, `consteval`.
- C++23: `if consteval` shape.
- Templates, namespaces, exceptions, macros, conditional
  directives, system vs local `#include` tracking.

No compiler (GCC/Clang/MSVC) was run; these are syntax fixtures
against the own parser, not compiler conformance results.

## Rules

71 rules, 50 distinct CWE: 9 upgraded SRC IDs (SRC-001/002,
SRC-070…076) plus C-101…145, CPP-115…118/133…137, JNI-201…206,
BUILD-301…311. Categories: secrets, memory/buffer/pointer,
integer, injection/input, crypto/TLS, concurrency, filesystem,
Android NDK/JNI, build/dependency/hardening. Each rule has BN+EN
name/remediation, severity, evidence-based confidence, CWE, OWASP
mapping, false-positive notes and rule version. Rules can be
disabled/enabled-only, suppressed with justification
(`ruleId:file:line`), and extended with declarative custom rules
(AST call-name / constant-string matching only — no rule code
runs). Dangerous APIs are judged in context: `strcpy` of a short
constant into a known-large buffer does not flag; `gets` always
flags; `printf("%s", tainted)` is safe, `printf(tainted)` flags.

## Build / dependency / hardening

Static text parsing only: `CMakeLists.txt`, `CMakePresets.json`,
`Makefile`, `meson.build`, `configure.ac`, `vcpkg.json`,
`vcpkg-configuration.json`, `conanfile.py` (text parse, never
executed), `conanfile.txt`, `conan.lock`, `compile_commands.json`,
`Android.mk`, `Application.mk`. Dependency inventory feeds the
existing SBOM/dependency surfaces. Advisory correlation uses
**imported intel only** (OSV/NVD-shaped entries supplied by the
user); the shipped dataset is empty and no CVE/advisory is ever
fabricated. Hardening analysis distinguishes flag present vs
build configuration verified vs final binary verified — only the
first is claimed.

## Reports

JSON, SARIF 2.1.0 (structural validation in tests; the official
SARIF validator is not available offline), CSV, HTML and PDF
(zero-dependency generator). Evidence secrets are always redacted.

## Tests

`web/test-phase48.mjs` — 181 checks: positive + safe fixture for
every one of the 71 rules (measured fixture matrix: 71/71
positives detected, 0/71 safe fixtures incorrectly flagged for
their rule), parser standards fixtures, project/dependency scans,
reports, malformed input with labelled token fallback, custom
rules, suppression, measured benchmark. Samples are analyzed
statically and never executed.

## Known limitations

Own parser (not Clang); no complete semantic/type analysis; no
full alias analysis; concurrency potential only; bounded macros;
both-branch unknown preprocessor conditions; Android APK rebuild
and Redmi 14C phone test pending; shipped intel dataset empty;
ARM64 runs the same JS engine in the PWA (untested on the phone
until MD tests it). Honest status: **PARTIALLY COMPLETE**.
