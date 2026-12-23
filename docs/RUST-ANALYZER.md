# Rust Source Code Security Analyzer (Phase 49)

SafePhone BD v2.0.0 · Developer: DARK IBRAHIM · Local only.

## What it is

A genuine Rust lexer + recursive-descent/Pratt parser in TypeScript
(`web/src/rust.ts`) producing a real AST — modules/crates, `use`
paths, visibility, structs/enums/unions, traits/impls (including
`unsafe impl`, `impl Trait`/`dyn Trait`), functions/methods,
generics + lifetimes + where clauses, ownership/borrow syntax,
pattern matching (`match`/`if let`/`let else`/let chains), closures,
async/await, attributes (`#[derive]`, `#[cfg]`, route attributes),
unsafe blocks/fns/traits, extern FFI blocks, and Cargo workspace
structure. On top of the AST: practical flow-sensitive AST data-flow
(branch merges, loop-carried taint, interprocedural and cross-file
summaries), unsafe-code auditing, ownership/memory/concurrency/async
checks, framework-context rules, and static Cargo intelligence.

It runs fully offline in the browser PWA and CLI (JS engine, so the
same code runs on Android ARM64 through the PWA). Scanned Rust
projects, `build.rs`, procedural macros and tests are **never
executed**; dependencies are never installed; `cargo` is never run;
source is never uploaded. No LLM, no paid APIs, no new runtime
dependencies. The existing Rust shared security core (Phase 09,
WASM + JNI) is untouched and not duplicated.

## Parser decision (honest)

rustc parser/HIR/MIR, rust-analyzer, syn/quote/proc-macro2 and
Clippy all need the Rust toolchain or native execution (proc-macros
execute code at build time). They cannot run in the offline browser
PWA on a phone, so they are intentionally not used. This is a
clearly labelled supported analysis mode, **not** compiler-grade
semantic analysis:

- No borrow checker, no HIR/MIR, no type inference beyond declared
  types and known signatures. Ordinary compiler-rejected safe code
  is not reported as exploitable; the focus is unsafe boundaries,
  FFI, and logical security errors in code that can compile.
- Macros are analyzed at source level and never expanded.
  Declarative `macro_rules!` bodies are token trees (unsafe
  generation is inventoried); known macro invocations
  (`format!`, `println!`, `vec!`, `panic!`, `assert!`, `dbg!`,
  `tokio::select!`) are parsed structurally. Source-level analysis
  can miss code that only exists after macro expansion — documented,
  not hidden.
- Name-based resolution within the supplied files; aliasing through
  unscanned code can still matter, so POTENTIAL findings need manual
  review.
- Error recovery with a clearly labelled token-pattern fallback
  only when a file is genuinely unparseable.

Editions fixture-tested: 2018 (async/await, `dyn Trait`), 2021
(disjoint closure capture syntax, panic payloads), 2024 (`gen`
blocks, `unsafe extern` blocks, let chains, `&raw const/mut`).
The declared Cargo edition is displayed when a manifest is supplied;
syntax hints are shown otherwise.

## Unsafe auditing philosophy

Unsafe presence alone is **INFO inventory, never a vulnerability**.
The analyzer reports an unsafe inventory (blocks/fns/traits/impls/
extern blocks, locations, counts, unsafe lines and percentage,
SAFETY-comment presence per site). A missing `// SAFETY:` contract
is an observation (SRC-080). Findings require invariant-violation
evidence: raw pointer dereference without null-check evidence,
pointer arithmetic / `get_unchecked` / `from_raw_parts` /
`from_utf8_unchecked` / `set_len` with tainted or unchecked
lengths/indexes, `MaybeUninit::assume_init` without write evidence,
transmute without justification or to a reference/`&'static`
lifetime extension, `Box::from_raw` reuse, `libc::free` then use,
allocation-size overflow, unsafe `Send`/`Sync` for types holding
raw pointers/`RefCell`/`Cell`, `static mut` access, overlapping
`RefCell` borrows, `Pin::new_unchecked` and custom `GlobalAlloc`
without justification, and `mem::forget`/`into_raw_fd` resource
leaks. RAII-safe code (normal `File`/socket drop) is not flagged.

## FFI / JNI

Panic paths (`panic!`/`unwrap`/`assert!`) inside `extern "C"`
functions without `catch_unwind`, `CString::new(...).unwrap()` and
`CStr::from_ptr` without a null check, `Box::into_raw` ownership
transfer with no matching `from_raw` in the supplied project
(leak observation), and JNI raw-pointer boundary patterns
(`JNIEnv::from_raw`, `get_raw`). Safe JNI API use is not flagged.
The C/C++ engine (Phase 48) covers the other side of the boundary
in the same finding schema.

## Concurrency / async

Lock guard held across `.await` (std mutex; tokio async mutex
distinguished), blocking `std::thread::sleep`/`std::fs`/blocking
clients inside async fns, mutex-poisoning `lock().unwrap()` in
async/handler context (observation), `Ordering::Relaxed` on
synchronization flags (potential), detached `spawn` with an
unobserved JoinHandle, `tokio::select!` cancellation-unsafe reads
(observation), inconsistent lock ordering across functions
(potential deadlock), unbounded channels (observation). Confirmed
races are not claimed — no MIR race proof exists in this mode.

## Frameworks (only where dedicated rules + fixtures exist)

Context-detected by imports and/or Cargo dependencies:
std::net/tokio/hyper/reqwest (TLS validation off, cleartext
`http://`, SSRF, open redirect), rustls/OpenSSL verify-off,
Actix Web, Axum, Rocket, Warp, Poem (sensitive-route auth
middleware/guard/filter absence as POTENTIAL manual review, CORS
any-origin + credentials, body-limit absence observation, upload
path traversal, cookie flags, header injection, secret logging).
Plain Rust without framework context gets no framework findings.

## Cargo / supply chain (static parse only)

`Cargo.toml` (package/edition, normal/dev/build dependencies,
features, optional, git/path/registry sources, `[patch]`, release
profile `overflow-checks`/`panic`, `unsafe_code` lint recognition
as a positive, workspace members, proc-macro crate marker),
`Cargo.lock` (packages, versions, sources, checksums,
toml/lock consistency), workspace manifests, `.cargo/config.toml`
(source replacement, non-HTTPS registry), `rust-toolchain.toml`,
and `build.rs` presence with static network/process observations
(never executed). Advisory correlation uses **imported** genuine
RustSec/OSV/NVD intel only (crate + affected semver range + source
/freshness); the shipped dataset is empty and no RUSTSEC/CVE IDs
are invented. SBOM integration uses the existing supply/SBOM
surfaces (`pkg:cargo/...` purls).

## Rules

77 rules, 45 distinct CWE: 8 upgraded SRC IDs (SRC-001/002 secrets,
SRC-080 unsafe inventory, SRC-081 shell command, SRC-082 transmute/
raw-parts, SRC-083 TLS validation off, SRC-084 SQL `format!`,
SRC-085 unwrap on untrusted input), RS-101…116 unsafe/memory/
ownership, FFI-201…204, RS-121…128 concurrency/async, RS-129…138
web/network/framework, RS-139…146 crypto/auth, RS-147…159
injection/data/resource, CARGO-301…310 supply chain. Every rule
has severity, evidence-based confidence (CONFIRMED/POTENTIAL/
OBSERVATION), CWE, OWASP where applicable, Bengali+English name/
description/remediation, false-positive notes, evidence
requirement, references and version. Rules can be disabled,
enabled-only, suppressed with a written justification, and extended
with declarative pattern custom rules (never executed code).

## Reports

JSON, SARIF 2.1.0, CSV, HTML and a real zero-dependency PDF 1.4
generator (same engine as Phases 45–48), with summary, edition,
crate/module inventory, unsafe statistics, findings, Cargo risks,
advisory sources and limitations. SARIF is structurally validated
in tests; the official SARIF validator is unavailable offline.

## Tests

`web/test-phase49.mjs` — 203 checks: every rule positive + safe
fixture (measured fixture matrix: source positives 67/67 detected,
safe fixtures 67/67 clean for that rule; Cargo positives 9/9, safe
9/9 — known fixtures only, not a real-world rate), AST/editions/
modules/macros/generics/traits, unsafe inventory semantics,
frameworks, interprocedural/cross-file summaries, secure sample
project with zero findings, secret redaction, malformed-source
fallback, Cargo/intel/SBOM, reports, source/project/dependency
integration, and a measured benchmark (40 files / 2160 LOC:
parse ~20ms, analyze ~80–96ms on the build machine; semantic
overhead N/A — no compiler is run).

## Honest status

PARTIALLY COMPLETE. Own TypeScript parser, not rustc/HIR/MIR; no
borrow-checker or semantic proof; macros not expanded; advisory
dataset shipped empty (import-only); Android APK rebuild and the
developer's Redmi 14C phone test remain pending (the JS/PWA engine
is ARM64-compatible by construction, not yet phone-verified);
nothing uploaded, pushed, hosted or published; version stays
2.0.0. Remaining token-aware languages: Ruby, C#, Swift, Dart,
SQL, Bash (6).
