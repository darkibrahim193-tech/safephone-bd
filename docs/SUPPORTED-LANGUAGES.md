# Supported Languages — SafePhone BD Source Analyzer

Developer: DARK IBRAHIM · Analyzer version 2.0.0 (Phase 55)

Method (honest label): **all 16 languages have genuine
own-parser AST engines** (Java Phase 42, Kotlin/Android 43,
JavaScript/TypeScript 44, Python 45, PHP 46, Go 47, C/C++ 48,
Rust 49, C# 50, Swift 51, Dart/Flutter 52, Ruby/Rails 53,
SQL/database 54, Bash/POSIX Shell 55 — see
`docs/BASH-SHELL-ANALYZER.md` and the full
`docs/LANGUAGE-SUPPORT-MATRIX.md`; every language is
PARTIALLY SUPPORTED, none FULLY SUPPORTED). The AST engines
are name-based (no upstream compiler semantic model — e.g.
Dart Analyzer, Prism/Ripper, libpg_query/sqlglot and
ShellCheck/tree-sitter-bash/mvdan-sh are not used), so a
finding is evidence-labelled POTENTIAL/OBSERVATION unless
the pattern itself is confirmed. Submitted code is never
executed; scanned SQL is never executed, no database is
ever connected to, and scanned shell scripts are never run
or sourced.

| Language | Status | Extensions |
|---|---|---|
| Python, JavaScript, TypeScript, Java, Kotlin, C, C++, Rust, Go, PHP, Ruby, C#, Swift, Dart, SQL, Bash/Shell | implemented | see analyzers/registry.json |

Rule counts per language are computed from the rule registry and
printed in PHASE10-REPORT.md. Each language has true-positive and
clean-code false-positive fixtures in `web/test-analyzers.mjs`.

Modes: Quick (pattern + secret + config), Deep (Quick + AST
taint/data-flow source→sink + cross-file shared-secret),
Dependency Audit (manifest parsing; built-in vulnerability DB
is empty by design — import your own JSON DB; freshness is
shown). SQL has no package manifest: database product/version
advisory matching (DBCFG-240) runs only against imported intel
and versions actually stated in config evidence. Shell has no
manifest either: Phase 55 inventories installs/downloads/sources
from the script itself and matches pinned versions against
imported intel only (SH-180).
