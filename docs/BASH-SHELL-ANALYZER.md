# Bash & POSIX Shell Analyzer — SafePhone BD (Phase 55)

Developer: DARK IBRAHIM · Analyzer version 2.0.0 · Rule version 1.0.0

## Parser decision

ShellCheck (Haskell binary), tree-sitter-bash (native/WASM grammar
build) and mvdan-sh (Go) cannot run inside the offline phone PWA
without bundling a native runtime, so SafePhone BD uses its own
TypeScript lexer + recursive-descent parser (`web/src/bash.ts`).
No compiler/toolchain is bundled, no runtime is installed, no
paid cloud is used, and scanned scripts are **never executed** —
sourced files are inventoried, never loaded, and nothing is
installed. The engine contains no exec/network/filesystem APIs
(asserted in `web/test-phase55.mjs`).

## What the parser models

- Simple commands, pipelines (`|`, `|&`), and-or lists
  (`&&`, `||`, `;`, `&`), negation, `time`
- Redirections: `>`, `>>`, `<`, `2>&1`, `&>`, herestring `<<<`,
  heredocs `<<EOF` / `<<'EOF'` / `<<-` (body never parsed as code;
  quoted vs unquoted delimiter tracked)
- Compound commands: `if/elif/else/fi`, `for/in`, C-style
  `for ((...))`, `while/until`, `case/esac` with patterns,
  `{ }` groups, `( )` subshells, `(( ))` arithmetic,
  `[[ ]]` conditionals
- Functions (`name() {}`, `function name {}`), assignments
  (scalar, array, `declare -A`, `export/local/readonly/declare/
  typeset`), aliases
- Expansions with **per-expansion quoting context**
  (unquoted / single / double): `$var`, `${var:-default}`,
  `${var:?}`, `${arr[@]}`, `$(...)`, backticks, `$((...))`,
  process substitution `<(...)`/`>(...)`, `$'...'`, comments,
  line continuations. Command/process substitutions are parsed
  recursively (depth-capped).
- Dialect detection from shebang/filename: `bash`, `posix`
  (`#!/bin/sh`), `zsh`, `unknown`; Dockerfile is analysed as
  POSIX shell so `RUN curl ... | bash` lines are checked.
  Bashisms in POSIX scripts are reported (SH-160). Unsupported
  or malformed syntax is labelled partial-parse (SH-179),
  never silently misread.

## Analysis model

Name-based variable tracking with flow-sensitive state in
document order: taint sources are positional parameters
(`$1`, `$@`), `read` input, environment variables not set in
the script, download/file command substitution; sinks include
`eval`, `bash -c`, `rm`, `chmod`, download URLs, file paths and
`source`. Sanitizers/guards recognised: quoting context,
`printf %q`, `${var//[^...]/}` stripping, anchored
`[[ =~ ]]` regex validation, `case` allowlists with an
exit/return branch, `${VAR:?}`, non-empty checks.

Evidence labels: **CONFIRMED** = dangerous literal/configuration
in the supplied text; **POTENTIAL** = static indicator needing
manual review; **OBSERVATION** = hardening note, not a proven
vulnerability. Secrets in evidence are always redacted.

## Rules

89 rules (legacy `SRC-001`, `SRC-002`, `SRC-140`–`SRC-146`
preserved from the token-aware era + `SH-101`–`SH-180`),
24 CWE classes, 16 categories: injection, quoting, download,
temp, permission, credential, privilege, tls, archive,
supply-chain, destructive, exposure, config, crypto, file,
network. Every rule has severity, evidence-based confidence,
CWE, OWASP mapping, Bengali + English remediation,
false-positive note and evidence requirement. Rules can be
disabled/enabled-only, suppressed by rule+line, and extended
with declarative pattern-only custom rules.

## Dependency / supply-chain (honest scope)

Shell has no manifest ecosystem. The analyzer builds a static
inventory from the script itself: sourced files, downloads
(URL + target file + verified/unverified), and package installs
(apt/dnf/yum/pacman/apk/brew, pip, npm/yarn, gem, cargo, go)
with pinned/unpinned state. SBOM purls are emitted only for
genuinely identified packages, with a version only when the
script pins one — versions are never fabricated. Advisory
correlation (SH-180) runs only against imported intel; the
shipped dataset is empty.

## Limitations

Own parser, not ShellCheck/tree-sitter-bash/mvdan-sh; no
semantic model. Dynamic command names, aliases, functions from
sourced files that were not supplied, and runtime values cannot
be proven. Sequential document-order state approximates branches
and function bodies. zsh-specific syntax beyond the shared
grammar is labelled partial-parse. This language is therefore
**PARTIALLY SUPPORTED** (see `docs/LANGUAGE-SUPPORT-MATRIX.md`),
and the Redmi 14C phone test is still pending.
