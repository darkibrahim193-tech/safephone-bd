# Ruby & Ruby on Rails Source Code Security Analyzer (Phase 53)

SafePhone BD v2.0.0 · Developer: DARK IBRAHIM · Local only.

## What it is

A genuine Ruby lexer + recursive-descent/Pratt parser in TypeScript
(`web/src/ruby.ts`, ~5,500 lines) producing a real AST — classes /
modules / singleton classes, methods (singleton, operator and
endless methods), blocks (`do/end`, `{}`), lambdas/procs (stabby
`->`), mixins (`include`/`extend`/`prepend`), metaprogramming
(`define_method`, `method_missing`, `attr_accessor`,
`class_eval`/`module_eval`/`instance_eval`), dynamic invocation
(`send`/`public_send`/`__send__`), exceptions
(`begin`/`rescue`/`else`/`ensure`, modifier rescue), constants /
globals / class and instance variables, symbols (including dynamic
`:"#{...}"`), strings (interpolation holes parsed as expressions,
heredocs, `%w/%i/%q/%Q/%r/%x`, `frozen_string_literal` comment),
regex literals, ranges, pattern matching (`case/in`, hash/array
patterns, rightward assignment `=>`, pin `^`), safe navigation
`&.`, numbered block parameters `_1`, argument forwarding `...`,
keyword arguments, splat/block-pass, and concurrency/process syntax
(`Thread`, `Fiber`, `Ractor`, `Process.spawn`, `Open3`). ERB
templates (`.erb`) are parsed with escaped `<%= %>` distinguished
from raw `<%== %>`. On top of the AST: flow-sensitive AST data-flow
(branch clone/merge, interprocedural and cross-file summaries),
Rails analysis (controllers, models, routes, views/ERB, middleware,
initializers, environment config, jobs, API rendering, Active
Record, Active Storage), fixture-backed Sinatra / Hanami / Grape /
Roda / Rack checks, and static gem supply-chain intelligence
(Gemfile, Gemfile.lock, gemspecs, `.ruby-version`,
`.bundle/config`, Rails YAML config).

It runs fully offline in the browser PWA and CLI (JS engine, so the
same code runs on Android ARM64 through the PWA). Scanned
Ruby/Rails code, `bundle install`/`bundle update`, Gemfile code,
gem build scripts and project scripts are **never executed**;
untrusted gems are never loaded; source is never uploaded. No LLM,
no paid APIs, no Ruby runtime bundled into Android, no new runtime
dependencies.

## Parser decision (honest)

Prism, Ripper and RubyVM AST all need a Ruby runtime. Prism has
non-Ruby bindings, but none are available offline in the browser
bundle without new dependencies, so **Prism/Ripper/RubyVM are not
used** (`RUBY_PARSER_VERSION = "not used"` in reports; no version is
invented). Syntax parsing is not semantic analysis:

- No semantic model: name-based resolution within the supplied
  files only.
- Metaprogramming is partial: `define_method` bodies are analyzed;
  dynamically generated methods and `method_missing` dispatch are
  not fully resolved.
- Absence findings (authentication, CSRF, authorization, upload
  validation) are POTENTIAL/manual-review, judged against the
  supplied files only (a supplied `ApplicationController` auth
  callback is honoured).
- Error recovery with a clearly labelled token-pattern fallback
  only when a file is genuinely unparseable.
- Advisory correlation uses imported genuine OSV/NVD/GitHub
  Advisory intel only, with source/freshness cited per finding.
  The shipped dataset is empty; no CVE/GHSA ID is ever fabricated.

Ruby syntax fixture-tested: 2.6 endless ranges, 2.7 pattern
matching and numbered block parameters, 3.0 endless methods /
Ractor / rightward assignment / argument forwarding, 3.1 hash
shorthand and pin operator, 3.2 `Data.define` syntax. No Ruby
version beyond the fixture-tested syntax is claimed; a declared
`.ruby-version`/Gemfile `ruby` directive is reported as declared.

## Rules

126 rules across 18 categories and 48 CWE IDs: the 10 pre-existing
Ruby SRC IDs preserved and upgraded (SRC-001/002/013/034/100-105),
56 core/framework rules (RB-101..156), 40 Rails rules
(RAILS-201..240) and 20 dependency rules (GEM-301..320). Every rule
has BN+EN description and remediation, severity, evidence-based
confidence, CWE, OWASP mapping, false-positive notes, references
and a rule version; rules can be disabled, allow-listed,
suppressed per file/line, and extended with declarative custom
rules. Findings are classified CONFIRMED / POTENTIAL /
OBSERVATION; evidence secrets are always redacted.

Secure APIs are recognized to cut false positives: bound SQL
parameters (`?`/named binds, hash conditions with static keys),
`sanitize_sql*`, system/Open3/Process argument-array form,
`YAML.safe_load`, `SecureRandom`, Strong Parameters
`require`/`permit`, escaped ERB `<%= %>`, `html_escape`/`sanitize`
(with a safe allowlist), `redirect_to ..., allow_other_host:
false`, `VERIFY_PEER`/default TLS, `has_secure_password`,
`reset_session` on login, and encrypted
`config/credentials.yml.enc` (safe to commit — while a supplied
`config/master.key` is a CRITICAL finding).

## Dependency / supply chain

Gemfile is Ruby code, so it is parsed declaratively with the Ruby
AST and never executed: gem declarations, git/github/path sources,
groups, custom sources, `ruby` directive, `eval_gemfile`.
Gemfile.lock sections (GEM/GIT/PATH, PLATFORMS, DEPENDENCIES,
CHECKSUMS, BUNDLED WITH) give direct vs transitive gems and
provenance (rubygems.org vs git/path/custom source, dependency
confusion surface). Gemspecs are parsed for dependencies,
`required_ruby_version` and native-extension presence (observation
only). SBOM package URLs use `pkg:gem/<name>@<version>`.

## Reports and UI

JSON, SARIF 2.1.0 (structural validation only — the official
validator is not available offline), CSV, HTML and a real
zero-dependency PDF 1.4 report, all with severity summary,
framework detection, evidence with source-to-sink trace where
proven, advisory source/freshness, limitations and timestamp. The
analyzer is integrated into the existing Source module (BN+EN,
premium design, severity filtering, evidence/line numbers,
CWE/advisory references, confidence, remediation, export); scan
history uses the existing architecture.

## Tests

`web/test-phase53.mjs` (327 checks): positive + safe fixture for
every one of the 126 rules (source 104/104 + 104/104, config
4/4 + 4/4, dependency 20/20 + 20/20 measured fixture matrix — not a
real-world false-positive rate), parser syntax fixtures, secure
Rails project with zero findings, vulnerable Rails project,
framework detection, taint/sanitizer behaviour, dependency parsing,
imported advisory/outdated matching with labelled test intel,
malformed/large files, report formats, integration with the shared
Source module, research catalog, i18n counts and SBOM purl, plus a
measured benchmark. Full regression results are in
`PHASE53-REPORT.md`.

## Status

PARTIALLY COMPLETE: own parser (not Prism/Ripper/RubyVM), no
semantic or metaprogramming-complete proof, shipped advisory
dataset empty, Android APK rebuild and Redmi 14C phone test still
pending. Local only — nothing uploaded, pushed, hosted or
published; version stays 2.0.0.
