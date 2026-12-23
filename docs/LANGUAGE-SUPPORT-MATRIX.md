# Language Support Matrix — SafePhone BD (Phase 55)

Developer: DARK IBRAHIM · Version 2.0.0 · Local only, not released

Labels used (only these four): **FULLY SUPPORTED**,
**PARTIALLY SUPPORTED**, **BASIC ANALYSIS**, **NOT IMPLEMENTED**.

Honest summary: all 16 implemented languages use SafePhone BD's
own TypeScript parsers so they can run offline in the phone PWA
(ARM64). None uses the upstream compiler/parser, none has
compiler-grade semantic proof, the shipped advisory dataset is
empty (imported intel only), and the Redmi 14C phone test is
pending — so **no language is labelled FULLY SUPPORTED**.
Scanned code/scripts/SQL are never executed; no database is
connected to; no toolchain is bundled; no paid cloud is used.

| Language | Parser | AST | Semantic | Data-flow | Framework | Dependency | Tests | Limitations | Label |
|---|---|---|---|---|---|---|---|---|---|
| Java | Own TS lexer + recursive-descent (not JavaParser/JDT/Spoon) | Yes | Name/declared-type based | Taint | Spring | Maven/Gradle static | 128 | No JVM semantic resolution; 51 rules | PARTIALLY SUPPORTED |
| Kotlin | Own TS parser (not PSI/Analysis API) | Yes | Name-based | Taint | Android manifest/source correlation | Gradle static | 148 | No Kotlin compiler types; 60 rules | PARTIALLY SUPPORTED |
| JavaScript | Own ESTree-like TS parser (not TS compiler/Babel) | Yes | Name-based | Taint | React/Next/Express/Vue/Angular fixtures | npm static | 158 | Nest/Fastify/Koa route-auth patterns only; 66 rules | PARTIALLY SUPPORTED |
| TypeScript | Same engine as JavaScript | Yes | Name-based, no type checker | Taint | Same as JavaScript | npm static | 158 (shared) | No TS compiler semantic; 66 rules | PARTIALLY SUPPORTED |
| Python | Own TS parser (not CPython ast/LibCST) | Yes | Name-based | Taint | Django/Flask/FastAPI/SQLAlchemy | pip/requirements static | 149 | No runtime introspection; 66 rules | PARTIALLY SUPPORTED |
| PHP | Own TS parser (not nikic/PHP-Parser) | Yes | Name-based | Taint | Laravel/Symfony/WordPress, Blade/Twig | Composer static | 182 | No PHP runtime; 80 rules | PARTIALLY SUPPORTED |
| Go | Own TS parser (not go/parser/go/types/SSA) | Yes | Name-based | Flow-sensitive, SSA-like versioned defs (not real SSA) | net/http/Gin/Echo/Fiber | go.mod/go.sum/go.work static | 168 | Not a complete type checker; 66 rules | PARTIALLY SUPPORTED |
| C | Own TS lexer + bounded preprocessor + Pratt AST (not Clang/LLVM) | Yes | Name-based | Memory lifecycle/buffer capacity | JNI, CMake/Makefile/Meson/vcpkg/Conan config | Build-config static | 181 (shared) | No preprocessor-complete expansion; 71 rules | PARTIALLY SUPPORTED |
| C++ | Same engine as C | Yes | Name-based | Memory lifecycle/buffer capacity | Same as C | Build-config static | 181 (shared) | Templates approximated; 71 rules | PARTIALLY SUPPORTED |
| Rust | Own TS parser (not rustc HIR/MIR, not Clippy) | Yes | Name-based, no borrow checker | Data-flow | Actix/Axum/Rocket/Warp/Poem fixtures | Cargo static | 203 | Macros never expanded; unsafe presence is INFO only; 77 rules | PARTIALLY SUPPORTED |
| C# | Own TS parser (not Roslyn; .NET not bundled) | Yes | Name-based | Data-flow | ASP.NET Core/EF Core/ADO.NET/Dapper | NuGet + appsettings/web.config static | 259 | Missing [Authorize] judged vs effective config; 105 rules | PARTIALLY SUPPORTED |
| Swift | Own TS parser (not SwiftSyntax/SourceKit) | Yes | Name-based | Data-flow | iOS/macOS ATS/Keychain/entitlements/privacy manifests | SPM/CocoaPods/Carthage/Xcode static | 240 | Swift 5.9/6 fixtures, no separate 5.10 claim; 99 rules | PARTIALLY SUPPORTED |
| Dart | Own TS parser (not Dart Analyzer) | Yes | Name-based | Data-flow | Flutter manifest/network config/Info.plist/WebView/channels | pub/Gradle/CocoaPods static | 266 | Firebase public client config is INFO only; 113 rules | PARTIALLY SUPPORTED |
| Ruby | Own TS parser (not Prism/Ripper/RubyVM) | Yes | Name-based | Data-flow | Rails/Sinatra/Hanami/Grape/Roda/Rack/ERB | Gemfile/lock/gemspec static | 327 | Metaprogramming approximated; 126 rules | PARTIALLY SUPPORTED |
| SQL | Own dialect-aware TS parser (not libpg_query/sqlglot/JSqlParser) | Yes | Name-based | Privilege/config correlation | PostgreSQL/MySQL/SQLite/T-SQL/Oracle verified; MariaDB = MySQL-compatible subset + SEQUENCE/RETURNING fixtures | Config/connection-string/Compose/K8s/migration/backup static | 317 | SQL never executed, no DB connection; 126 rules | PARTIALLY SUPPORTED |
| Bash/POSIX Shell | Own TS lexer + recursive-descent (not ShellCheck/tree-sitter-bash/mvdan-sh) | Yes | Name-based, dialect-labelled (bash/posix/zsh) | Flow-sensitive variable/taint + quoting context | Install-script patterns (curl\|bash, sudo, cron/systemd, apt/pip/npm) | Static install/download/source inventory + SBOM purls (pinned versions only) | 258 | Dynamic names/aliases/unsupplied sourced files unprovable; 89 rules | PARTIALLY SUPPORTED |
| PowerShell | — | — | — | — | — | — | — | Next candidate; separate grammar/object pipeline, not half-built | NOT IMPLEMENTED |
| Lua | — | — | — | — | — | — | — | Small grammar but low demand, thin dependency intel | NOT IMPLEMENTED |
| Perl | — | — | — | — | — | — | — | Context-sensitive grammar, high parser cost | NOT IMPLEMENTED |
| R | — | — | — | — | — | — | — | Data-analysis niche, low appsec demand | NOT IMPLEMENTED |
| Scala | — | — | — | — | — | — | — | JVM partially covered by Java/Kotlin; high grammar cost | NOT IMPLEMENTED |
| Elixir | — | — | — | — | — | — | — | BEAM niche, no demonstrated demand | NOT IMPLEMENTED |
| Erlang | — | — | — | — | — | — | — | BEAM niche, no demonstrated demand | NOT IMPLEMENTED |
| Objective-C | — | — | — | iOS config covered by Swift engine only | — | — | — | Source analysis not claimed | NOT IMPLEMENTED |
| Solidity | — | — | — | — | — | — | — | Real risks (reentrancy/delegatecall) but no demand evidence; needs solc frontend; highest maintenance; never deploy/interact with blockchain | NOT IMPLEMENTED |

Dart ecosystem improvements are incremental gaps on the Phase 52
engine, not a separate language. No language was added for count:
16 implemented languages, all PARTIALLY SUPPORTED.

## Candidate scoring (Phase 55)

Scale 1–5 per criterion; cost 5 = cheapest to implement/maintain.

| Candidate | Security relevance | User demand | Parser availability | Rule maturity | Dependency intel | ARM64 | Cost | Decision |
|---|---|---|---|---|---|---|---|---|
| Bash/POSIX Shell | 5 | 5 | 4 | 5 | 2 | 5 | 4 | Implemented (Phase 55) — last token-aware language of the original 16; install-script/Kali/NetHunter relevance |
| PowerShell | 4 | 3 | 3 | 4 | 2 | 5 | 3 | Next candidate — high relevance, separate grammar/object pipeline; not half-built |
| Lua | 2 | 1 | 4 | 2 | 1 | 5 | 4 | Deferred — low demand, thin intel |
| Perl | 3 | 1 | 2 | 3 | 2 | 5 | 2 | Deferred — context-sensitive grammar |
| R | 2 | 1 | 3 | 2 | 2 | 5 | 3 | Deferred — data-analysis niche |
| Scala | 3 | 1 | 2 | 3 | 3 | 5 | 2 | Deferred — JVM partially covered |
| Elixir | 2 | 1 | 3 | 2 | 2 | 5 | 3 | Deferred — BEAM niche |
| Erlang | 2 | 1 | 3 | 2 | 2 | 5 | 3 | Deferred — BEAM niche |
| Objective-C | 3 | 1 | 2 | 3 | 2 | 5 | 2 | Deferred — iOS config via Swift engine; source NOT IMPLEMENTED |
| Solidity | 4 | 1 | 2 | 4 | 2 | 5 | 1 | Not justified now — no demand evidence, solc frontend, highest maintenance |
| Dart ecosystem improvements | 3 | 2 | 5 | 4 | 3 | 5 | 4 | Deferred — incremental Phase 52 gaps, not a new analyzer |
