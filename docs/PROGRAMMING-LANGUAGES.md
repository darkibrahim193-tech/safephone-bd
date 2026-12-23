# SafePhone BD — Programming Language Inventory

Developer: DARK IBRAHIM. Version 2.0.0.

Measured from tracked files (`git ls-files`) at the current commit:
489 tracked files, 175,564 lines in text-classified files. Line
counts include tests, fixtures and documentation where noted; they
describe repository composition, not quality or completeness.

## Code languages

| Language | Files | Lines | Share of code | Used for |
|---|---:|---:|---:|---|
| TypeScript | 56 | 109,534 | 70.4% | Web/PWA app, 16 analyzers, infra analyzer, Universal Scanner |
| JavaScript (ES modules) | 61 | 28,152 | 18.1% | Test suites, build scripts, ownership tooling |
| Kotlin | 27 | 8,797 | 5.7% | Android app (Jetpack Compose) |
| Rust | 21 | 4,345 | 2.8% | Shared core (WASM + JNI) |
| Python | 8 | 1,544 | 1.0% | Python SDK, secret scan, icon generator |
| Go | 8 | 1,431 | 0.9% | Native live network-check engine |
| C++ (+header) | 4 | 1,239 | 0.8% | Native binary-inspection engine |
| JavaScript | 3 | 250 | 0.2% | Service worker and web shell scripts |
| Kotlin Gradle DSL | 3 | 176 | 0.1% | Android build configuration |
| Shell | 4 | 130 | 0.1% | Helper scripts |

Code total: 155,598 lines. Note the TypeScript count is dominated
by analyzer rule implementations; the JavaScript count is mostly
test suites, not shipped runtime code. The shipped Web/PWA runtime
is TypeScript compiled to JavaScript with zero npm dependencies.

## Non-code text

| Format | Files | Lines | Used for |
|---|---:|---:|---|
| Markdown | 183 | 9,740 | Documentation |
| JSON | 19 | 4,869 | Manifests, schemas, package metadata |
| CSS | 1 | 2,597 | Web/PWA design system |
| HTML | 1 | 1,748 | Web/PWA shell |
| XML | 25 | 515 | Android resources/manifest |
| YAML | 9 | 447 | CI workflows, configuration |
| TOML / Properties / SVG | 5 | 50 | Rust/Android config, icon source |

51 tracked files are binary/other (icons, images, prebuilt native
libraries, test certificates, WASM). Prebuilt `.so`/WASM artifacts
are builds of the first-party Rust/Go/C++ engines in this repo.

## Analyzer target languages (analyzed, not implementation)

The product analyzes Java, Kotlin, JavaScript/TypeScript, Python,
PHP, Go, C/C++, Rust, C#, Swift, Dart, Ruby, SQL and Bash/POSIX
Shell source code. That does not mean SafePhone BD itself is
written in those languages; see the implementation table above and
[LANGUAGE-SUPPORT-MATRIX.md](LANGUAGE-SUPPORT-MATRIX.md).

---

© DARK IBRAHIM — All Rights Reserved. SafePhone BD v2.0.0 · License: CUSTOM-PROPRIETARY.
