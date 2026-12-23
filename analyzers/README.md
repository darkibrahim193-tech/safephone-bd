# Language Analyzers

Extension interface for multi-language source-code security analysis.
**Phase 08 implements PHP, JavaScript, TypeScript, Python and SQL**
analyzers in `web/src/source.ts` (pattern-based, tested in
`web/test-tools.mjs`). The other 11 languages remain `planned` and are
shown as unsupported in the UI; no language may be advertised as
supported until its analyzer and tests exist.

- `interface.ts` — the `LanguageAnalyzer` contract, input limits and
  the shared-schema `Finding`/`AnalysisResult` types.
- `registry.json` — 16 planned languages with honest `planned` status
  and implementation order (PHP/JavaScript/TypeScript/Python/SQL first).

Rules: submitted code is untrusted text and is **never executed**; no
language runtime is bundled into the APK or web app (analyzer logic
lives in the Rust shared core or TypeScript); input size/time is bounded;
evidence is always redacted (see `schema/README.md`). Pattern/AST-lite
analyzers report suspicious patterns with confidence — not proven
vulnerabilities — and findings must be worded that way.
