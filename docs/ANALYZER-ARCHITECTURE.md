# Analyzer Architecture & Plugin Guide

- Engine: `web/src/source.ts` — registry-driven. `ANALYZER_REGISTRY`
  lists each language plugin (extensions, version, status, method,
  rule count computed from `RULES`).
- Contract: `analyzers/interface.ts`. Findings follow the shared
  schema (`schema/result.schema.json`) plus ruleId, language,
  analyzerVersion, file path, line and column.
- Safe ZIP: `web/src/zip.ts` — entry/total/ratio caps, path-traversal
  and nested-archive rejection, in-memory only.
- Limits: 512 KiB per file, 200 files, 20 MiB total, scan deadline,
  500 findings cap. UI yields between file chunks; progress is real
  (files/lines counted).

## Add a language
1. Add the language id + extensions + detection hints.
2. Add rules to `RULES` with stable IDs and BN/EN texts.
3. Add true-positive and clean fixtures to `web/test-analyzers.mjs`.
4. Registry entry is generated from the rule set — no core rewrite.
