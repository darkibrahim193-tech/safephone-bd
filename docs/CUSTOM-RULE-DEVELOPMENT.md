# Custom Rule Development (Phase 33)

Custom rules are **declarative JSON data** — never code. Fields
named `code`, `script`, `command`, `exec`, `eval`, `function`,
`handler`, `callback`, `shell`, `url`, `fetch` are rejected.

```json
{
  "id": "CUSTOM-001",
  "name": "Debug flag left enabled",
  "description": "A debug flag is enabled in source code.",
  "severity": "MEDIUM",
  "confidence": 80,
  "languages": ["all"],
  "match": { "kind": "regex", "pattern": "DEBUG\\s*=\\s*true" },
  "evidence": "DEBUG flag enabled",
  "remediation": "Disable debug mode before release.",
  "version": "1.0.0",
  "fixtures": {
    "positive": ["DEBUG = true;"],
    "negative": ["DEBUG = false;"]
  }
}
```

- `id`: UPPER-CASE, e.g. `CUSTOM-001`. `severity`:
  INFO|LOW|MEDIUM|HIGH|CRITICAL. `confidence`: 0-100.
- `languages`: `["all"]` or analyzer language ids (16 supported).
- `match.kind`: `literal` or `regex` (max 300 chars; nested
  quantifiers and backreferences rejected as a ReDoS guard;
  lines are truncated to 2000 chars before matching).
- `version`: semver `x.y.z`.

Workflow: `rules init` → edit → `rules validate` →
`rules test` (fixtures) → `rules package` (SHA-256 integrity
hash) → use via `scan --rules rule.json` or SDK `rules: [...]`.
