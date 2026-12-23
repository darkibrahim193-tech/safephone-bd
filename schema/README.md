# Shared Security Result Schema

One versioned result format for Android, Web/PWA and any future backend.

- `result.schema.json` — JSON Schema (draft 2020-12), schema version `1.0.0`.
- `examples/url-result.example.json` — a valid example result.
- `validate.py` — pure-stdlib validator (no dependency), also used in CI.

Every finding carries: `findingId`, `scannerId`, `category`, `severity`
(INFO–CRITICAL), `confidence` (0–100), `reference` (file/URL/domain/…),
`evidence`, `explanation` (Bengali + English), `remediation`
(Bengali + English) and `engineVersion`.

## Evidence redaction (mandatory)

Evidence must **never** contain a secret value: no passwords, tokens,
API keys or private keys, and no credentials inside a reference URL.
Describe the pattern ("a hardcoded password assignment on line 12"),
never print the value. `validate.py` rejects obvious unredacted secrets.

## Priority extension (optional, backward-compatible)

Queue exports may annotate a finding with a `priority` object:
`score` (0–99), `rank`, `effort` (`quick`/`moderate`/`deeper`,
an estimate), `occurrences`, and `why` (Bengali + English).
Score = severity base (CRITICAL 80 / HIGH 60 / MEDIUM 40 / LOW 20 /
INFO 0) + confidence points (0–9) + exposure points (0/3/5) +
recurrence points (0–5). It is a triage ordering for the user, not
a CVSS or exploitability claim. Findings already allowed additional
properties, so `schemaVersion` stays `1.0.0` and older clients simply
ignore the field. Example: `examples/priority-queue.example.json`.
The reference `kind` enum also gained `password` (the password
checker's reference is the literal `[password not stored]`).

## Versioning

`schemaVersion` is semver. Additive fields bump the minor version;
breaking changes bump the major version and old clients must keep working
with the previous major version during migration.

Run: `python3 schema/validate.py [result.json ...]`
