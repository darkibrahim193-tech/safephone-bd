# YARA Integration (Phase 28) — Subset Only

SafePhone BD implements an honestly labelled **YARA-subset
matcher**, not full YARA compatibility. Supported: `meta`,
text strings with `ascii`/`wide`/`nocase`, hex strings with
`??` and nibble wildcards, and conditions with `$id`,
`any/all/N of them`, `filesize` comparisons, `and`/`or`/`not`
and parentheses. Unsupported constructs — regex strings,
modules/imports, for loops, `at`/`in`, count/offset operators,
integer functions, hex jumps, `fullword`, private/global rules
— are rejected with explicit errors instead of being silently
mis-matched.

Limits: 100 rules, 64 strings per rule, 512-char strings,
32 MiB scan cap, 20 offsets per string. Two defensive example
rules ship in the UI. Rule packs export/import as JSON with a
SHA-256 integrity check; tampered packs are rejected. Matched
files are never executed.
