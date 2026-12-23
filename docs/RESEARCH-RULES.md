# Security Research & Continuous Validation (Phase 23)

SafePhone BD 2.0.0 · Developer: DARK IBRAHIM · Local only, no LLM,
no paid APIs, no cloud, no network activity.

The Research workspace (web/PWA 17th tool, `web/src/research.ts`)
provides isolated research projects (experiments, notes, evidence
hash references, test cases, reproduction records, vulnerability
research records, custom detection rules, suppressions, finding
snapshots, baselines, history), a built-in rule catalog with real
registry counts, regression/baseline comparison, correlation
against the user-imported Phase 16 intel dataset, and local
cancellable automation jobs. Per-project edit/run permissions use
the existing local Admin/Analyst/Viewer profiles (in-app only, not
server-enforced).

## Custom rule language (structured data only)

A rule is validated JSON. It is **never executed as code**: no
`eval`, no `Function`, no script loading. A bounded interpreter
evaluates condition trees over typed sample fields.

```json
{
  "id": "CUSTOM-001",
  "version": "1.0.0",
  "title": "Missing HSTS",
  "description": "Response has no Strict-Transport-Security header",
  "category": "http",
  "severity": "MEDIUM",
  "confidence": 80,
  "condition": { "field": "header",
                 "name": "strict-transport-security", "op": "absent" },
  "evidenceRequirement": "response headers",
  "falsePositiveNotes": "HTTP-only local sites",
  "remediation": "Add Strict-Transport-Security",
  "cwe": "CWE-319"
}
```

- Categories: `static`, `behavioral-indicator`, `file-metadata`,
  `network`, `http`, `source`, `dependency`, `apk`, `config`.
- Groups: `{ "all": [...] }`, `{ "any": [...] }`, `{ "not": {...} }`.
  Maximum nesting depth 5, maximum 64 conditions, rule ≤ 64 KiB.
- Fields: `text`, `header` (+`name`), `file.name`, `file.type`,
  `file.size`, `file.entropy`, `dependency.name`,
  `dependency.version`, `dependency.ecosystem`, `manifest.package`,
  `manifest.debuggable`, `manifest.allowBackup`, `manifest.exported`,
  `manifest.permission`, `finding.id`, `finding.severity`,
  `finding.category`, `finding.evidence`, `config.key`,
  `config.value` (+`name`). Unknown fields are rejected.
- Operators: `contains`, `not-contains`, `equals`, `regex`,
  `present`, `absent`, `gt`, `lt`, `version-lt`,
  `version-in-range` (e.g. `">=2.0.0 <2.17.0"`), `in`
  (comma-separated list).
- Regex safety: pattern ≤ 200 characters; backreferences,
  lookarounds, nested quantifiers and quantified alternation groups
  are rejected; at most 12 quantifiers; evaluation scans at most
  64 KiB of input per value. Samples are capped at 256 KiB.
- Rules carry version, severity, confidence, evidence requirement,
  false-positive notes, remediation, optional CWE, enabled flag and
  active/deprecated status. Matches produce shared-schema findings
  marked `POTENTIAL` (a rule match is an indicator, not proof).
- False-positive suppressions require a reason and a future expiry.
- Rule packs (`safephone-rule-pack` JSON) carry a SHA-256 integrity
  hash over the rules array; a mismatch cancels the import. Packs
  are capped at 1 MiB / 500 rules; invalid rules are counted and
  rejected, never partially executed.

## Regression, baselines, automation

- Snapshots store redacted finding sets (≤ 2,000 findings). Comparing
  two snapshots classifies new / fixed / still-open; with a third,
  older snapshot it also detects reintroduced findings. "Fixed"
  means absent in the newer snapshot of the same target — snapshot
  evidence, labelled as such, not proof of a code fix.
- Baselines store key=value items plus findings per target type
  (android-app, web-app, api, repository, dependencies, config);
  drift reports added/removed/changed items and finding changes.
- Rule regression runs stored test cases (sample + expected
  match/no-match) against current rule versions.
- Automation jobs (rule-validation, dependency-recheck on a stored
  manifest, regression, findings-compare, report) are local, queued,
  pausable and cancellable, with execution history. There is no
  background scheduling beyond the open app and no network use.

## Honesty rules

- CVE identifiers are never invented. A user-entered CVE id is
  format-validated and labelled `unverified` unless it matches a
  record in the user's imported intel dataset
  (`matched-in-imported-intel`). No record claims public
  confirmation without that evidence.
- Intel correlation uses only the imported dataset (hash, domain,
  CVE, package). The imported schema has no IP indicator type, so
  IP correlation is reported as unsupported. An empty dataset is
  reported as no-data; absence is not proof of safety.
- Evidence is stored as SHA-256 hash references only; evidence
  bytes are never persisted. Notes/steps/evidence text are redacted.
- Reports (research, detection-coverage, vuln-research, regression,
  intel-correlation, baseline-drift) export as Markdown and JSON
  with timestamps, evidence and limitations. PDF is not implemented
  for this workspace.
- Android research workspace is roadmap only; this phase is web/PWA.
