# Universal Scanning Engine (Phase 57)

SafePhone BD 2.0.0, local only. The Universal Scanner is an
orchestrator over the existing analyzers — it adds **no new
languages and no new detection rules**. It routes each supplied
file to the engine that already owns it, normalizes findings into
one schema, correlates duplicates across engines, and computes a
transparent risk score. Nothing scanned is executed, deployed or
connected to; secrets are redacted in findings, cache and reports.

## Architecture

```
 files / ZIP (user-selected, local)
        |
        v
 routeFile()  extension + shebang + content evidence
        |     (folder names alone never infer a project)
        +--> source/config bucket --> analyzeProject()   [source.ts]
        |      16 AST language engines, chunked by 200 files
        +--> infra bucket ---------> analyzeInfraProject() [infra.ts]
        |      85 CLD (Phase 29) + 111 INFRA (Phase 56) rules
        |      CDK/Pulumi source files are also infra-checked
        +--> dependency bucket ----> analyzeDependencies() [source.ts]
        |      static manifests; intel = user-imported only
        +--> unsupported/oversized -> listed as skipped, never scanned
        |
        v
 normalize (one schema, original finding preserved)
        |
        v
 correlateDuplicates()  exact + cross-analyzer same-issue merge,
        |               contributing analyzers + explanation kept;
        |               different CWE/line never merged (related link)
        v
 computeUniversalRisk() transparent factors, chains, priorities
        |
        v
 reports: JSON / SARIF 2.1.0 / CSV / HTML / PDF
          (universal-report.ts; SARIF structurally test-validated,
           official validator unavailable offline)
```

Modules: `web/src/universal.ts` (registry, routing, detection,
normalization, dedupe, risk, cache, orchestrator),
`web/src/universal-report.ts` (reports + executive summary).
UI: Universal Scan panel inside the existing Source workspace
(31 tools unchanged), Bengali/English, real progress counts,
cancel button, severity filter, five export buttons.

## Capability matrix (verified from live registries)

| Analyzer | Languages | Rules | Capabilities | Label |
|---|---|---:|---|---|
| lang-java | java | 51 | source, config, dependency | PARTIALLY SUPPORTED |
| lang-kotlin | kotlin | 60 | source, config, dependency | PARTIALLY SUPPORTED |
| lang-javascript / lang-typescript | javascript, typescript (shared engine) | 66 | source, config, dependency | PARTIALLY SUPPORTED |
| lang-python | python | 66 | source, config, dependency | PARTIALLY SUPPORTED |
| lang-php | php | 80 | source, config, dependency | PARTIALLY SUPPORTED |
| lang-go | go | 66 | source, config, dependency | PARTIALLY SUPPORTED |
| lang-c / lang-cpp | c, cpp (shared engine) | 71 | source, config, dependency | PARTIALLY SUPPORTED |
| lang-rust | rust | 77 | source, config, dependency | PARTIALLY SUPPORTED |
| lang-csharp | csharp | 105 | source, config, dependency | PARTIALLY SUPPORTED |
| lang-swift | swift | 99 | source, config, dependency | PARTIALLY SUPPORTED |
| lang-dart | dart | 113 | source, config, dependency | PARTIALLY SUPPORTED |
| lang-ruby | ruby | 126 | source, config, dependency | PARTIALLY SUPPORTED |
| lang-sql | sql | 126 | source, config (DB config/migration) | PARTIALLY SUPPORTED |
| lang-bash | bash | 89 | source, config, dependency | PARTIALLY SUPPORTED |
| infra | dockerfile, compose, kubernetes, terraform, cloudformation, bicep, ansible, helm, github-actions, gitlab-ci, jenkins, iam-json, sbom | 196 | config, infra, dependency | PARTIALLY SUPPORTED |
| dependency | manifests, lockfiles, sbom | — (per-ecosystem rules inside engines) | dependency | PARTIALLY SUPPORTED |

16 languages, 14 language engines (JS/TS and C/C++ share).
No analyzer is labelled FULLY SUPPORTED: all parsers are the
project's own bounded parsers without upstream compiler semantic
resolution, shipped threat intel is empty, and phone/APK
verification is pending.

Known duplication/conflicts found in audit (documented, not
rewritten): per-engine rule metadata shapes differ slightly
(`references` string vs array — normalized in the registry index);
`detectLanguage` maps Dockerfile to bash (universal routing checks
infrastructure filenames first); compose/Kubernetes YAML is owned
by infra here while Phase 54 SQL-config can also claim it
standalone (routed once, to infra, in universal scans);
dependency rules live inside each language engine plus the shared
audit (manifests routed once, to the dependency bucket).

## Scan modes

`full`, `directory` (path prefix), `files` (exact selection),
`language` (detected-language filter), `config-only`,
`dependency-only`, `incremental` (per-file content-hash cache;
key = ruleset version + analyzer + path, value hash = FNV-1a 64
from devws `contentHash`, change-detection only, not
cryptographic). Unchanged files reuse findings (flagged
`cached`), changed files re-scan, deleted files are dropped from
the cache, a ruleset-version change invalidates everything.
Project-level correlation (Dockerfile without .dockerignore) and
duplicate/risk computation always recompute on the merged set.
Cache persists in localStorage with a size cap; corrupted cache
data falls back to a rescan.

## Unified finding schema

`findingId` (deterministic fingerprint), `ruleId`, `analyzer`,
`language`, `kind`, `file`, `line`, `column` (null when the engine
cannot prove it), redacted `evidence`, `severity`, `confidence`,
`cwe`, `owasp`, `category`, BN+EN `description`/`impact`/
`remediation`, `references`, `detectionMethod`,
`validationStatus` (CONFIRMED/POTENTIAL/OBSERVATION — never
upgraded beyond engine verification), `affectedResource` (infra),
`intel` source/freshness (dependency), `contributingAnalyzers`,
`mergedFrom`, `mergeExplanation`, `relatedFindingIds`, `cached`,
and `original` (source finding fields preserved).

## Duplicate correlation

Merged only when: same file + same line + same rule (exact), or
same file + line within 1 + same CWE (or both secret-category) +
evidence-token overlap ≥ 34% across different analyzers. The
higher-confidence record stays primary; all contributing
analyzers and an explanation string are kept. Same line but
different CWE/rule stays separate with a related-finding link.
Similar descriptions alone never merge.

## Risk formula (transparent)

Per severity (CRITICAL 25, HIGH 14, MEDIUM 6, LOW 2, INFO 0.5):
sum over findings sorted by confidence of
`weight × validationMultiplier × confidence/100 × 1/(1 + i·0.55)`
(validation: CONFIRMED 1, POTENTIAL 0.65, OBSERVATION 0.25,
NOT_ASSESSED 0 and listed separately). Severity and confidence
are separate inputs; merged duplicates count once. Evidence-based
chains add points with explanation (secret + public-exposure
infra +8; injection + privileged infra +6 — co-occurrence, not
exploit proof). Score capped at 100 with the cap shown as a
factor. Remediation priorities sort by
severity × validation × confidence × public-exposure evidence.

## Limits and honest status

- Cooperative cancellation/timeout between files/buckets;
  synchronous JS parsing cannot be preempted.
- No Web Worker, desktop or remote execution in this phase
  (optional future); ARM64 = JavaScript PWA, no toolchains.
- Shipped intel empty: dependency correlation only against
  user-imported data; unmatched ≠ safe, unknown ≠ confirmed.
- Defaults: 1000 files, 512 KiB/file, 20 MiB total; oversized,
  binary and unsupported files are listed as skipped.
- Analyzer failure is isolated per bucket and recorded.
- Status: PARTIALLY COMPLETE. Phone test, keystore, hosting and
  real intel data remain outstanding; nothing is published.
