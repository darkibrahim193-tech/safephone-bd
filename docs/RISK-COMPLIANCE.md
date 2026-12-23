# Risk Management & Security Compliance Center (Phase 21)

SafePhone BD v2.0.0 · Developer: DARK IBRAHIM · Local only.
No cloud, no paid APIs, no LLM.

## What it is

The Risk & Compliance Center (web/PWA 16th tool) is one central
register for findings produced by every SafePhone BD module — web
tools, source analyzers, API security, supply chain/SBOM, forensics,
threat intelligence and plugins. Findings enter by importing this
session's results or a findings JSON file (shared schema). The same
risk (same rule + asset + reference + evidence) is counted once,
with an occurrence count; a resolved or false-positive finding that
is seen again reopens automatically.

## Assets

Manual inventory only (website, API, application, repository,
project, dependency, Android app, network) with owner, environment,
importance and exposure. There is no asset discovery and no
scanning in this module. Findings can be linked to an asset at
import time; asset posture is computed from real register findings.

## Risk prioritization v2

Score 0–99 = severity base (CRITICAL 80, HIGH 60, MEDIUM 40,
LOW 20, INFO 0) + bonus capped at 19 from confidence (0–9),
exposure (0/3/5), asset importance (0/1/3/5), exploitation evidence
from imported intel only (CISA KEV 8, CVSS ≥9: 5, ≥7: 3, ≥4: 1)
and recurrence (0–5). Bands: P1 ≥80, P2 ≥60, P3 ≥40, P4 ≥20,
P5 <20. Every score shows its factor breakdown. This is a triage
ordering, not a measured probability and not CVSS itself.
Exploitation status is never invented: without imported intel
evidence the exploitation factor is 0.

## Compliance mapping

Catalogs with official identifiers: OWASP Top 10 (2021, all 10),
OWASP API Security Top 10 (2023, all 10), CIS Controls v8 (all 18),
and representative, labelled subsets of OWASP ASVS 4.0, NIST CSF
2.0 categories and ISO/IEC 27001:2022 Annex A. CWE ids and MITRE
ATT&CK technique references are attached where the link is well
established (e.g. supply-chain findings → T1195, hardcoded secrets
→ T1552). Rule-family/category mapping is a coarse review aid.

Control status rules, enforced in code:

- Open mapped finding → **Non-Compliant** (overrides manual claims).
- Only accepted-risk findings, or a manual partial assessment →
  **Partially Compliant**.
- **Compliant** only after an explicit manual assessment with an
  evidence note, and only while no mapped finding is open.
- Manual N/A → **Not Applicable**.
- Otherwise → **Not Assessed**. Missing evidence is never Compliant.

This module does not claim formal compliance, certification or an
audit opinion.

## Remediation workflow

Tasks are created from register entries with owner, priority (risk
score) and target date from configurable SLA policy (defaults:
CRITICAL 7d, HIGH 30d, MEDIUM 90d, LOW 180d, INFO 365d). Statuses:
Open, In Progress, Pending Verification, Resolved, Accepted Risk,
False Positive. Accepted Risk requires a written explanation and
the Admin role; False Positive requires a reason. Overdue open
tasks are flagged. Full activity history is kept per entry/task,
plus a register audit log.

## Roles (honest scope)

Admin / Analyst / Viewer are local in-app profiles for a
single-user web app. They gate actions in the UI and in the module
(only Admin can accept risk or change policies; Viewer is
read-only), and the checks are unit-tested. They are **not**
server-enforced access control: anyone with the device or browser
profile can switch role. Data is stored in localStorage when it
fits (session-only otherwise) and is not encrypted at rest in the
web app; evidence is redacted on ingest.

## Policies, snapshots, reports

Configurable SLA days, retention (prunes old snapshots/audit events
only — findings are never silently deleted), assessment schedule
and risk-acceptance policy text. Snapshots record real counts with
timestamps for trend views. Reports (enterprise, posture,
compliance gap, remediation, asset, executive, technical) export
as Markdown and JSON with methodology, limitations, data source
and timestamps. PDF export is not implemented.

## Android

The Android app is untouched in this phase; the register is a
web/PWA feature. Findings JSON exported from other tools can be
imported here.
