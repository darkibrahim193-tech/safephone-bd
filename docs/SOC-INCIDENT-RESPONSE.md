# SOC & Incident Response (Phase 24)

SafePhone BD 2.0.0, web/PWA 18th tool (`web/src/soc.ts`).
English technical documentation; the UI is Bengali/English.

## What this is — and is not

A local-first Security Operations Center over data the user
actually produced. Events come only from:

1. findings from SafePhone BD modules in the current session,
2. JSON the user imports (events, results, or findings), and
3. events the user enters manually.

Every event is labelled with its source kind and module. There is
**no monitoring, surveillance, scanning, background collection, fake
alert, or simulated incident**. An empty store stays empty.

## Event engine

Standardized events (id, type, severity, UTC timestamp, source
module, asset, evidence reference, confidence, status, rule/IOC/CVE
where present) with schema validation, normalization, fingerprint
deduplication with occurrence counts, and safe local storage
(localStorage `sp-soc` when it fits; retention caps prune only old
closed records). Free text is redacted before storage, including
generic `token=`/`secret=` credential shapes. Import is capped at
5 MiB / 5,000 events; malformed records are counted as rejected.

## Alerts and correlation

Alerts are created by configurable severity/confidence thresholds
(default HIGH / 50) and grouped by rule + asset, so duplicates do
not spam. Alerts support assignment, acknowledgement, suppression
with justification and expiry, escalation with reason, and closure
with reason — all with history.

Correlation is rule-based over asset, IOC, rule, CVE and evidence
keys within a time window (default 24 h). A shared rule alone is
treated as weak and needs the same source module. Output is always
labelled "Suspicious pattern — needs review" with an explanation of
which events and keys produced it; nothing is labelled malicious on
weak indicators.

## Incidents and investigation

Lifecycle: New → Triage → Investigation → Containment →
Eradication → Recovery → Verification → Closed, with guarded
sequential transitions, resolution required to close, and reopening
to Investigation with a recorded reason. Incidents link alerts,
correlations, assets, notes, response-action records and an
auto-built timeline.

Phase 18 evidence is linked by evidence id + SHA-256 + custody
reference only, stored as an immutable (frozen) copy. Evidence bytes
and custody history are never modified here.

## Playbooks

Eight built-in playbooks (suspicious file, compromised dependency,
website, API, Android app, credential exposure, suspected data
exposure, plugin integrity), each with triggers, required evidence,
steps, approval requirements, rollback guidance and completion
criteria. Playbooks are **recommendation-only**: this tool never
executes a response action. Sensitive steps require a recorded
Administrator approval before they can be marked complete, and
completion only records that a human acted outside the tool.
Custom playbooks can be imported/exported as validated structured
JSON.

## Notifications

In-app only, with severity threshold, quiet hours, per-day
deduplication and history. Notification text contains ids and
severity only — never evidence, user titles, or secrets.

## Roles

Administrator, Security Analyst, Investigator and Read-only Auditor
gate actions in this module and UI (auditor is read/export only;
only Administrator approves sensitive steps and changes policy).
These are local in-app profiles, **not server-enforced enterprise
authentication**: anyone with the browser profile can switch role.
Web SOC data is not encrypted at rest.

## Reports

SOC daily (by UTC date), alerts, incident investigation, incident
timeline, correlation, response activity and posture summary as
Markdown + JSON with evidence references, timestamps, sources and
limitations. PDF reports are not implemented. The Android SOC
workspace is roadmap only.
