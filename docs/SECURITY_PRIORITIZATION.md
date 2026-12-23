# Security Prioritization (Phase 31)

Ranking is never CVSS-only. Priority score starts from the
explainable calculated risk (see RISK_SCORING_METHODOLOGY.md) and
adjusts with recorded context:

- +3 per stored correlation involving the record (max +10).
- Recorded remediation complexity: low +5, high -5.
- Recorded existing mitigation: -10 (mitigation text shown).
- Repeated occurrence (>=3 in stored records): +5.

Each ranked item shows rank, raw severity, calculated risk,
priority score, the full reason list, remediation guidance (from
the source record when present, otherwise a stated generic
instruction), evidence references, a verification requirement
(re-run the originating check or import updated source data before
marking resolved) and current remediation status for tracking.
Status changes are role-gated and audit-logged.
