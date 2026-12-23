# Cloud Privacy (Phase 29)

- No cloud credentials are requested, stored or transmitted.
- Analysis is fully offline; the cloud module makes zero network
  calls (test-asserted).
- Secret values are redacted in findings, reports, SOC events and
  stored assessments; raw configuration text is not persisted.
  Assessment history keeps metadata only (name, format, rule IDs,
  counts, NOT_ASSESSED list).
- Containers/workloads are never executed; image archives are read
  as bounded data.
- Nothing is uploaded automatically; reports are generated locally
  for the user to download.
