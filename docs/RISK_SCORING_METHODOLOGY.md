# Risk Scoring Methodology (Phase 31)

Calculated risk is an explainable prioritization aid, not an
objective certainty and not a probability of compromise. Raw source
severity is stored on the record and never overwritten; the
calculated score is stored separately in append-only score
decisions with model version, factor breakdown and decider.

## Factors (default weights all 1.0, each configurable 0-3)

- Severity base points: INFO 2, LOW 10, MEDIUM 25, HIGH 45,
  CRITICAL 65.
- Exploitability: +15 when CISA KEV known-exploited is present in
  imported intel; +CVSS/10*10 when a CVSS score is present in
  imported intel. Absent intel adds nothing and invents nothing.
- Exposure: internet 10, internal 4, isolated 0, unrecorded 2
  (stated in the factor detail).
- Asset importance: critical 10, high 7, medium 4, low 1,
  unrecorded 3 (stated).
- Confidence adjustment: (confidence - 50) / 5.
- Threat relevance: +8 when the record participates in a
  CVE/indicator/exposure correlation from stored data.
- Business impact: critical 8, high 5, medium 3, low 1, only when
  recorded.
- Resolved/accepted-risk/not-applicable records score 0 open risk;
  raw severity is preserved.

Total is clamped to 0-100. Bands: >=80 critical, >=60 high,
>=40 medium, >=20 low, else minimal.

## No double-counting

Asset risk = highest open record score at full weight plus each
additional record at diminishing weight 0.25^i, with the
contributing list shown.

## Versioning

Changing weights bumps the model version (`si-risk-x.y.z` patch
increment). Recalculation appends new decisions; historical
decisions are preserved, so any past score can be explained with
the model version that produced it.
