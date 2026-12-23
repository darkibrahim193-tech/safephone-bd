# Risk Correlation Engine (Phase 31)

Deterministic rules over verified shared keys only. Every
correlation stores its rule, member record ids, mean confidence and
a human-readable explanation of why the records were linked.

Rules:

- `same-asset`: records explicitly linked to the same stored asset
  id via `assetIds`.
- `exposed-weak-asset`: same asset has both a stored exposure
  record (network-exposure/cloud-resource/internet exposure) and a
  stored vulnerability, identity-risk or HIGH+ finding.
- `time-window-same-asset`: event/incident records on the same
  asset detected within 24 hours (stored timestamps).
- `cve-match`: a record's recorded CVE id exactly matches an
  imported vulnerability record.
- `indicator-match`: a record's recorded indicator exactly matches
  an imported indicator record.
- `dependency-vulnerability`: dependency package exactly matches an
  imported vulnerability's affected package; ecosystem must also
  match when recorded.
- `technique-match`: records carry the same recorded MITRE ATT&CK
  technique id (`Txxxx` / `Txxxx.yyy`) from their source data.

Confidence-aware: each correlation reports the mean member
confidence. False-relationship prevention: coincidental title/name
similarity never links records (covered by an automated test with
lookalike findings on different assets). Correlations are recomputed
from stored records on demand; they are not persisted claims about
the outside world.
