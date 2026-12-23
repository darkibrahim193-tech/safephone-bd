# Threat Intelligence Correlation (Phase 31)

Reuses the Phase 16 intelligence store and importers (NVD JSON,
CISA KEV JSON, OSV JSON, SafePhone threat format). Phase 31 adds
normalization of imported records into the unified model and
correlation against local findings, events and dependencies:

- CVE id exact match (finding/event -> vulnerability).
- Indicator exact match (record -> imported domain/hash indicator).
- Exact package (+ecosystem) match (dependency -> vulnerability).
- CWE, CVSS and KEV known-exploited status flow into scoring only
  when present in imported data.
- MITRE ATT&CK technique ids correlate only when recorded in
  source data with valid `Txxxx` format.

Provenance (dataset/source) and freshness (last-observed age,
stale after 30 days, `no-intel-imported` when empty) are preserved
and displayed. Offline import only; nothing is downloaded
automatically. Threat actors, campaigns, indicators and
exploitation records are never fabricated: if the imported dataset
does not contain them, they do not appear.
