# Threat Hunting (Phase 28)

The ThreatHuntStore keeps up to 500 investigations: timestamp,
file name, format, size, SHA-256/SHA-512, classification, score,
finding IDs, IOCs (URLs/IPs/domains), notes and an optional
forensics case reference. File bytes are never stored. Search
covers hashes, names, IOCs and rule IDs. Findings convert to
the unified result schema and to Phase 24 SOC event inputs
(source-labelled `malware-analysis`, evidence reference = file
SHA-256). Reports export as Markdown/JSON with limitations.
Custom YARA-subset rules persist locally with the store.
