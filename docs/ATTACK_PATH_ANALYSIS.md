# Attack Path Analysis (Phase 31)

Graph built only from verified stored relationships: explicit
relations added by the user (endpoints must exist, self-relations
rejected) plus record-to-asset links (`assetIds`). Engine caps:
200 nodes / 400 edges / 50 paths / depth 5, for low-memory devices;
truncation is reported, never hidden.

Entry points: internet-exposed assets, network-exposure and
cloud-resource records. Targets: incidents, HIGH+ identity risks,
critical-importance assets. A path needs at least three nodes.

Every returned path is labelled `potential: true`,
`confirmed: false`, with an explanation that it is a potential
path through verified stored relationships, not a confirmed
attack. Minimum member confidence is reported. No automated
exploitation functionality exists; nothing is probed, scanned or
contacted.
