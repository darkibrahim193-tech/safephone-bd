# Research Dataset & Sample Management (Phase 32)

Datasets are local inventory records: name, kind (benign,
synthetic-vulnerable, safe-test-file, public), version, license,
provenance, size and SHA-256. Content bytes are hashed at
registration and not persisted; integrity is verified by
re-supplying content and comparing hashes.

Rules:

- Public datasets require license metadata; every dataset requires
  provenance.
- Size caps per dataset (2 MiB) and per workspace (8 MiB total).
- Samples are never executed — `executed` is permanently `false`.
- Nothing is silently downloaded or installed; there is no sample
  fetching of any kind.
- Built-in synthetic fixtures (weak/strong headers, weak
  Dockerfile, weak DNS) are clearly labelled synthetic
  configuration texts for regression practice, never executable
  samples and never presented as real findings.
