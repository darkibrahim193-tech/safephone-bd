# Migration Guide (Phase 35)

No migration is forced. Existing personal/free usage, scan
history and all 28 previous tools work without an organization.
Enterprise data lives in a separate versioned store
(`EnterpriseStore.serialize/deserialize`, schema v1) with
backup/restore via the same serialization. Upgrading: unknown or
legacy fields are tolerated, missing policy fields get safe
defaults, and nothing is deleted. Downgrading to a build without
Phase 35 leaves the enterprise store untouched on disk.
