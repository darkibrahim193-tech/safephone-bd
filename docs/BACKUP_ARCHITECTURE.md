# Backup Architecture (Phase 37)

- Type: full SQLite snapshot via `VACUUM INTO` (transactionally
  consistent). Incremental/PITR: not implemented.
- Encryption: AES-256-GCM when `SAFEPHONE_BACKUP_KEY` is set
  (32-byte key, env only). Without a key backups are plaintext DB
  files — the dashboard readiness check flags this.
- Integrity: SHA-256 in `<file>.json` manifest with kind,
  schema version, retention lock, non-secret config snapshot.
  Secrets are never written to manifests or logs.
- Versioning/retention: `backup_records` table; retention prunes
  only beyond keep-count AND older than max-age, never the latest,
  never locked. Locks are application-level policy.
- Immutability: NOT claimed. A local filesystem has no object-lock.
  Protection is retention lock + separate delete credential +
  reason + audit + offsite copy. For true immutability, copy
  backups to object storage with object-lock under separate
  credentials (operator infrastructure, not bundled).
- Offsite: local directory copy implemented and hash-verified,
  circuit-breaker bounded. Any S3-compatible sync is run by the
  operator (e.g. rclone) against that directory.
- Failure handling: failed backup records status + incident +
  recovery operation; the DR dashboard shows backup health from
  real records only.
- Size/cost: a backup is roughly the database size (measured in
  the Phase 37 drill report); storage need = keep-count x DB size
  locally plus the same offsite.
