# Disaster Recovery (Phase 37)

Recovery points are full-backup snapshots (`VACUUM INTO`, optional
AES-256-GCM encryption, SHA-256 manifest). There is no
point-in-time recovery and no incremental backup; claiming either
would be false for this architecture.

## Verified mechanisms

- `POST /api/admin/backup` / CLI `backup`: full snapshot + manifest
  + backup record + audit + recovery-operation record.
- Scheduled backups (`SAFEPHONE_BACKUP_INTERVAL_MS`) run only while
  the server process runs; failures record an incident, never fail
  silently.
- `POST /api/admin/backup/verify`: checksum check, decrypt, open a
  restored copy, `PRAGMA integrity_check` + foreign-key check,
  tenant inventory. Checksum failure quarantines the file
  (`.quarantined`) and opens a critical incident; a quarantined
  backup must never be restored.
- CLI `restore <file>`: checksum + integrity verified on a scratch
  copy before the live DB is touched; previous DB kept as
  `.pre-restore`.
- `POST /api/admin/bcdr/drill` / CLI `drill`: backup, verify,
  restore-open, integrity and audit-chain checks with measured
  duration recorded in `recovery_operations`.
- Retention: keep-count AND max-age gated; latest backup and
  retention-locked backups are never pruned. Manual deletion needs
  platform admin + separate `SAFEPHONE_BACKUP_DELETE_TOKEN` header
  credential + reason, and is audited.
- Offsite: `SAFEPHONE_BACKUP_OFFSITE_DIR` receives a hash-verified
  copy. S3-compatible upload is an operator choice documented in
  BACKUP_ARCHITECTURE.md, not implemented or faked.

Runbooks: `docs/runbooks/` (12). Measured drill results:
PHASE37 report and `GET /api/admin/bcdr`.
