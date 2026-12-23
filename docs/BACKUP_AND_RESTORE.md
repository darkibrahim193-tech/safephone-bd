# Backup and Restore (Phase 36)

Create a backup (consistent SQLite copy via `VACUUM INTO`,
SHA-256 manifest, optional AES-256-GCM encryption when
`SAFEPHONE_BACKUP_KEY` is set):

```bash
node server/bin/safephone-server.mjs backup
# or, as platform admin: POST /api/admin/backup
```

Verify integrity and prove the backup opens as a real database:

```bash
node server/bin/safephone-server.mjs verify-backup backup-<stamp>.db.enc
# or: POST /api/admin/backup/verify {"file": "backup-<stamp>.db.enc"}
```

Restore (stop the server first; the current DB is kept as
`.pre-restore`, checksum is verified before anything is
replaced, and a mismatch refuses the restore):

```bash
node server/bin/safephone-server.mjs restore backup-<stamp>.db.enc
node server/bin/safephone-server.mjs serve
curl http://127.0.0.1:8787/ready
```

Retention: keep daily backups for 14 days and weekly for 8
weeks as a starting point, copy them off-server, and test a
restore monthly. The integration test performs a real
encrypted backup + verify + restore-open cycle; an untested
backup is not claimed recoverable.
