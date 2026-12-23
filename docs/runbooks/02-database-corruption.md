# Runbook: Database corruption (Phase 37)

Prerequisites: operator access to the host, backup key
(`SAFEPHONE_BACKUP_KEY`) if backups are encrypted, latest backup
manifest. Never restore a quarantined or unverified backup.

Procedure: Stop server, preserve corrupt file for forensics, verify backups, restore latest verified backup, integrity check, tenant inventory check.

Commands (verified against the Phase 37 implementation):

```
node server/bin/safephone-server.mjs verify-backup <file>; node server/bin/safephone-server.mjs restore <file>
```

Verification: `/ready` ok, `integrity` ok, audit chain verifies
(`GET /api/admin/audit/verify`), tenant inventory matches, a
recovery drill succeeds (`drill` command) and is recorded.
Rollback guidance: the pre-restore database is kept as
`.pre-restore`; reverting means stopping the server and moving it
back, then re-verifying integrity. Expected outcome: service
healthy with data as of the chosen recovery point; anything after
that point is lost (that is the RPO) and must be communicated.
