# Runbook: Tenant data recovery (Phase 37)

Prerequisites: operator access to the host, backup key
(`SAFEPHONE_BACKUP_KEY`) if backups are encrypted, latest backup
manifest. Never restore a quarantined or unverified backup.

Procedure: Restore backup into an isolated instance, verify organization inventory contains exactly the expected tenants, export/repair only that tenant's data; never restore one tenant into another.

Commands (verified against the Phase 37 implementation):

```
node server/bin/safephone-server.mjs verify-backup <file>
```

Verification: `/ready` ok, `integrity` ok, audit chain verifies
(`GET /api/admin/audit/verify`), tenant inventory matches, a
recovery drill succeeds (`drill` command) and is recorded.
Rollback guidance: the pre-restore database is kept as
`.pre-restore`; reverting means stopping the server and moving it
back, then re-verifying integrity. Expected outcome: service
healthy with data as of the chosen recovery point; anything after
that point is lost (that is the RPO) and must be communicated.
