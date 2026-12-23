# Runbook: Failed deployment (Phase 37)

Prerequisites: operator access to the host, backup key
(`SAFEPHONE_BACKUP_KEY`) if backups are encrypted, latest backup
manifest. Never restore a quarantined or unverified backup.

Procedure: Pre-deploy checkpoint backup exists (predeploy-check). Roll back code to previous version and restore checkpoint if schema changed; never auto-roll-back irreversible migrations without verified backup.

Commands (verified against the Phase 37 implementation):

```
POST /api/admin/bcdr/predeploy-check; node server/bin/safephone-server.mjs restore <pre-deploy-file>
```

Verification: `/ready` ok, `integrity` ok, audit chain verifies
(`GET /api/admin/audit/verify`), tenant inventory matches, a
recovery drill succeeds (`drill` command) and is recorded.
Rollback guidance: the pre-restore database is kept as
`.pre-restore`; reverting means stopping the server and moving it
back, then re-verifying integrity. Expected outcome: service
healthy with data as of the chosen recovery point; anything after
that point is lost (that is the RPO) and must be communicated.
