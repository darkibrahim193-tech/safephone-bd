# Runbook: Full infrastructure restoration (Phase 37)

Prerequisites: operator access to the host, backup key
(`SAFEPHONE_BACKUP_KEY`) if backups are encrypted, latest backup
manifest. Never restore a quarantined or unverified backup.

Procedure: Provision host, install Node + project, set env secrets from vault, restore DB, start server + worker, verify /ready, integrity, audit, drill, then repoint proxy/DNS.

Commands (verified against the Phase 37 implementation):

```
node server/bin/safephone-server.mjs integrity; node server/bin/safephone-server.mjs drill
```

Verification: `/ready` ok, `integrity` ok, audit chain verifies
(`GET /api/admin/audit/verify`), tenant inventory matches, a
recovery drill succeeds (`drill` command) and is recorded.
Rollback guidance: the pre-restore database is kept as
`.pre-restore`; reverting means stopping the server and moving it
back, then re-verifying integrity. Expected outcome: service
healthy with data as of the chosen recovery point; anything after
that point is lost (that is the RPO) and must be communicated.
