# Runbook: Complete server failure (Phase 37)

Prerequisites: operator access to the host, backup key
(`SAFEPHONE_BACKUP_KEY`) if backups are encrypted, latest backup
manifest. Never restore a quarantined or unverified backup.

Procedure: Check process/host, restart service, verify /ready and integrity; if host is lost, provision a new host, install, restore latest verified backup, repoint proxy.

Commands (verified against the Phase 37 implementation):

```
systemctl status safephone; curl -s http://127.0.0.1:8787/ready; node server/bin/safephone-server.mjs integrity
```

Verification: `/ready` ok, `integrity` ok, audit chain verifies
(`GET /api/admin/audit/verify`), tenant inventory matches, a
recovery drill succeeds (`drill` command) and is recorded.
Rollback guidance: the pre-restore database is kept as
`.pre-restore`; reverting means stopping the server and moving it
back, then re-verifying integrity. Expected outcome: service
healthy with data as of the chosen recovery point; anything after
that point is lost (that is the RPO) and must be communicated.
