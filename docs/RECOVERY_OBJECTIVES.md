# Recovery Objectives (Phase 37)

Planning targets (assumptions, not guarantees): RPO 24 h (daily
scheduled backup), RTO 4 h (operator available, backup key and
offsite copy survive), maximum tolerable downtime 24 h, retention
at least 7 backups / 30 days, latest backup never auto-deleted.

Measured values come only from recorded drills:
`GET /api/admin/bcdr` reports measured RTO as the slowest
successful drill duration and the current recovery-point age.
No uptime percentage is computed without sufficient recorded data;
reliability reports `insufficient-data` below 100 requests.
See the Phase 37 report for the drill measurements from the
automated test environment (small test database — real restore
time scales with database size and operator response time).
