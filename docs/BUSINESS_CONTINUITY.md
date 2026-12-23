# Business Continuity Architecture (Phase 37)

SafePhone BD is local-first: Android/Web security analysis, local scan
history, imported threat intelligence and the offline preview keep
working when central infrastructure is unavailable. The self-hosted
server (Phase 36) adds fleet, policy, sync and enterprise records;
its loss degrades those, never the local tools.

## Service criticality and recovery priority

The authoritative catalog is `SERVICE_CATALOG` in `web/src/dr.ts`,
served by `GET /api/admin/bcdr` and shown in the DR dashboard:
critical = local analysis, authentication/authorization, database,
backend API; important = enterprise admin, fleet communication,
workers, threat-intel storage, evidence storage; non-critical =
web/PWA hosting. Dependencies and offline behavior are recorded per
service there.

## Single points of failure (honest)

Single server process, single SQLite file, single backup directory
unless an offsite copy is configured, single operator-held backup
key and delete credential. Phase 37 mitigates with verified
encrypted backups, retention locks, offsite copy, restart policies,
stale-job recovery and measured restore drills. It does not remove
the single-node SPOF; see HIGH_AVAILABILITY.md.
