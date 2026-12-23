# Security Incident Continuity (Phase 37)

- Compromised admin / leaked token: `POST /api/admin/bcdr/revoke`
  with `username` revokes all sessions immediately and records an
  incident + audit. Then rotate the password and review audit.
- Stolen device credential: revoke with `deviceId` (+ `orgId`);
  device tokens die immediately, re-auth is refused.
- Database compromise: isolate host, preserve audit chain, restore
  verified backup to a clean host, force credential rotation.
  Tenant isolation is verified after restore (organization
  inventory in backup verification).
- Backup compromise / integrity failure: file is quarantined
  automatically, critical incident opened, never restore it; use
  an older verified or offsite copy.
- Malicious update: Phase 34 signed-manifest verification rejects
  tampered/downgraded updates before trust; see
  SECURE_UPDATE_ARCHITECTURE.md.
- Tenant exposure: cross-tenant access returns 404 by design;
  incidents are recorded with org scope and exported via audit.
Integration: incidents table + hash-chained audit (Phase 36),
identity/session revocation (Phase 25 concepts), SOC concepts
(Phase 24) for triage. No external notification is faked;
notifications are in-app incident records.
