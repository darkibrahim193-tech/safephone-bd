# RBAC and ABAC

Roles (rank): platform-administrator (8), organization-owner (7),
organization-administrator (6), security-manager (5),
security-analyst (4), developer (3), auditor (2), read-only (1).
The permission matrix is explicit in `ROLE_PERMISSIONS`
(`web/src/enterprise.ts`); a role has exactly the listed
permissions (least-privilege defaults, no implicit inheritance
beyond the table).

Rules enforced centrally:
- Explicit per-member denies override role grants.
- Nobody can grant/invite a role above their own rank.
- Last active organization owner cannot be demoted, suspended or
  removed.
- ABAC: restricted projects require project membership (rank ≥5
  exempt); confidential projects/records require rank ≥4; tenant
  policy can disable export/API; break-glass grants add permissions
  only until expiry.
- Suspended/removed members lose access immediately; the host
  wires `onAccessRevoked` to Phase 25 session revocation.
