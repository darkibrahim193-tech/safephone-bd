# Security Model (Phase 35 additions)

Authentication: Phase 25 only (PBKDF2 password verifiers, TOTP
MFA, hashed sessions/recovery codes). Phase 35 adds no duplicate
auth system, no fake SSO/MFA/device-trust. Authorization: central
RBAC/ABAC in `enterprise.ts`. Audit: append-only hash-chained
entries (actor, org, action, target, result, reason, correlation
ID, before/after) with tamper detection. Invitation tokens are
hashed, single-use, expiring. Threat model limit: a local attacker
with storage access is out of scope until a backend exists;
encryption at rest for web stores remains a known limitation.
