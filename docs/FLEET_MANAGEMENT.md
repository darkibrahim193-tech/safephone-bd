# Fleet Management (Phase 36)

Server-side device registry per organization: identity, name,
platform, agent version, project assignment, assigned policy,
compliance status, last-seen, enrollment/revocation state.

## Device protocol

- Auth: `POST /api/devices/auth` {deviceId, credential} ->
  short-lived (15 min) access token. Credentials are stored only
  as SHA-256 hashes; rotation (`POST /api/devices/rotate`)
  revokes all outstanding device tokens.
- Signed requests: mutating device calls require headers
  `x-sp-timestamp` (ms, +-5 min window), `x-sp-nonce` (unique,
  replay-rejected) and `x-sp-signature` =
  HMAC-SHA256(key = sha256hex(signingSecret),
  message = method + "\n" + path + "\n" + timestamp + "\n" +
  nonce + "\n" + sha256hex(body)).
- Heartbeat: `POST /api/devices/heartbeat` updates last-seen.
- Policy: `GET /api/devices/policy` returns the device-specific
  or org policy with an ETag (304 when unchanged).
- Offline sync: `POST /api/devices/sync` with up to 100 items,
  each with an `idempotencyKey`; replays are deduplicated, so a
  device can safely retry after connectivity loss. Items are
  tenant-scoped and secret-redacted before storage.

## Policies

Org/device policies are versioned and audited
(`POST /api/orgs/{orgId}/policies`), validated with the Phase 35
policy validator, and rollback creates a new version copying an
older one (`POST /api/orgs/{orgId}/policies/rollback`) — history
is never rewritten.

## Jobs

Allowlisted actions only (`report.generate`,
`policy.compliance-check`, `device.stale-check`); no arbitrary
code or file execution on workers. Jobs carry tenant context,
idempotency keys, timeouts, retries and cancellation. The
in-process worker and the separate `worker` process mode were
both tested on one host; distributed multi-host workers are not
implemented.
