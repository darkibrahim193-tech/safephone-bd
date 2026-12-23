# Android Device Enrollment (Phase 36)

Enrollment is an authorized, operator-driven process. The
Android app is an ordinary app: no Device Owner mode, no remote
control, no system-wide monitoring, no extra dangerous
permissions, and the APK was not changed in Phase 36.

Flow (protocol implemented and tested server-side):

1. An org admin with `integrations:manage` creates a one-time,
   expiring enrollment token:
   `POST /api/orgs/{orgId}/enrollment-tokens`
2. The operator enters the token in the device client, which
   calls `POST /api/devices/enroll` with a device name/platform/
   agent version. The server returns `deviceId`, a device
   `credential` and a `signingSecret` exactly once.
3. The device exchanges its credential for a 15-minute access
   token (`POST /api/devices/auth`) and signs mutating requests
   with HMAC-SHA256 (see FLEET_MANAGEMENT.md).
4. Revocation (`DELETE /api/orgs/{orgId}/devices/{deviceId}`)
   takes effect immediately: tokens and credentials stop working.

An in-app enrollment screen is future work; until then the
protocol can be exercised with the documented API. Never embed
enrollment tokens or device secrets in an APK.
