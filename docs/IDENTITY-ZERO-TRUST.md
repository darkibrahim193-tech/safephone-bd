# Identity, Authentication & Zero Trust (Phase 25)

SafePhone BD v2.0.0 · local-first · no backend · no LLM · no
mandatory cloud or paid authentication service.

## What this is — and is not

Identity is **opt-in local accounts** in the web/PWA app
(`web/src/identity.ts`, 19th tool). If identity is not enabled,
every existing tool keeps working exactly as before; enabling it
can never lock the owner out of existing data, and there are no
default credentials.

There is **no backend**, so authorization is enforced in the
local application layer: every sensitive action runs through the
zero-trust policy engine (deny by default, decision log with
reasons). This is explicitly **not server-enforced** — anyone with
the unlocked browser profile and developer tools can tamper with
local state. It protects against casual misuse on a shared device
and gives real audit/policy structure; it is not enterprise
authentication and makes no such claim.

## Cryptography (standards only)

- Passwords: WebCrypto **PBKDF2-HMAC-SHA256**, 600,000 iterations,
  per-user 128-bit random salt, constant-time comparison. Only
  the verifier is stored.
- MFA: **RFC 6238 TOTP** (HMAC-SHA1, 30 s step, 6 digits, ±1 step
  window, replay protection via last-used step). Enrollment shows
  the secret and `otpauth://` URI for manual entry; QR rendering
  is not implemented (no external service is used). MFA is marked
  enabled **only after** a correct confirmation code.
- Recovery codes: 10 single-use codes, shown once, stored only as
  SHA-256 hashed verifiers.
- Sessions: 256-bit random tokens, stored only as SHA-256 hashes;
  12 h absolute expiry, 30 min idle timeout, rotation, single/all
  revocation, logout invalidation, concurrent-session list with
  device labels, review flags for new device labels / recent
  failures (flags only, never automatic blocking).
- API keys: shown once, stored hashed, scoped, expirable,
  revocable, rotatable. JWT validation reuses Phase 17
  (exp/nbf/iss/aud checks, HS256 verification when a key is
  supplied, `alg=none` always rejected).
- No plaintext password, recovery code, session token or API key
  is stored or logged. The TOTP shared secret must be stored to
  verify codes; web storage is **not encrypted at rest** (same
  documented limitation as other web workspaces). Android keeps
  its existing Keystore-backed encrypted storage; no Android
  identity UI is claimed.

WebCrypto requires a secure context. In a `file://` preview some
browsers withhold it; operations then fail honestly with
`webcrypto-unavailable` instead of falling back to weak crypto.

## Roles and zero-trust policy

Roles: Administrator, Security Analyst, Investigator, Developer,
Auditor, Read-only. Actions: `case.access`, `evidence.access`,
`evidence.export`, `plugin.manage`, `config.manage`, `api.access`,
`data.export`, `admin.users`, `admin.policy`, `audit.view`.

Every `authorize()` call checks, in order: identity enabled →
valid session → account not disabled → role permission → resource
scope (project/case membership; administrators bypass scope) →
for sensitive actions (`evidence.export`, `plugin.manage`,
`config.manage`, `data.export`, `admin.users`, `admin.policy`):
step-up re-authentication within 5 minutes and, when the account
has MFA, MFA verification within 5 minutes. Decisions are logged
with reasons. Failed logins are counted; 5 failures lock the
account for 15 minutes.

## Devices, passkeys, biometrics — honest status

Device registration records only observable signals (app version,
secure context, WebCrypto availability) labelled **verified**, and
heuristic signals (e.g. WebAuthn API presence) labelled
**heuristic**. No hardware attestation is claimed and devices are
never blocked on heuristics.

**WebAuthn/passkey enrollment is not implemented** and **Android
BiometricPrompt integration is roadmap only**. The UI shows real
capability detection and says so; there is no fake enrollment
button. Both need real hardware/HTTPS verification (hosting and
phone-test decisions are still outstanding).

## SOC integration

Authentication events (login success/failure, MFA
enrolled/verified, session created/revoked, permission change,
device registered, recovery, admin action) are emitted to the
Phase 24 SOC event engine with username and type only — never
passwords, tokens or other secrets.

## Threat model summary

Protects against: casual access on a shared/unlocked device,
credential guessing (PBKDF2 cost + lockout), session token theft
from storage (hashes only), privilege confusion between local
roles/scopes, stale-session sensitive actions (step-up + MFA).
Does not protect against: an attacker with the unlocked browser
profile/devtools, malware on the device, or physical device
compromise. Account recovery is via single-use recovery codes or
an administrator reset (which revokes sessions); there is no
email/SMS recovery because there is no backend.
