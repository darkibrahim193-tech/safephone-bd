# Cloud IAM Audit (Phase 29)

IAM policy JSON analysis: Action * on Resource *, full-service
wildcards, public principals, cross-account principals (POTENTIAL —
verify intent), AssumeRole without ExternalId, iam:PassRole on *,
Allow-with-NotAction, sensitive actions without an MFA condition in
the supplied policy (POTENTIAL — another policy may add one), and
long-lived access-key indicators in exports.

MFA is never claimed enabled or disabled unless the supplied
configuration evidences it. No credentials are requested, stored or
used; there is no live IAM access.
