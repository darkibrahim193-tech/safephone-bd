# TLS Security

Offline analysis of supplied PEM chains with the existing bounded
X.509 DER parser (`web/src/cert.ts`): expiry/expiring-soon, not-yet
valid, hostname vs SAN including single-label wildcard rules, weak
RSA/EC keys, MD5/SHA1 signatures, self-signed leaf, missing SAN,
validity over 398 days, CA:TRUE leaf, and supplied-chain linkage
(missing/broken intermediate). This is **not** trust validation:
chain-of-trust, Certificate Transparency and revocation (CRL/OCSP)
are explicitly not checked offline. TLS config assessment flags
SSLv2/3, TLS 1.0/1.1, weak cipher tokens, disabled certificate
verification (critical), missing TLS 1.2/1.3 and missing HSTS.
Certificate verification is never disabled anywhere in SafePhone BD.
Pinning guidance (own services only, SPKI pins, backup pin, rotation,
fail-closed) is provided as a checklist; no pinning is claimed active.
