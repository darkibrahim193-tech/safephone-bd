# Manifest Specification

```json
{
  "id": "com.example.my-plugin",
  "name": "My Plugin",
  "description": "What it checks.",
  "author": "Your Name",
  "version": "1.0.0",
  "category": "security-scanner",
  "platforms": ["web", "pwa"],
  "minSafePhoneVersion": "1.0.0",
  "sdkVersion": "1.0.0",
  "permissions": ["read-input-text", "report-findings"],
  "dependencies": [{ "id": "com.example.base", "minVersion": "1.0.0" }],
  "entry": "plugin.js",
  "integrity": "sha256:<hex sha256 of the code bundle>",
  "license": "MIT",
  "homepage": "https://example.com",
  "signature": "<base64 Ed25519 signature, optional>",
  "publicKey": "<base64 raw 32-byte Ed25519 public key, optional>"
}
```

Rules enforced by host and CLI: reverse-domain id, semver version,
known category, at least one of `web`/`pwa` for this host,
`minSafePhoneVersion` not newer than the host, SDK major version
must match, permissions from the fixed set only,
`report-findings` required, entry without path traversal,
integrity format exact, manifest max 16 KiB, code max 512 KiB.

A package file is `{ "manifest": {...}, "code": "..." }`. The
integrity hash must match the code or the package is rejected.
The optional signature covers the canonical payload
`id@version\nintegrity`.
