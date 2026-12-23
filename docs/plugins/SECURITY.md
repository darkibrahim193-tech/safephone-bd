# Security Guidelines

## Isolation model (exact boundary)

Third-party code never runs in the main app context. It runs in a
dedicated Web Worker created from a Blob:

- The worker bootstrap removes `fetch`, `XMLHttpRequest`,
  `WebSocket`, `EventSource`, `importScripts`, nested `Worker`,
  `caches` and `indexedDB` (non-writable, non-configurable) before
  plugin statements execute.
- The page CSP (`worker-src 'self' blob:`, restricted
  `connect-src`) is a second layer.
- The host sends only permission-gated input, caps input/output
  sizes and finding count, validates every finding against the
  shared schema, redacts secrets from evidence/logs, and kills the
  worker on timeout (default 10 s, max 60 s) or user cancel.
- Install/update require explicit permission review; unsigned
  packages are labelled, invalid signatures are rejected, and
  permission-expanding updates need fresh confirmation. Rollback
  keeps the previous verified version.
- Security events (install/enable/disable/update/rollback/remove/
  rejections) are logged.

## Honest limits

This is browser Worker isolation, **not** an OS-level sandbox. A
plugin can burn CPU until the timeout terminates it; memory use
cannot be hard-capped from the host. A plugin sees exactly the
input the user gives it — do not paste secrets into plugins you do
not trust. Signature verification proves the package matches the
signing key; it does not prove the author is trustworthy.

## Author rules

Never exfiltrate input, never phone home (you cannot), keep
evidence free of secret values, label indicators as indicators —
never claim a package/file is malicious on weak evidence.
