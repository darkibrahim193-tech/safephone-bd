# Plugin Architecture

## Layers

1. **SDK contract** (`web/src/plugins.ts`): manifest types,
   validation, permission gate, output validation, registry.
2. **First-party plugins**: built into the app bundle, reusing the
   verified engines (headers, hash, JWT, source secrets, supply
   chain). They pass through the same permission gate and output
   validation as third-party plugins, but run in-process because
   they are part of the app itself.
3. **Third-party runtime**: plugin code runs only inside a
   dedicated Web Worker created from a Blob, speaking a strict
   message protocol (`run` / `progress` / `log` / `storage-*` /
   `result` / `error`). The host enforces timeout with worker
   termination, size caps, schema validation and redaction.
4. **Registry** (`PluginStore`): installed records, enable/disable,
   update with permission-expansion review, rollback to the
   previous version, append-only security event log. Persisted in
   `localStorage`; tampered stored packages are dropped on load.
5. **CLI** (`tools/plugin-cli/`): init/validate/test/build/package/
   keygen/sign/inspect.

## Categories

security-scanner, source-analyzer, network-analyzer, web-security,
file-analysis, apk-analysis, threat-intelligence,
developer-utility, rule-pack, report-export.

## Platforms

Web/PWA plugins run today. Android, Windows, Linux and macOS are
declared in the manifest for compatibility checking but their
runtimes are roadmap items: Android needs an isolated process /
dynamic-code policy decision, desktop needs a native isolation
adapter. Native Android plugins never run inside a browser.
Rust plugins are planned as WebAssembly components behind the same
message protocol; that path is designed, not yet built.
