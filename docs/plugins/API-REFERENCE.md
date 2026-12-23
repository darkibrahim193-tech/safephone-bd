# API Reference

## Plugin entry point

```js
async function run(input, host) -> { findings, details? } | findings[]
```

### input

| field | permission | meaning |
|---|---|---|
| `text` | `read-input-text` | pasted text (max 1 MiB) |
| `fileName`, `fileBase64` | `read-input-file` | supplied file (max 8 MiB) |
| `config` | — | string map from the UI (max 32 keys) |

Fields without their permission are stripped by the host before
your code runs.

### host

| method | permission | meaning |
|---|---|---|
| `host.log(message)` | `log` | security-event log line (redacted, capped) |
| `host.progress(percent, note)` | — | progress event |
| `host.storageGet(key)` | `storage-own` | your plugin's own storage |
| `host.storageSet(key, value)` | `storage-own` | value max 16 KiB |

Without `storage-own`, storage calls resolve to `null` / no-op.

### findings

Each finding: `id` (`EX-001` style), `category`, `severity`
(INFO/LOW/MEDIUM/HIGH/CRITICAL), `confidence` (0–100), `evidence`,
`explanation` and `remediation` (string, or `{bn, en}`). Max 200
findings; invalid ones are dropped and counted. Evidence is
secret-redacted by the host. `scannerId` and `engineVersion` are
set by the host from your manifest — you cannot spoof them.

## Host API (TypeScript)

`validateManifest`, `validatePackage`, `verifyPackageSignature`,
`gatePluginInput`, `validatePluginOutput`, `runPluginPackage`
(returns `{promise, cancel}`), `runFirstPartyPlugin`,
`PluginStore` (install/update/rollback/enable/remove/checkUpdates),
`FIRST_PARTY_PLUGINS`, `firstPartyCatalog`. See
`web/src/plugins.ts` for exact types.
