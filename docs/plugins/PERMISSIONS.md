# Permission Guide

Least privilege is enforced by the host, not by trust.

| permission | grants |
|---|---|
| `read-input-text` | the pasted input text |
| `read-input-file` | the supplied file name + bytes |
| `report-findings` | return findings (required) |
| `storage-own` | key/value storage namespaced to your plugin id |
| `log` | write lines to the plugin security-event log |

There is deliberately **no** network permission, no access to
other plugins' data, no access to app data (cases, intel datasets,
history), and no DOM. Requesting an unknown permission makes the
manifest invalid. Updates that add permissions are blocked until
the user reviews and confirms them again.
