# SafePhone BD CLI Reference (Phase 33)

Local developer command line reusing the exact engines of the
Web/PWA (`web/dist/*.js`). No detection logic is duplicated, no
project code is executed, no shell is constructed, and the CLI
never makes network requests.

## Requirements

- Node.js >= 22.13
- Build engines once: `node web/build.mjs`

Run: `node tools/safephone-cli/safephone.mjs <command> [options]`

## Commands

| Command | Operation |
|---|---|
| `version` | Tool/SDK/Node versions |
| `doctor` | Runtime, engines, languages, actions, plugins health |
| `status [path]` | File count by kind + effective config |
| `scan file <path>` | Scan one file with the matching engine |
| `scan project <path>` | Scan a directory (skips node_modules/.git/dist/…) |
| `scan dependencies <path>` | Manifest/lockfile supply-chain audit |
| `scan api <path>` | OpenAPI/Swagger spec audit (local file) |
| `scan network <path>` | DNS/TLS/network config audit (local file) |
| `scan container <path>` | Dockerfile/Compose audit |
| `scan kubernetes <path>` | Kubernetes manifest audit |
| `scan cloud <path>` | Cloud/IaC config audit |
| `analyze <path>` | Auto-detect file vs project |
| `findings <path>` | Findings only |
| `report <path>` | Write report file (`--format`, `--out`) |
| `workflow list` / `workflow run <file.json>` | Phase 30 automation |
| `plugin list` / `plugin run <id> --input f.json` | First-party plugins |
| `rules list/init/validate/test/package` | Declarative rule SDK |
| `config show` / `config validate <file>` | Configuration |
| `test` | Self-test on synthetic fixtures |

Options: `--format human|json|csv|sarif|html|markdown`, `--out`,
`--config`, `--rules`, `--fail-on SEVERITY`, `--allow <origin>`
(recorded in config checks only; CLI makes no requests),
`--quiet`.

## Exit codes

0 success/gate passed · 1 quality gate or validation failed ·
2 usage error · 3 runtime error · 130 cancelled (Ctrl+C).

## Configuration

`safephone.config.json`: `{ "failOn": "HIGH", "maxFindings": 5000,
"exclude": ["fixtures"], "rulesFile": "rules.json",
"allowlist": [] }`. `--fail-on` overrides `failOn`.

Active network testing is intentionally not exposed in the CLI;
it stays in the Phase 32 lab behind allowlist + authorization.
