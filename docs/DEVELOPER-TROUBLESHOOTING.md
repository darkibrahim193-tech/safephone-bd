# Developer Troubleshooting (Phase 33)

- **"engines not built"** — run `node web/build.mjs` from the
  project root (Node.js >= 22.13 required).
- **Exit code 1** — quality gate failed (findings at/above
  `--fail-on`) or validation failed. Read the gate reason line.
- **Exit code 2** — usage error; run with `help`.
- **Exit code 3** — runtime error (missing path, invalid JSON,
  invalid config/rules file). The message names the cause.
- **No findings on a file** — check classification with
  `status <path>`; unknown/config files only run custom rules.
  Source analysis uses own-parser AST engines for all 16 languages (Phase 42-55; see docs/LANGUAGE-SUPPORT-MATRIX.md):
  absence of findings is not proof of safety.
- **Dependency findings missing** — the built-in vulnerability
  DB is intentionally empty; import intel data in the Web/PWA
  Threat Intelligence tool. Unpinned/license findings still run.
- **Slow large project** — scans cap at 500 files / 512 KiB per
  file in the workspace; use `exclude` in config for fixtures.
- **LSP no diagnostics** — confirm the editor sends full-sync
  didOpen/didChange and the file name has a known extension.

## Self-hosted server (Phase 36)

- **Bootstrap says disabled** — set `SAFEPHONE_BOOTSTRAP_TOKEN`
  before first start; it only works while no users exist.
- **`node:sqlite` not found** — Node is too old; use Node >= 22.5
  (tested on 24).
- **Device heartbeat 401** — check clock skew (5-minute window),
  nonce reuse, and that the signature key is
  `sha256hex(signingSecret)` (see FLEET_MANAGEMENT.md).
- **Backup verify needs key** — the backup is encrypted; set the
  same `SAFEPHONE_BACKUP_KEY` used when it was created.
- **Fleet web tool refuses the URL** — remote servers must be
  https; plain http is only allowed for localhost.
