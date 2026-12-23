# Environment Configuration (Phase 36, BCDR additions Phase 37)

All server configuration is environment variables. No secrets in
code, images, APKs or frontend JavaScript.

| Variable | Default | Meaning |
|---|---|---|
| `SAFEPHONE_HOST` | `127.0.0.1` | Bind address (keep localhost behind a proxy) |
| `SAFEPHONE_PORT` | `8787` | API port |
| `SAFEPHONE_DB_PATH` | `./data/safephone.db` | SQLite database file |
| `SAFEPHONE_BACKUP_DIR` | `./data/backups` | Backup directory |
| `SAFEPHONE_BOOTSTRAP_TOKEN` | unset (bootstrap disabled) | One-time first-admin token; remove after bootstrap |
| `SAFEPHONE_BACKUP_KEY` | unset (plain backups) | 32-byte key, 64 hex chars or base64, for AES-256-GCM backup encryption |
| `SAFEPHONE_UPDATE_PUBLIC_KEY_PEM` | unset | Ed25519 public key for signed update verification |
| `SAFEPHONE_TLS_CERT` / `SAFEPHONE_TLS_KEY` | unset | Direct TLS if not using a reverse proxy |
| `SAFEPHONE_SESSION_TTL_MS` | 12 h | User session lifetime |
| `SAFEPHONE_DEVICE_TOKEN_TTL_MS` | 15 min | Device access-token lifetime |
| `SAFEPHONE_MAX_BODY_BYTES` | 1 MiB | Request body cap |
| `SAFEPHONE_RATE_LIMIT_PER_MIN` | 300 | Per-IP request cap |
| `SAFEPHONE_PBKDF2_ITERATIONS` | 310000 | Password hashing cost |
| `SAFEPHONE_WORKER` | on | `off` disables the in-process job worker |
| `SAFEPHONE_BACKUP_INTERVAL_MS` | `0` (off) | Scheduled backup interval; runs only while server runs |
| `SAFEPHONE_BACKUP_KEEP_COUNT` | `7` | Retention: backups kept before age pruning |
| `SAFEPHONE_BACKUP_MAX_AGE_DAYS` | `30` | Retention: prune only older than this AND beyond keep-count |
| `SAFEPHONE_BACKUP_RETENTION_LOCK_DAYS` | `7` | Application-level retention lock per new backup (not object-lock) |
| `SAFEPHONE_BACKUP_OFFSITE_DIR` | unset | Local directory receiving a hash-verified copy of each backup |
| `SAFEPHONE_BACKUP_DELETE_TOKEN` | unset (deletion disabled) | Separate credential required, with a reason, to delete a backup |
| `SAFEPHONE_WORKER_STALE_MS` | `120000` | Running job with older heartbeat is recovered |
