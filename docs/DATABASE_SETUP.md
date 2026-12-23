# Database Setup (Phase 36)

Storage is SQLite via Node's built-in `node:sqlite`
(Node >= 22.5, tested on Node 24): one file, WAL mode, foreign
keys on, versioned migrations (`server/src/store.mjs`,
schema v1). There is no separate database server to install and
no database port to expose.

Honest limits: SQLite is single-writer. That fits Profile B and
small Profile C installs; it is not a clustered database.
Multi-node Profile D would need a different store and is not
supported.

- File permissions: keep the DB and backups readable only by the
  service user (`chmod 600`); the backup command writes `0600`
  encrypted files and manifests alongside.
- Migrations run automatically at startup inside a transaction;
  a failed migration rolls back. Back up before upgrading.
- Passwords are PBKDF2-HMAC-SHA256 hashes; session, enrollment
  and device tokens are stored only as SHA-256 hashes.
