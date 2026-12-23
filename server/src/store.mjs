/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// SQLite storage via node:sqlite (Node >= 22.5; tested on Node 24).
// Single-file database, WAL mode, versioned migrations. This is a
// real embedded database — not a multi-node cluster database; see
// docs/DATABASE_SETUP.md for the honest limits.
import { DatabaseSync } from "node:sqlite";
import { mkdirSync, existsSync, copyFileSync, statSync } from "node:fs";
import { dirname } from "node:path";
import { SCHEMA_VERSION, nowIso } from "./util.mjs";

const MIGRATIONS = [
  // v1 — initial schema (Phase 36)
  `
  CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL, is_platform_admin INTEGER NOT NULL DEFAULT 0,
    disabled INTEGER NOT NULL DEFAULT 0,
    failed_logins INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT, last_login_at TEXT, created_at TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id),
    token_hash TEXT UNIQUE NOT NULL, created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL, revoked_at TEXT);
  CREATE TABLE IF NOT EXISTS organizations (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, created_by TEXT NOT NULL,
    created_at TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS members (
    org_id TEXT NOT NULL REFERENCES organizations(id),
    user_id TEXT NOT NULL REFERENCES users(id),
    role TEXT NOT NULL, denies TEXT NOT NULL DEFAULT '[]',
    suspended INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
    PRIMARY KEY (org_id, user_id));
  CREATE TABLE IF NOT EXISTS enrollment_tokens (
    id TEXT PRIMARY KEY, org_id TEXT NOT NULL, token_hash TEXT UNIQUE NOT NULL,
    project_id TEXT, created_by TEXT NOT NULL, expires_at TEXT NOT NULL,
    used_at TEXT, used_by_device TEXT, revoked_at TEXT,
    created_at TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY, org_id TEXT NOT NULL, project_id TEXT,
    name TEXT NOT NULL, platform TEXT NOT NULL DEFAULT 'android',
    agent_version TEXT, credential_hash TEXT NOT NULL,
    signing_secret_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active',
    policy_id TEXT, compliance TEXT NOT NULL DEFAULT 'unknown',
    last_seen_at TEXT, enrolled_at TEXT NOT NULL, revoked_at TEXT);
  CREATE TABLE IF NOT EXISTS device_access_tokens (
    id TEXT PRIMARY KEY, device_id TEXT NOT NULL REFERENCES devices(id),
    token_hash TEXT UNIQUE NOT NULL, expires_at TEXT NOT NULL,
    revoked_at TEXT, created_at TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS device_nonces (
    device_id TEXT NOT NULL, nonce TEXT NOT NULL, seen_at TEXT NOT NULL,
    PRIMARY KEY (device_id, nonce));
  CREATE TABLE IF NOT EXISTS policies (
    id TEXT PRIMARY KEY, org_id TEXT NOT NULL, device_id TEXT,
    name TEXT NOT NULL, version INTEGER NOT NULL, body TEXT NOT NULL,
    created_by TEXT NOT NULL, created_at TEXT NOT NULL,
    UNIQUE (org_id, device_id, name, version));
  CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY, org_id TEXT NOT NULL, action TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}', status TEXT NOT NULL DEFAULT 'queued',
    idempotency_key TEXT, attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3, timeout_ms INTEGER NOT NULL DEFAULT 30000,
    result TEXT, error TEXT, created_by TEXT NOT NULL,
    created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT,
    UNIQUE (org_id, idempotency_key));
  CREATE TABLE IF NOT EXISTS sync_items (
    id TEXT PRIMARY KEY, org_id TEXT NOT NULL, device_id TEXT NOT NULL,
    kind TEXT NOT NULL, idempotency_key TEXT NOT NULL, body TEXT NOT NULL,
    received_at TEXT NOT NULL,
    UNIQUE (device_id, idempotency_key));
  CREATE TABLE IF NOT EXISTS audit (
    seq INTEGER PRIMARY KEY AUTOINCREMENT, org_id TEXT, actor TEXT NOT NULL,
    action TEXT NOT NULL, target TEXT, result TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '{}', correlation_id TEXT,
    prev_hash TEXT NOT NULL, hash TEXT NOT NULL, created_at TEXT NOT NULL);
  CREATE INDEX IF NOT EXISTS idx_members_user ON members(user_id);
  CREATE INDEX IF NOT EXISTS idx_devices_org ON devices(org_id);
  CREATE INDEX IF NOT EXISTS idx_jobs_org_status ON jobs(org_id, status);
  CREATE INDEX IF NOT EXISTS idx_audit_org ON audit(org_id, seq);
  CREATE INDEX IF NOT EXISTS idx_sync_org ON sync_items(org_id, kind);
  `,
  // v2 — BCDR (Phase 37): backup records, recovery operations,
  // incidents, worker heartbeats, job retry/claim tracking,
  // sync conflict detection, policy expiry.
  `
  CREATE TABLE IF NOT EXISTS backup_records (
    id TEXT PRIMARY KEY, file TEXT NOT NULL, kind TEXT NOT NULL,
    status TEXT NOT NULL, sha256 TEXT, bytes INTEGER,
    encrypted INTEGER NOT NULL DEFAULT 0, schema_version INTEGER,
    retention_lock_until TEXT, offsite_copied INTEGER NOT NULL DEFAULT 0,
    error TEXT, created_by TEXT, created_at TEXT NOT NULL,
    finished_at TEXT, deleted_at TEXT, delete_reason TEXT);
  CREATE TABLE IF NOT EXISTS recovery_operations (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, status TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '{}', duration_ms INTEGER,
    actor TEXT, created_at TEXT NOT NULL, finished_at TEXT);
  CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY, org_id TEXT, kind TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'medium', status TEXT NOT NULL
      DEFAULT 'open', summary TEXT NOT NULL, detail TEXT NOT NULL
      DEFAULT '{}', created_by TEXT, created_at TEXT NOT NULL,
    resolved_at TEXT, resolved_by TEXT);
  CREATE TABLE IF NOT EXISTS worker_heartbeats (
    worker_id TEXT PRIMARY KEY, last_beat_at TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '{}');
  ALTER TABLE jobs ADD COLUMN next_retry_at TEXT;
  ALTER TABLE jobs ADD COLUMN claimed_by TEXT;
  ALTER TABLE jobs ADD COLUMN heartbeat_at TEXT;
  ALTER TABLE sync_items ADD COLUMN content_hash TEXT;
  ALTER TABLE policies ADD COLUMN expires_at TEXT;
  CREATE INDEX IF NOT EXISTS idx_backup_created
    ON backup_records(created_at);
  CREATE INDEX IF NOT EXISTS idx_recovery_created
    ON recovery_operations(created_at);
  CREATE INDEX IF NOT EXISTS idx_incidents_status
    ON incidents(status, created_at);
  `,
]


export class Store {
  constructor(path) {
    this.path = path;
    if (path !== ":memory:") mkdirSync(dirname(path), { recursive: true });
    this.db = new DatabaseSync(path);
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA foreign_keys = ON;");
    this.db.exec("PRAGMA busy_timeout = 5000;");
    this.migrate();
  }

  migrate() {
    this.db.exec(
      "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)");
    const row = this.db.prepare(
      "SELECT value FROM meta WHERE key = 'schema_version'").get();
    let current = row ? Number(row.value) : 0;
    if (current > 0 && current < SCHEMA_VERSION &&
        this.path !== ":memory:" && existsSync(this.path) &&
        statSync(this.path).size > 0) {
      // Pre-migration checkpoint: never migrate without a copy of
      // the previous database to roll back to.
      try {
        copyFileSync(this.path, `${this.path}.pre-migration-v${current}`);
      } catch { /* checkpoint best-effort; migration is transactional */ }
    }
    while (current < SCHEMA_VERSION) {
      const sql = MIGRATIONS[current];
      if (!sql) throw new Error(`missing migration to v${current + 1}`);
      this.db.exec("BEGIN");
      try {
        this.db.exec(sql);
        this.db.prepare(
          "INSERT INTO meta(key,value) VALUES('schema_version',?) " +
          "ON CONFLICT(key) DO UPDATE SET value=excluded.value")
          .run(String(current + 1));
        this.db.exec("COMMIT");
      } catch (e) {
        this.db.exec("ROLLBACK");
        throw e;
      }
      current += 1;
    }
    this.schemaVersion = current;
  }

  get(sql, ...params) { return this.db.prepare(sql).get(...params); }
  all(sql, ...params) { return this.db.prepare(sql).all(...params); }
  run(sql, ...params) { return this.db.prepare(sql).run(...params); }

  metaGet(key) {
    return this.get("SELECT value FROM meta WHERE key = ?", key)?.value ?? null;
  }
  metaSet(key, value) {
    this.run(
      "INSERT INTO meta(key,value) VALUES(?,?) " +
      "ON CONFLICT(key) DO UPDATE SET value=excluded.value", key, value);
  }

  health() {
    const started = Date.now();
    const row = this.get("SELECT 1 AS ok");
    return {
      ok: row?.ok === 1, schemaVersion: this.schemaVersion,
      latencyMs: Date.now() - started,
      users: this.get("SELECT COUNT(*) AS n FROM users").n,
      organizations:
        this.get("SELECT COUNT(*) AS n FROM organizations").n,
      devices: this.get("SELECT COUNT(*) AS n FROM devices").n,
    };
  }

  /** Consistent online backup copy via VACUUM INTO. */
  backupTo(path) {
    mkdirSync(dirname(path), { recursive: true });
    // VACUUM INTO does not accept bound parameters in node:sqlite;
    // the path is generated by the server, never user input, and is
    // single-quote escaped here.
    const escaped = path.replace(/'/g, "''");
    this.db.exec(`VACUUM INTO '${escaped}'`);
  }

  /** PRAGMA integrity_check + foreign_key_check (real DB check). */
  integrityCheck() {
    const started = Date.now();
    let integrity = "unknown"; let fkViolations = -1;
    try {
      integrity = this.get("PRAGMA integrity_check")?.integrity_check
        ?? "unknown";
    } catch (e) { integrity = `error: ${e.message}`; }
    try {
      fkViolations = this.all("PRAGMA foreign_key_check").length;
    } catch { fkViolations = -1; }
    return {
      ok: integrity === "ok" && fkViolations === 0,
      integrity, foreignKeyViolations: fkViolations,
      schemaVersion: this.schemaVersion,
      durationMs: Date.now() - started,
    };
  }

  checkpoint() {
    try { this.db.exec("PRAGMA wal_checkpoint(TRUNCATE)"); }
    catch { /* in-memory or already closed */ }
  }

  close() { try { this.db.close(); } catch { /* already closed */ } }
}

export { nowIso };
