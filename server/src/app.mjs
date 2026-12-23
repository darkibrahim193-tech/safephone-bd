/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// SafePhone BD self-hosted server (Phase 36).
// Zero-dependency Node.js HTTP API. Server-side tenant resolution
// and RBAC enforcement reusing the Phase 35 permission matrix
// (web/src/enterprise.ts) — this is the backend Phase 35 lacked.
// TLS is terminated at the reverse proxy by default; direct TLS is
// supported via SAFEPHONE_TLS_CERT / SAFEPHONE_TLS_KEY.
import { createServer as createHttpServer } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import {
  existsSync, mkdirSync, readFileSync, readdirSync, statSync,
  writeFileSync, rmSync, copyFileSync, renameSync,
} from "node:fs";
import { join, basename } from "node:path";
import { cpus, freemem, totalmem, loadavg, uptime as osUptime } from "node:os";
import { randomUUID, randomBytes } from "node:crypto";
import {
  ENT_ROLES, ENT_ROLE_PERMISSIONS, ENT_ROLE_RANK, validatePolicy,
  defaultPolicy,
} from "../../web/src/enterprise.ts";
import { verifyUpdateManifest } from "../../tools/release/release-lib.mjs";
import { Store } from "./store.mjs";
import {
  CircuitBreaker, retentionCandidates, verifyDatabaseFile, retryDelayMs,
} from "./bcdr.mjs";
import {
  RISK_REGISTER, SERVICE_CATALOG, RECOVERY_OBJECTIVES, summarizeDr,
} from "../../web/src/dr.ts";
import {
  SERVER_VERSION, HttpError, badRequest, unauthorized, forbidden,
  notFound, conflict, tooMany, nowIso, newId, sha256hex, randomToken,
  hashPassword, verifyPassword, safeEqualHex, hmacHex, redact,
  requireString, optionalString, encryptBackup, decryptBackup,
  backupKeyFromEnv,
} from "./util.mjs";

export const JOB_ACTIONS = [
  "report.generate", "policy.compliance-check", "device.stale-check",
];

const SECURITY_HEADERS = {
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
  "content-security-policy": "default-src 'none'",
};

export function loadConfig(env = process.env) {
  return {
    host: env.SAFEPHONE_HOST || "127.0.0.1",
    port: Number(env.SAFEPHONE_PORT || 8787),
    dbPath: env.SAFEPHONE_DB_PATH || "./data/safephone.db",
    backupDir: env.SAFEPHONE_BACKUP_DIR || "./data/backups",
    bootstrapToken: env.SAFEPHONE_BOOTSTRAP_TOKEN || null,
    backupKey: backupKeyFromEnv(env.SAFEPHONE_BACKUP_KEY),
    tlsCert: env.SAFEPHONE_TLS_CERT || null,
    tlsKey: env.SAFEPHONE_TLS_KEY || null,
    sessionTtlMs: Number(env.SAFEPHONE_SESSION_TTL_MS || 12 * 3600e3),
    deviceTokenTtlMs: Number(env.SAFEPHONE_DEVICE_TOKEN_TTL_MS || 15 * 60e3),
    maxBodyBytes: Number(env.SAFEPHONE_MAX_BODY_BYTES || 1024 * 1024),
    rateLimitPerMin: Number(env.SAFEPHONE_RATE_LIMIT_PER_MIN || 300),
    loginLockoutThreshold: 5,
    loginLockoutMs: 15 * 60e3,
    pbkdf2Iterations: Number(env.SAFEPHONE_PBKDF2_ITERATIONS || 310000),
    workerEnabled: env.SAFEPHONE_WORKER !== "off",
    // BCDR (Phase 37). Scheduler runs only while the server runs.
    backupIntervalMs: Number(env.SAFEPHONE_BACKUP_INTERVAL_MS || 0),
    backupKeepCount: Number(env.SAFEPHONE_BACKUP_KEEP_COUNT || 7),
    backupMaxAgeDays: Number(env.SAFEPHONE_BACKUP_MAX_AGE_DAYS || 30),
    backupRetentionLockDays:
      Number(env.SAFEPHONE_BACKUP_RETENTION_LOCK_DAYS || 7),
    backupOffsiteDir: env.SAFEPHONE_BACKUP_OFFSITE_DIR || null,
    backupDeleteToken: env.SAFEPHONE_BACKUP_DELETE_TOKEN || null,
    workerStaleMs: Number(env.SAFEPHONE_WORKER_STALE_MS || 120000),
    updatePublicKeyPem: env.SAFEPHONE_UPDATE_PUBLIC_KEY_PEM || null,
  };
}

export class SafePhoneServer {
  constructor(config) {
    this.config = config;
    this.store = new Store(config.dbPath);
    this.startedAt = Date.now();
    this.metrics = { requests: 0, errors: 0, latencyTotalMs: 0 };
    this.rateBuckets = new Map();
    this.workerTimer = null;
    this.backupTimer = null;
    this.workerId = newId("wrk");
    this.offsiteBreaker = new CircuitBreaker(
      { failureThreshold: 3, cooldownMs: 60000 });
    this.shuttingDown = false;
    mkdirSync(config.backupDir, { recursive: true });
  }

  // ---------- audit (hash-chained, tamper-evident) ----------
  audit(orgId, actor, action, target, result, detail = {}, correlationId = null) {
    const prev = this.store.get(
      "SELECT hash FROM audit ORDER BY seq DESC LIMIT 1");
    const prevHash = prev?.hash || "genesis";
    const entry = {
      org_id: orgId, actor, action, target, result,
      detail: JSON.stringify(redact(detail)),
      correlation_id: correlationId, created_at: nowIso(),
    };
    const hash = sha256hex(prevHash + JSON.stringify(entry));
    this.store.run(
      `INSERT INTO audit(org_id,actor,action,target,result,detail,
       correlation_id,prev_hash,hash,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
      entry.org_id, entry.actor, entry.action, entry.target, entry.result,
      entry.detail, entry.correlation_id, prevHash, hash, entry.created_at);
    return hash;
  }

  verifyAuditChain(orgId = null) {
    const rows = this.store.all("SELECT * FROM audit ORDER BY seq ASC");
    let prev = "genesis";
    for (const r of rows) {
      if (r.prev_hash !== prev) return { ok: false, atSeq: r.seq };
      const entry = {
        org_id: r.org_id, actor: r.actor, action: r.action,
        target: r.target, result: r.result, detail: r.detail,
        correlation_id: r.correlation_id, created_at: r.created_at,
      };
      if (sha256hex(prev + JSON.stringify(entry)) !== r.hash) {
        return { ok: false, atSeq: r.seq };
      }
      prev = r.hash;
    }
    return { ok: true, entries: rows.length, orgId };
  }

  // ---------- auth ----------
  createUser(username, password, isPlatformAdmin = false) {
    if (password.length < 10) {
      throw badRequest("password must be at least 10 characters");
    }
    const id = newId("usr");
    try {
      this.store.run(
        `INSERT INTO users(id,username,password_hash,is_platform_admin,created_at)
         VALUES(?,?,?,?,?)`,
        id, username,
        hashPassword(password, this.config.pbkdf2Iterations),
        isPlatformAdmin ? 1 : 0, nowIso());
    } catch { throw conflict("username already exists"); }
    return { id, username, isPlatformAdmin };
  }

  login(username, password) {
    const user = this.store.get(
      "SELECT * FROM users WHERE username = ?", username);
    // Same error for unknown user / wrong password / disabled.
    if (!user || user.disabled) throw unauthorized("invalid credentials");
    if (user.locked_until && user.locked_until > nowIso()) {
      throw tooMany("account temporarily locked after failed logins");
    }
    if (!verifyPassword(password, user.password_hash)) {
      const fails = user.failed_logins + 1;
      const lock = fails >= this.config.loginLockoutThreshold
        ? new Date(Date.now() + this.config.loginLockoutMs).toISOString()
        : null;
      this.store.run(
        "UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?",
        fails, lock, user.id);
      this.audit(null, username, "auth.login", user.id, "denied",
        { reason: "bad password" });
      throw unauthorized("invalid credentials");
    }
    this.store.run(
      `UPDATE users SET failed_logins = 0, locked_until = NULL,
       last_login_at = ? WHERE id = ?`, nowIso(), user.id);
    const token = randomToken();
    const expires = new Date(
      Date.now() + this.config.sessionTtlMs).toISOString();
    this.store.run(
      `INSERT INTO sessions(id,user_id,token_hash,created_at,expires_at)
       VALUES(?,?,?,?,?)`,
      newId("ses"), user.id, sha256hex(token), nowIso(), expires);
    this.audit(null, username, "auth.login", user.id, "ok");
    return { token, expiresAt: expires, user: publicUser(user) };
  }

  authenticate(req) {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : null;
    if (!token) throw unauthorized();
    const row = this.store.get(
      `SELECT s.*, u.username, u.is_platform_admin, u.disabled
       FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ?`, sha256hex(token));
    if (!row || row.revoked_at || row.expires_at <= nowIso() ||
        row.disabled) {
      throw unauthorized("session invalid or expired");
    }
    return {
      id: row.user_id, username: row.username,
      isPlatformAdmin: !!row.is_platform_admin, sessionId: row.id,
    };
  }

  // ---------- tenancy / RBAC (server-side) ----------
  membership(user, orgId) {
    const org = this.store.get(
      "SELECT * FROM organizations WHERE id = ?", orgId);
    if (!org) throw notFound();
    if (user.isPlatformAdmin) {
      return { org, role: "platform-administrator", denies: [] };
    }
    const m = this.store.get(
      "SELECT * FROM members WHERE org_id = ? AND user_id = ?",
      orgId, user.id);
    // Non-member: indistinguishable from non-existent org (IDOR-safe).
    if (!m || m.suspended) throw notFound();
    return { org, role: m.role, denies: JSON.parse(m.denies || "[]") };
  }

  requirePermission(user, orgId, permission) {
    const ctx = this.membership(user, orgId);
    const granted = (ENT_ROLE_PERMISSIONS[ctx.role] || [])
      .includes(permission);
    if (!granted || ctx.denies.includes(permission)) {
      throw forbidden(`permission ${permission} required`);
    }
    return ctx;
  }

  // ---------- devices ----------
  deviceFromToken(req) {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : null;
    if (!token) throw unauthorized("device token required");
    const row = this.store.get(
      `SELECT t.*, d.org_id, d.status AS device_status, d.name
       FROM device_access_tokens t JOIN devices d ON d.id = t.device_id
       WHERE t.token_hash = ?`, sha256hex(token));
    if (!row || row.revoked_at || row.expires_at <= nowIso() ||
        row.device_status !== "active") {
      throw unauthorized("device token invalid, expired or revoked");
    }
    return { deviceId: row.device_id, orgId: row.org_id, name: row.name };
  }

  /** HMAC request signing + nonce replay protection for device calls. */
  verifyDeviceSignature(req, rawBody, deviceId) {
    const ts = req.headers["x-sp-timestamp"];
    const nonce = req.headers["x-sp-nonce"];
    const sig = req.headers["x-sp-signature"];
    if (!ts || !nonce || !sig) {
      throw unauthorized("signed device request headers required");
    }
    const skew = Math.abs(Date.now() - Number(ts));
    if (!Number.isFinite(skew) || skew > 5 * 60e3) {
      throw unauthorized("device timestamp outside accepted window");
    }
    const device = this.store.get(
      "SELECT signing_secret_hash FROM devices WHERE id = ?", deviceId);
    if (!device) throw unauthorized();
    // The server stores only a hash of the signing secret; the HMAC
    // key is that hash, which the device derives identically from
    // its secret (sha256 hex). See docs/FLEET_MANAGEMENT.md.
    const message =
      `${req.method}\n${req.url}\n${ts}\n${nonce}\n${sha256hex(rawBody)}`;
    const expected = hmacHex(device.signing_secret_hash, message);
    if (!safeEqualHex(expected, sig)) {
      throw unauthorized("device signature invalid");
    }
    try {
      this.store.run(
        "INSERT INTO device_nonces(device_id,nonce,seen_at) VALUES(?,?,?)",
        deviceId, String(nonce), nowIso());
    } catch { throw unauthorized("device nonce replay rejected"); }
  }

  // ---------- jobs ----------
  enqueueJob(orgId, actor, action, payload, idempotencyKey, timeoutMs) {
    if (!JOB_ACTIONS.includes(action)) {
      throw badRequest(
        `action not in allowlist: ${JOB_ACTIONS.join(", ")}`);
    }
    if (idempotencyKey) {
      const existing = this.store.get(
        "SELECT * FROM jobs WHERE org_id = ? AND idempotency_key = ?",
        orgId, idempotencyKey);
      if (existing) return { job: publicJob(existing), deduplicated: true };
    }
    const id = newId("job");
    this.store.run(
      `INSERT INTO jobs(id,org_id,action,payload,idempotency_key,
       timeout_ms,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)`,
      id, orgId, action, JSON.stringify(redact(payload || {})),
      idempotencyKey || null,
      Math.min(Math.max(timeoutMs || 30000, 100), 300000),
      actor, nowIso());
    return {
      job: publicJob(this.store.get("SELECT * FROM jobs WHERE id = ?", id)),
      deduplicated: false,
    };
  }

  runJob(job) {
    const deadline = Date.now() + job.timeout_ms;
    const payload = JSON.parse(job.payload || "{}");
    let result;
    if (job.action === "report.generate") {
      result = {
        devices: this.store.get(
          "SELECT COUNT(*) n FROM devices WHERE org_id = ?", job.org_id).n,
        syncItems: this.store.get(
          "SELECT COUNT(*) n FROM sync_items WHERE org_id = ?", job.org_id).n,
        generatedAt: nowIso(),
      };
    } else if (job.action === "policy.compliance-check") {
      const staleDays = Number(payload.staleDays || 7);
      const cutoff = new Date(
        Date.now() - staleDays * 86400e3).toISOString();
      const rows = this.store.all(
        "SELECT id,last_seen_at FROM devices WHERE org_id = ? AND status='active'",
        job.org_id);
      let compliant = 0;
      for (const d of rows) {
        const ok = d.last_seen_at && d.last_seen_at >= cutoff;
        this.store.run("UPDATE devices SET compliance = ? WHERE id = ?",
          ok ? "compliant" : "stale", d.id);
        if (ok) compliant += 1;
      }
      result = { checked: rows.length, compliant };
    } else if (job.action === "device.stale-check") {
      const cutoff = new Date(
        Date.now() - Number(payload.staleDays || 30) * 86400e3).toISOString();
      result = {
        stale: this.store.all(
          `SELECT id,name,last_seen_at FROM devices WHERE org_id = ?
           AND status='active' AND (last_seen_at IS NULL OR last_seen_at < ?)`,
          job.org_id, cutoff),
      };
    } else {
      throw new Error(`unimplemented action ${job.action}`);
    }
    if (Date.now() > deadline) throw new Error("job timeout exceeded");
    return result;
  }

  workerHeartbeat() {
    try {
      this.store.run(
        `INSERT INTO worker_heartbeats(worker_id,last_beat_at,detail)
         VALUES(?,?,?) ON CONFLICT(worker_id) DO UPDATE SET
         last_beat_at=excluded.last_beat_at`,
        this.workerId, nowIso(), "{}");
    } catch { /* pre-v2 store in some tests */ }
  }

  /** Recover jobs claimed by a dead worker: bounded re-queue. */
  recoverStaleJobs(staleMs = this.config.workerStaleMs) {
    const cutoff = new Date(Date.now() - staleMs).toISOString();
    const stale = this.store.all(
      `SELECT * FROM jobs WHERE status='running' AND
       (heartbeat_at IS NULL OR heartbeat_at < ?)`, cutoff);
    let recovered = 0; let failed = 0;
    for (const job of stale) {
      if (job.attempts < job.max_attempts) {
        this.store.run(
          `UPDATE jobs SET status='queued', claimed_by=NULL,
           next_retry_at=? WHERE id=?`,
          new Date(Date.now() + retryDelayMs(job.attempts)).toISOString(),
          job.id);
        recovered += 1;
      } else {
        this.store.run(
          `UPDATE jobs SET status='failed', finished_at=?,
           error='worker lost; retry limit reached' WHERE id=?`,
          nowIso(), job.id);
        failed += 1;
      }
    }
    if (stale.length) {
      this.recordRecovery("worker.recover-stale",
        failed && !recovered ? "failed" : "succeeded",
        { recovered, failed }, null, "system");
    }
    return { recovered, failed };
  }

  processJobsOnce(limit = 10) {
    this.workerHeartbeat();
    const queued = this.store.all(
      `SELECT * FROM jobs WHERE status = 'queued' AND
       (next_retry_at IS NULL OR next_retry_at <= ?)
       ORDER BY created_at ASC LIMIT ?`, nowIso(), limit);
    let processed = 0;
    for (const job of queued) {
      const claim = this.store.run(
        `UPDATE jobs SET status='running', started_at=?, attempts=attempts+1,
         claimed_by=?, heartbeat_at=?
         WHERE id = ? AND status='queued'`,
        nowIso(), this.workerId, nowIso(), job.id);
      if (!claim.changes) continue;
      processed += 1;
      try {
        const result = this.runJob(job);
        this.store.run(
          `UPDATE jobs SET status='succeeded', result=?, error=NULL,
           finished_at=? WHERE id=?`,
          JSON.stringify(result), nowIso(), job.id);
      } catch (e) {
        const fresh = this.store.get(
          "SELECT attempts,max_attempts FROM jobs WHERE id = ?", job.id);
        const retry = fresh.attempts < fresh.max_attempts;
        this.store.run(
          `UPDATE jobs SET status=?, error=?, finished_at=?,
           next_retry_at=? WHERE id=?`,
          retry ? "queued" : "failed", String(e.message || e),
          retry ? null : nowIso(),
          retry ? new Date(Date.now() +
            retryDelayMs(fresh.attempts)).toISOString() : null, job.id);
      }
    }
    return processed;
  }

  startWorker(intervalMs = 1000) {
    if (this.workerTimer) return;
    this.workerTimer = setInterval(() => {
      try {
        this.recoverStaleJobs();
        this.processJobsOnce();
      } catch { /* next tick retries */ }
    }, intervalMs);
    this.workerTimer.unref?.();
  }

  // ---------- backup & BCDR (Phase 36 + 37) ----------
  recordRecovery(kind, status, detail = {}, durationMs = null,
    actor = "system") {
    const id = newId("rec");
    try {
      this.store.run(
        `INSERT INTO recovery_operations(id,kind,status,detail,
         duration_ms,actor,created_at,finished_at)
         VALUES(?,?,?,?,?,?,?,?)`,
        id, kind, status, JSON.stringify(redact(detail)), durationMs,
        actor, nowIso(), nowIso());
    } catch { /* table exists from schema v2 */ }
    return id;
  }

  recordIncident(orgId, kind, severity, summary, actor, detail = {}) {
    const id = newId("inc");
    this.store.run(
      `INSERT INTO incidents(id,org_id,kind,severity,summary,detail,
       created_by,created_at) VALUES(?,?,?,?,?,?,?,?)`,
      id, orgId, kind, severity, summary,
      JSON.stringify(redact(detail)), actor, nowIso());
    this.audit(orgId, actor, "incident.open", id, "ok",
      { kind, severity });
    return id;
  }

  createBackup(actor, kind = "manual") {
    const started = Date.now();
    const stamp = nowIso().replace(/[:.]/g, "-") +
      `-${randomBytes(3).toString("hex")}`;
    const plainPath = join(this.config.backupDir, `backup-${stamp}.db`);
    const recordId = newId("bak");
    try {
      this.store.backupTo(plainPath);
      let file = plainPath;
      let encrypted = false;
      if (this.config.backupKey) {
        const blob = encryptBackup(
          readFileSync(plainPath), this.config.backupKey);
        file = `${plainPath}.enc`;
        writeFileSync(file, blob, { mode: 0o600 });
        rmSync(plainPath);
        encrypted = true;
      }
      const bytes = readFileSync(file);
      const lockDays = this.config.backupRetentionLockDays;
      const manifest = {
        file: basename(file), sha256: sha256hex(bytes),
        bytes: bytes.length, encrypted, createdAt: nowIso(),
        schemaVersion: this.store.schemaVersion, version: SERVER_VERSION,
        kind, backupType: "full", // no incremental/PITR: full snapshots
        retentionLockUntil: lockDays > 0
          ? new Date(Date.now() + lockDays * 86400e3).toISOString()
          : null,
        config: { // non-secret config snapshot for recovery
          host: this.config.host, port: this.config.port,
          backupKeepCount: this.config.backupKeepCount,
          backupMaxAgeDays: this.config.backupMaxAgeDays,
          schedulerEnabled: this.config.backupIntervalMs > 0,
          offsiteConfigured: !!this.config.backupOffsiteDir,
        },
      };
      writeFileSync(`${file}.json`, JSON.stringify(manifest, null, 2));
      // Offsite copy (local directory target; S3-compatible upload is
      // documented, not faked). Circuit breaker bounds failures.
      let offsiteCopied = false;
      if (this.config.backupOffsiteDir) {
        try {
          mkdirSync(this.config.backupOffsiteDir, { recursive: true });
          const dest = join(this.config.backupOffsiteDir, manifest.file);
          copyFileSync(file, dest);
          copyFileSync(`${file}.json`, `${dest}.json`);
          offsiteCopied = sha256hex(readFileSync(dest)) === manifest.sha256;
          if (!offsiteCopied) throw new Error("offsite copy hash mismatch");
          this.offsiteBreaker.failures = 0;
          this.offsiteBreaker.openedAt = null;
        } catch (e) {
          this.offsiteBreaker.failures += 1;
          if (this.offsiteBreaker.failures >= 3) {
            this.offsiteBreaker.openedAt = Date.now();
          }
          this.recordIncident(null, "backup.offsite-failed", "medium",
            `offsite backup copy failed: ${e.message}`, actor,
            { file: manifest.file });
        }
      }
      manifest.offsiteCopied = offsiteCopied;
      writeFileSync(`${file}.json`, JSON.stringify(manifest, null, 2));
      this.store.run(
        `INSERT INTO backup_records(id,file,kind,status,sha256,bytes,
         encrypted,schema_version,retention_lock_until,offsite_copied,
         created_by,created_at,finished_at)
         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
        recordId, manifest.file, kind, "succeeded", manifest.sha256,
        manifest.bytes, encrypted ? 1 : 0, manifest.schemaVersion,
        manifest.retentionLockUntil, offsiteCopied ? 1 : 0, actor,
        manifest.createdAt, nowIso());
      this.store.metaSet("last_backup_at", manifest.createdAt);
      this.store.metaSet("last_backup_file", manifest.file);
      this.audit(null, actor, "backup.create", manifest.file, "ok",
        { encrypted, bytes: manifest.bytes, kind, offsiteCopied });
      this.recordRecovery("backup.create", "succeeded",
        { file: manifest.file, kind, bytes: manifest.bytes,
          encrypted, offsiteCopied }, Date.now() - started, actor);
      return manifest;
    } catch (e) {
      try {
        this.store.run(
          `INSERT INTO backup_records(id,file,kind,status,error,
           created_by,created_at,finished_at) VALUES(?,?,?,?,?,?,?,?)`,
          recordId, basename(plainPath), kind, "failed",
          String(e.message || e), actor, nowIso(), nowIso());
      } catch { /* record best-effort */ }
      this.recordIncident(null, "backup.failed", "high",
        `backup failed: ${e.message}`, actor, { kind });
      this.recordRecovery("backup.create", "failed",
        { kind, error: String(e.message || e) },
        Date.now() - started, actor);
      throw e;
    }
  }

  /** Scheduled backups run only while the server process runs. */
  startBackupScheduler(checkMs = 60000) {
    if (this.backupTimer || !(this.config.backupIntervalMs > 0)) return;
    this.backupTimer = setInterval(() => {
      try { this.runDueBackup(); } catch { /* recorded as incident */ }
    }, checkMs);
    this.backupTimer.unref?.();
  }

  runDueBackup(nowMs = Date.now()) {
    if (!(this.config.backupIntervalMs > 0)) return { due: false };
    const last = this.store.metaGet("last_backup_at");
    const due = !last ||
      nowMs - Date.parse(last) >= this.config.backupIntervalMs;
    if (!due) return { due: false, lastBackupAt: last };
    const manifest = this.createBackup("scheduler", "scheduled");
    const pruned = this.enforceRetention("scheduler");
    return { due: true, manifest, pruned };
  }

  backupRecords() {
    return this.store.all(
      "SELECT * FROM backup_records ORDER BY created_at DESC")
      .map((r) => ({
        id: r.id, file: r.file, kind: r.kind, status: r.status,
        sha256: r.sha256, bytes: r.bytes, encrypted: !!r.encrypted,
        schemaVersion: r.schema_version,
        retentionLockUntil: r.retention_lock_until,
        offsiteCopied: !!r.offsite_copied, error: r.error,
        createdBy: r.created_by, createdAt: r.created_at,
        deletedAt: r.deleted_at, deleteReason: r.delete_reason,
      }));
  }

  /** Retention: never latest, never locked, count AND age gated. */
  enforceRetention(actor) {
    const candidates = retentionCandidates(this.backupRecords(), {
      keepCount: this.config.backupKeepCount,
      maxAgeDays: this.config.backupMaxAgeDays,
    });
    const deleted = [];
    for (const c of candidates) {
      this.deleteBackupFile(c.file, actor,
        "retention policy (count+age)", { retention: true });
      deleted.push(c.file);
    }
    return deleted;
  }

  deleteBackupFile(fileName, actor, reason, { retention = false } = {}) {
    const safe = basename(fileName);
    const record = this.store.get(
      "SELECT * FROM backup_records WHERE file=? AND deleted_at IS NULL",
      safe);
    const latest = this.store.get(
      `SELECT file FROM backup_records WHERE status='succeeded'
       AND deleted_at IS NULL ORDER BY created_at DESC LIMIT 1`);
    if (latest?.file === safe) {
      throw conflict("the latest backup can never be deleted");
    }
    if (!retention && record?.retention_lock_until &&
        record.retention_lock_until > nowIso()) {
      throw conflict(
        `backup is retention-locked until ${record.retention_lock_until}` +
        " (application-level lock, not object-lock)");
    }
    rmSync(join(this.config.backupDir, safe), { force: true });
    rmSync(join(this.config.backupDir, `${safe}.json`), { force: true });
    if (record) {
      this.store.run(
        `UPDATE backup_records SET deleted_at=?, delete_reason=?
         WHERE id=?`, nowIso(), reason, record.id);
    }
    this.audit(null, actor, "backup.delete", safe, "ok", { reason });
    return { deleted: safe, reason };
  }

  listBackups() {
    if (!existsSync(this.config.backupDir)) return [];
    return readdirSync(this.config.backupDir)
      .filter((f) => f.endsWith(".json"))
      .map((f) => {
        try {
          return JSON.parse(
            readFileSync(join(this.config.backupDir, f), "utf8"));
        } catch { return null; }
      })
      .filter(Boolean)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  /** Verify integrity and actually open a restored copy. A backup
   *  that fails integrity is quarantined and never restored. */
  verifyBackup(fileName, actor = "system") {
    const safe = basename(fileName);
    const path = join(this.config.backupDir, safe);
    const manifestPath = `${path}.json`;
    if (!existsSync(path) || !existsSync(manifestPath)) throw notFound();
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    const bytes = readFileSync(path);
    if (sha256hex(bytes) !== manifest.sha256) {
      const quarantined = `${path}.quarantined`;
      try { renameSync(path, quarantined); } catch { /* keep evidence */ }
      this.store.run(
        `UPDATE backup_records SET status='quarantined',
         error='checksum mismatch' WHERE file=?`, safe);
      this.recordIncident(null, "backup.integrity-failed", "critical",
        `backup ${safe} failed checksum verification and was ` +
        "quarantined; it must never be restored", actor, { file: safe });
      throw new HttpError(422, "integrity_failed",
        "backup checksum mismatch — quarantined, refusing to trust it");
    }
    let plain = bytes;
    if (manifest.encrypted) {
      if (!this.config.backupKey) {
        throw badRequest("backup is encrypted; SAFEPHONE_BACKUP_KEY required");
      }
      plain = decryptBackup(bytes, this.config.backupKey);
    }
    const tmp = join(this.config.backupDir, `.restore-verify-${Date.now()}.db`);
    writeFileSync(tmp, plain, { mode: 0o600 });
    try {
      const verification = verifyDatabaseFile(tmp);
      if (!verification.ok) {
        throw new HttpError(422, "integrity_failed",
          `restored database failed integrity: ${verification.integrity}`);
      }
      const restored = new Store(tmp);
      const health = restored.health();
      restored.close();
      return { ok: true, manifest, restored: health, verification };
    } finally { rmSync(tmp, { force: true }); }
  }

  /** Recovery drill on isolated data: backup, verify, restore-open,
   *  tenant inventory check. Records measured duration. */
  runDrill(actor) {
    const started = Date.now();
    const steps = [];
    try {
      const manifest = this.createBackup(actor, "drill");
      steps.push({ step: "backup.create", ok: true, file: manifest.file });
      const verified = this.verifyBackup(manifest.file, actor);
      steps.push({ step: "backup.verify+restore-open", ok: verified.ok,
        organizations: verified.verification.organizationIds.length,
        counts: verified.verification.counts });
      const integrity = this.store.integrityCheck();
      steps.push({ step: "db.integrity", ok: integrity.ok });
      const audit = this.verifyAuditChain();
      steps.push({ step: "audit.chain", ok: audit.ok });
      const durationMs = Date.now() - started;
      const ok = steps.every((s) => s.ok);
      this.recordRecovery("drill.restore", ok ? "succeeded" : "failed",
        { steps }, durationMs, actor);
      return { ok, durationMs, steps, manifest };
    } catch (e) {
      const durationMs = Date.now() - started;
      this.recordRecovery("drill.restore", "failed",
        { steps, error: String(e.message || e) }, durationMs, actor);
      throw e;
    }
  }

  bcdrStatus() {
    const backups = this.listBackups().map((b) => ({
      ...b, status: "succeeded" }));
    const records = this.backupRecords();
    const drills = this.store.all(
      `SELECT * FROM recovery_operations WHERE kind LIKE 'drill%'
       ORDER BY created_at DESC LIMIT 50`)
      .map((r) => ({ kind: r.kind, status: r.status,
        durationMs: r.duration_ms ?? 0, createdAt: r.created_at,
        detail: JSON.parse(r.detail || "{}") }));
    const integrity = this.store.integrityCheck();
    const audit = this.verifyAuditChain();
    const summary = summarizeDr(backups, drills, Date.now(), {
      integrityOk: integrity.ok, auditOk: audit.ok,
      schedulerEnabled: this.config.backupIntervalMs > 0,
      offsiteConfigured: !!this.config.backupOffsiteDir,
    });
    const incidents = this.store.all(
      "SELECT * FROM incidents ORDER BY created_at DESC LIMIT 50")
      .map((r) => ({ id: r.id, orgId: r.org_id, kind: r.kind,
        severity: r.severity, status: r.status, summary: r.summary,
        createdAt: r.created_at, resolvedAt: r.resolved_at }));
    const operations = this.store.all(
      `SELECT * FROM recovery_operations
       ORDER BY created_at DESC LIMIT 50`)
      .map((r) => ({ id: r.id, kind: r.kind, status: r.status,
        durationMs: r.duration_ms, actor: r.actor,
        createdAt: r.created_at, detail: JSON.parse(r.detail || "{}") }));
    const workers = this.store.all(
      "SELECT * FROM worker_heartbeats ORDER BY last_beat_at DESC");
    const reliability = this.metrics.requests >= 100
      ? { status: "measured", requests: this.metrics.requests,
          errorRate: this.metrics.errors / this.metrics.requests,
          avgLatencyMs: Math.round(
            this.metrics.latencyTotalMs / this.metrics.requests) }
      : { status: "insufficient-data", requests: this.metrics.requests,
          note: "reliability metrics need >=100 recorded requests; " +
            "no uptime percentage is fabricated" };
    return {
      version: SERVER_VERSION,
      architecture: {
        profile: "single-node", highAvailability: "not-supported",
        note: "Single-node SQLite: restart recovery and restore " +
          "drills are real; multi-node HA/replication is not claimed.",
        recoveryPoints: "full-backup snapshots (no PITR)",
        immutability: "application-level retention lock only; " +
          "local filesystem has no object-lock",
      },
      summary, backups, backupRecords: records, drills, incidents,
      operations, integrity, auditChain: audit, workers, reliability,
      objectives: RECOVERY_OBJECTIVES,
      riskRegister: RISK_REGISTER, services: SERVICE_CATALOG,
      scheduler: {
        enabled: this.config.backupIntervalMs > 0,
        intervalMs: this.config.backupIntervalMs,
        keepCount: this.config.backupKeepCount,
        maxAgeDays: this.config.backupMaxAgeDays,
        offsiteConfigured: !!this.config.backupOffsiteDir,
        offsiteCircuit: this.offsiteBreaker.state,
      },
      metrics: this.metricsSnapshot(),
    };
  }

  /** Pre-deployment validation + checkpoint backup (Phase 34 gate). */
  predeployCheck(actor, targetVersion) {
    const checks = [];
    const integrity = this.store.integrityCheck();
    checks.push({ check: "db.integrity", ok: integrity.ok });
    const audit = this.verifyAuditChain();
    checks.push({ check: "audit.chain", ok: audit.ok });
    checks.push({ check: "version.compatible",
      ok: !targetVersion || targetVersion >= SERVER_VERSION,
      detail: `current ${SERVER_VERSION}, target ${targetVersion || "same"}` });
    checks.push({ check: "schema.known",
      ok: this.store.schemaVersion <= 2,
      detail: `schema v${this.store.schemaVersion}` });
    let checkpoint = null;
    if (checks.every((c) => c.ok)) {
      checkpoint = this.createBackup(actor, "pre-deploy");
    }
    const ok = checks.every((c) => c.ok) && !!checkpoint;
    this.recordRecovery("deploy.precheck", ok ? "succeeded" : "failed",
      { checks, checkpoint: checkpoint?.file ?? null }, null, actor);
    return { ok, checks, checkpoint,
      note: "Manual production approval is still required; " +
        "irreversible migrations must not auto-roll-back." };
  }

  /** Incident continuity: revoke credentials immediately + audit. */
  revokeCredentials(actor, { username, deviceId, orgId } = {}) {
    const revoked = { sessions: 0, devices: 0 };
    if (username) {
      const user = this.store.get(
        "SELECT id FROM users WHERE username=?", username);
      if (!user) throw notFound();
      revoked.sessions = this.store.run(
        `UPDATE sessions SET revoked_at=? WHERE user_id=?
         AND revoked_at IS NULL`, nowIso(), user.id).changes;
    }
    if (deviceId) {
      const device = orgId
        ? this.store.get(
          "SELECT id FROM devices WHERE id=? AND org_id=?",
          deviceId, orgId)
        : this.store.get("SELECT id FROM devices WHERE id=?", deviceId);
      if (!device) throw notFound();
      this.store.run(
        "UPDATE devices SET status='revoked', revoked_at=? WHERE id=?",
        nowIso(), deviceId);
      this.store.run(
        `UPDATE device_access_tokens SET revoked_at=? WHERE device_id=?
         AND revoked_at IS NULL`, nowIso(), deviceId);
      revoked.devices = 1;
    }
    const incidentId = this.recordIncident(orgId || null,
      "credential.revoked", "high",
      "credentials revoked by administrator", actor,
      { username: username || null, deviceId: deviceId || null });
    return { ok: true, revoked, incidentId };
  }

  gracefulShutdown() {
    this.shuttingDown = true;
    if (this.workerTimer) clearInterval(this.workerTimer);
    if (this.backupTimer) clearInterval(this.backupTimer);
    this.store.checkpoint();
  }

  metricsSnapshot() {
    const mem = process.memoryUsage();
    let disk = null;
    try {
      const st = statSync(this.config.dbPath === ":memory:"
        ? "." : this.config.dbPath);
      disk = { dbBytes: st.size };
    } catch { disk = { dbBytes: null }; }
    return {
      version: SERVER_VERSION,
      uptimeSeconds: Math.round((Date.now() - this.startedAt) / 1000),
      process: {
        rssBytes: mem.rss, heapUsedBytes: mem.heapUsed,
        cpuCount: cpus().length, loadAverage: loadavg(),
        osUptimeSeconds: Math.round(osUptime()),
        systemMemory: { total: totalmem(), free: freemem() },
      },
      requests: {
        total: this.metrics.requests, errors: this.metrics.errors,
        avgLatencyMs: this.metrics.requests
          ? Math.round(this.metrics.latencyTotalMs / this.metrics.requests)
          : 0,
      },
      queue: {
        queued: this.store.get(
          "SELECT COUNT(*) n FROM jobs WHERE status='queued'").n,
        running: this.store.get(
          "SELECT COUNT(*) n FROM jobs WHERE status='running'").n,
        failed: this.store.get(
          "SELECT COUNT(*) n FROM jobs WHERE status='failed'").n,
      },
      store: this.store.health(),
      disk,
      backup: {
        lastBackupAt: this.store.metaGet("last_backup_at"),
        lastBackupFile: this.store.metaGet("last_backup_file"),
        count: this.listBackups().length,
      },
    };
  }
}

function publicUser(u) {
  return {
    id: u.id, username: u.username,
    isPlatformAdmin: !!u.is_platform_admin,
  };
}
function publicDevice(d) {
  return {
    id: d.id, orgId: d.org_id, projectId: d.project_id, name: d.name,
    platform: d.platform, agentVersion: d.agent_version,
    status: d.status, policyId: d.policy_id, compliance: d.compliance,
    lastSeenAt: d.last_seen_at, enrolledAt: d.enrolled_at,
    revokedAt: d.revoked_at,
  };
}
function publicJob(j) {
  return {
    id: j.id, orgId: j.org_id, action: j.action, status: j.status,
    attempts: j.attempts, maxAttempts: j.max_attempts,
    result: j.result ? JSON.parse(j.result) : null, error: j.error,
    createdBy: j.created_by, createdAt: j.created_at,
    startedAt: j.started_at, finishedAt: j.finished_at,
  };
}

// ---------- HTTP routing ----------
function send(res, status, body, extraHeaders = {}) {
  const data = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    ...SECURITY_HEADERS, ...extraHeaders,
  });
  res.end(data);
}

async function readBody(req, maxBytes) {
  const chunks = []; let total = 0; let tooLarge = false;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      // Drain and discard so the connection stays clean for
      // keep-alive clients instead of resetting mid-body.
      tooLarge = true;
      continue;
    }
    chunks.push(chunk);
  }
  if (tooLarge) {
    throw new HttpError(413, "too_large", "request body too large");
  }
  const raw = Buffer.concat(chunks);
  let json = {};
  if (raw.length) {
    try { json = JSON.parse(raw.toString("utf8")); }
    catch { throw badRequest("request body must be valid JSON"); }
  }
  return { raw, json };
}

export function createHttpHandler(app) {
  return async (req, res) => {
    const started = Date.now();
    const correlationId = req.headers["x-correlation-id"] || randomUUID();
    app.metrics.requests += 1;
    try {
      // Rate limit per remote address (local enforcement).
      const ip = req.socket.remoteAddress || "unknown";
      const bucketKey = `${ip}:${Math.floor(Date.now() / 60000)}`;
      const count = (app.rateBuckets.get(bucketKey) || 0) + 1;
      app.rateBuckets.set(bucketKey, count);
      if (app.rateBuckets.size > 10000) app.rateBuckets.clear();
      if (count > app.config.rateLimitPerMin) throw tooMany();

      const url = new URL(req.url, "http://localhost");
      const path = url.pathname;
      const method = req.method;
      const { raw, json: body } = method === "GET" || method === "DELETE"
        ? { raw: Buffer.alloc(0), json: {} }
        : await readBody(req, app.config.maxBodyBytes);
      const seg = path.split("/").filter(Boolean);
      const store = app.store;

      // --- public health ---
      if (path === "/health" && method === "GET") {
        return send(res, 200, {
          status: "ok", version: SERVER_VERSION,
          uptimeSeconds: Math.round((Date.now() - app.startedAt) / 1000),
        });
      }
      if (path === "/ready" && method === "GET") {
        const h = store.health();
        return send(res, h.ok ? 200 : 503, { ready: h.ok, store: h });
      }

      // --- bootstrap (one-time, env token, no default credentials) ---
      if (path === "/api/bootstrap" && method === "POST") {
        if (!app.config.bootstrapToken) {
          throw forbidden("bootstrap disabled: set SAFEPHONE_BOOTSTRAP_TOKEN");
        }
        if (store.get("SELECT COUNT(*) n FROM users").n > 0) {
          throw conflict("bootstrap already completed");
        }
        const token = requireString(body, "token", { max: 256 });
        if (!safeEqualHex(sha256hex(token),
            sha256hex(app.config.bootstrapToken))) {
          throw unauthorized("invalid bootstrap token");
        }
        const user = app.createUser(
          requireString(body, "username", { max: 64 }),
          requireString(body, "password", { max: 256 }), true);
        app.audit(null, user.username, "bootstrap.admin", user.id, "ok",
          {}, correlationId);
        return send(res, 201, { user });
      }

      // --- auth ---
      if (path === "/api/auth/login" && method === "POST") {
        return send(res, 200, app.login(
          requireString(body, "username", { max: 64 }),
          requireString(body, "password", { max: 256 })));
      }

      // --- device enrollment (token-authorized, no user session) ---
      if (path === "/api/devices/enroll" && method === "POST") {
        const token = requireString(body, "enrollmentToken", { max: 256 });
        const row = store.get(
          "SELECT * FROM enrollment_tokens WHERE token_hash = ?",
          sha256hex(token));
        if (!row || row.used_at || row.revoked_at ||
            row.expires_at <= nowIso()) {
          throw unauthorized("enrollment token invalid, expired or used");
        }
        const credential = randomToken();
        const signingSecret = randomToken();
        const deviceId = newId("dev");
        store.run(
          `INSERT INTO devices(id,org_id,project_id,name,platform,
           agent_version,credential_hash,signing_secret_hash,enrolled_at,
           last_seen_at) VALUES(?,?,?,?,?,?,?,?,?,?)`,
          deviceId, row.org_id, row.project_id,
          requireString(body, "name", { max: 128 }),
          optionalString(body, "platform", 32) || "android",
          optionalString(body, "agentVersion", 64),
          sha256hex(credential), sha256hex(signingSecret),
          nowIso(), nowIso());
        store.run(
          `UPDATE enrollment_tokens SET used_at=?, used_by_device=?
           WHERE id=?`, nowIso(), deviceId, row.id);
        app.audit(row.org_id, `device:${deviceId}`, "device.enroll",
          deviceId, "ok", {}, correlationId);
        // Secrets shown exactly once, over the enrollment response.
        return send(res, 201, {
          deviceId, orgId: row.org_id, credential, signingSecret,
          note: "store these securely; they are not shown again",
        });
      }
      if (path === "/api/devices/auth" && method === "POST") {
        const deviceId = requireString(body, "deviceId", { max: 128 });
        const credential = requireString(body, "credential", { max: 256 });
        const device = store.get(
          "SELECT * FROM devices WHERE id = ?", deviceId);
        if (!device || device.status !== "active" ||
            !safeEqualHex(sha256hex(credential), device.credential_hash)) {
          throw unauthorized("device credentials invalid or revoked");
        }
        const token = randomToken();
        const expires = new Date(
          Date.now() + app.config.deviceTokenTtlMs).toISOString();
        store.run(
          `INSERT INTO device_access_tokens(id,device_id,token_hash,
           expires_at,created_at) VALUES(?,?,?,?,?)`,
          newId("dat"), deviceId, sha256hex(token), expires, nowIso());
        store.run("UPDATE devices SET last_seen_at=? WHERE id=?",
          nowIso(), deviceId);
        return send(res, 200, { accessToken: token, expiresAt: expires });
      }

      // --- authenticated device calls (token + HMAC signature) ---
      if (seg[0] === "api" && seg[1] === "devices" &&
          ["heartbeat", "policy", "sync", "rotate"].includes(seg[2])) {
        const device = app.deviceFromToken(req);
        if (method !== "GET") {
          app.verifyDeviceSignature(req, raw, device.deviceId);
        }
        if (seg[2] === "heartbeat" && method === "POST") {
          store.run(
            `UPDATE devices SET last_seen_at=?, agent_version=
             COALESCE(?,agent_version) WHERE id=?`,
            nowIso(), optionalString(body, "agentVersion", 64),
            device.deviceId);
          return send(res, 200, { ok: true, serverTime: nowIso() });
        }
        if (seg[2] === "rotate" && method === "POST") {
          const credential = randomToken();
          const signingSecret = randomToken();
          store.run(
            `UPDATE devices SET credential_hash=?, signing_secret_hash=?
             WHERE id=?`,
            sha256hex(credential), sha256hex(signingSecret),
            device.deviceId);
          store.run(
            `UPDATE device_access_tokens SET revoked_at=?
             WHERE device_id=? AND revoked_at IS NULL`,
            nowIso(), device.deviceId);
          app.audit(device.orgId, `device:${device.deviceId}`,
            "device.rotate", device.deviceId, "ok", {}, correlationId);
          return send(res, 200, { credential, signingSecret });
        }
        if (seg[2] === "policy" && method === "GET") {
          const policy = store.get(
            `SELECT * FROM policies WHERE org_id=? AND
             (device_id=? OR device_id IS NULL)
             ORDER BY (device_id IS NOT NULL) DESC, version DESC LIMIT 1`,
            device.orgId, device.deviceId);
          const expired = policy?.expires_at &&
            policy.expires_at <= nowIso();
          const bodyOut = policy && !expired
            ? { name: policy.name, version: policy.version,
                expiresAt: policy.expires_at || null,
                policy: JSON.parse(policy.body) }
            : { name: "default", version: 0, policy: defaultPolicy(),
                ...(expired ? { expiredPolicyVersion: policy.version,
                  note: "assigned policy expired; safe default applied, " +
                    "stale policy grants nothing" } : {}) };
          const etag = `"${sha256hex(JSON.stringify(bodyOut)).slice(0, 32)}"`;
          if (req.headers["if-none-match"] === etag) {
            res.writeHead(304, { ...SECURITY_HEADERS, etag });
            return res.end();
          }
          return send(res, 200, bodyOut, { etag });
        }
        if (seg[2] === "sync" && method === "POST") {
          const items = body.items;
          if (!Array.isArray(items) || items.length > 100) {
            throw badRequest("items must be an array of at most 100");
          }
          let accepted = 0; let deduplicated = 0;
          const acceptedKeys = []; const conflictKeys = [];
          for (const item of items) {
            const key = requireString(item, "idempotencyKey", { max: 128 });
            const kind = requireString(item, "kind", { max: 64 });
            const bodyJson = JSON.stringify(redact(item.body ?? {}));
            const contentHash = sha256hex(bodyJson);
            const existing = store.get(
              `SELECT content_hash, body FROM sync_items
               WHERE device_id=? AND idempotency_key=?`,
              device.deviceId, key);
            if (existing) {
              const existingHash = existing.content_hash ||
                sha256hex(existing.body);
              if (existingHash === contentHash) {
                deduplicated += 1; acceptedKeys.push(key);
              } else {
                // Conflict: never overwrite, never silently discard.
                conflictKeys.push(key);
                app.recordIncident(device.orgId, "sync.conflict",
                  "medium",
                  "sync item key reused with different content; " +
                  "original kept, conflicting copy not applied",
                  `device:${device.deviceId}`, { kind });
              }
              continue;
            }
            store.run(
              `INSERT INTO sync_items(id,org_id,device_id,kind,
               idempotency_key,body,received_at,content_hash)
               VALUES(?,?,?,?,?,?,?,?)`,
              newId("syn"), device.orgId, device.deviceId, kind, key,
              bodyJson, nowIso(), contentHash);
            accepted += 1; acceptedKeys.push(key);
          }
          store.run("UPDATE devices SET last_seen_at=? WHERE id=?",
            nowIso(), device.deviceId);
          return send(res, 200, { accepted, deduplicated, acceptedKeys, conflictKeys });
        }
        throw notFound();
      }

      // --- everything below needs a user session ---
      const user = app.authenticate(req);

      if (path === "/api/auth/me" && method === "GET") {
        return send(res, 200, { user });
      }
      if (path === "/api/auth/logout" && method === "POST") {
        store.run("UPDATE sessions SET revoked_at=? WHERE id=?",
          nowIso(), user.sessionId);
        return send(res, 200, { ok: true });
      }

      // Platform-admin endpoints
      if (seg[0] === "api" && seg[1] === "admin") {
        if (!user.isPlatformAdmin) throw forbidden("platform admin required");
        if (path === "/api/admin/metrics" && method === "GET") {
          return send(res, 200, app.metricsSnapshot());
        }
        if (path === "/api/admin/backup" && method === "POST") {
          return send(res, 201, app.createBackup(user.username));
        }
        if (path === "/api/admin/backups" && method === "GET") {
          return send(res, 200, { backups: app.listBackups() });
        }
        if (path === "/api/admin/backup/verify" && method === "POST") {
          return send(res, 200, app.verifyBackup(
            requireString(body, "file", { max: 256 }), user.username));
        }
        if (path === "/api/admin/update/verify" && method === "POST") {
          const manifest = body.manifest;
          if (!manifest || typeof manifest !== "object") {
            throw badRequest("manifest object required");
          }
          const publicKey = body.publicKeyPem ||
            app.config.updatePublicKeyPem;
          if (!publicKey) {
            throw badRequest(
              "no update public key configured (SAFEPHONE_UPDATE_PUBLIC_KEY_PEM)");
          }
          const result = verifyUpdateManifest(manifest, publicKey, {
            currentVersion: SERVER_VERSION,
          });
          app.audit(null, user.username, "update.verify", null,
            result.ok ? "ok" : "denied", { errors: result.errors || [] },
            correlationId);
          return send(res, result.ok ? 200 : 422, result);
        }
        if (path === "/api/admin/bcdr" && method === "GET") {
          return send(res, 200, app.bcdrStatus());
        }
        if (path === "/api/admin/bcdr/drill" && method === "POST") {
          return send(res, 200, app.runDrill(user.username));
        }
        if (path === "/api/admin/bcdr/integrity" && method === "GET") {
          return send(res, 200, app.store.integrityCheck());
        }
        if (path === "/api/admin/bcdr/predeploy-check" &&
            method === "POST") {
          return send(res, 200, app.predeployCheck(user.username,
            optionalString(body, "targetVersion", 32)));
        }
        if (path === "/api/admin/bcdr/retention" && method === "POST") {
          return send(res, 200,
            { deleted: app.enforceRetention(user.username) });
        }
        if (path === "/api/admin/backup/delete" && method === "POST") {
          // Separate backup credential + reason: a compromised admin
          // session alone cannot delete recovery points.
          if (!app.config.backupDeleteToken) {
            throw forbidden("backup deletion disabled: set " +
              "SAFEPHONE_BACKUP_DELETE_TOKEN");
          }
          const presented = req.headers["x-backup-delete-token"] || "";
          if (!safeEqualHex(sha256hex(String(presented)),
              sha256hex(app.config.backupDeleteToken))) {
            throw forbidden("separate backup delete credential required");
          }
          return send(res, 200, app.deleteBackupFile(
            requireString(body, "file", { max: 256 }), user.username,
            requireString(body, "reason", { max: 256 })));
        }
        if (path === "/api/admin/bcdr/revoke" && method === "POST") {
          return send(res, 200, app.revokeCredentials(user.username, {
            username: optionalString(body, "username", 64),
            deviceId: optionalString(body, "deviceId", 128),
            orgId: optionalString(body, "orgId", 128),
          }));
        }
        if (path === "/api/admin/bcdr/incidents" && method === "POST") {
          const id = app.recordIncident(
            optionalString(body, "orgId", 128),
            requireString(body, "kind", { max: 64 }),
            optionalString(body, "severity", 16) || "medium",
            requireString(body, "summary", { max: 512 }),
            user.username, {});
          return send(res, 201, { incidentId: id });
        }
        if (path === "/api/admin/audit/verify" && method === "GET") {
          return send(res, 200, app.verifyAuditChain());
        }
        throw notFound();
      }

      // Organizations
      if (path === "/api/orgs" && method === "POST") {
        const name = requireString(body, "name", { max: 128 });
        const orgId = newId("org");
        store.run(
          "INSERT INTO organizations(id,name,created_by,created_at) VALUES(?,?,?,?)",
          orgId, name, user.id, nowIso());
        store.run(
          `INSERT INTO members(org_id,user_id,role,created_at)
           VALUES(?,?,?,?)`, orgId, user.id, "organization-owner", nowIso());
        app.audit(orgId, user.username, "org.create", orgId, "ok",
          { name }, correlationId);
        return send(res, 201, { org: { id: orgId, name } });
      }
      if (path === "/api/orgs" && method === "GET") {
        const rows = user.isPlatformAdmin
          ? store.all("SELECT * FROM organizations ORDER BY created_at")
          : store.all(
            `SELECT o.* FROM organizations o JOIN members m
             ON m.org_id=o.id WHERE m.user_id=? AND m.suspended=0
             ORDER BY o.created_at`, user.id);
        return send(res, 200, {
          organizations: rows.map((o) => ({
            id: o.id, name: o.name, createdAt: o.created_at })),
        });
      }

      if (seg[0] === "api" && seg[1] === "orgs" && seg[2]) {
        const orgId = seg[2];
        const rest = seg.slice(3);

        if (rest.length === 0 && method === "GET") {
          const ctx = app.requirePermission(user, orgId, "org:view");
          return send(res, 200, {
            org: { id: ctx.org.id, name: ctx.org.name },
            yourRole: ctx.role,
            counts: {
              members: store.get(
                "SELECT COUNT(*) n FROM members WHERE org_id=?", orgId).n,
              devices: store.get(
                "SELECT COUNT(*) n FROM devices WHERE org_id=?", orgId).n,
              jobs: store.get(
                "SELECT COUNT(*) n FROM jobs WHERE org_id=?", orgId).n,
              syncItems: store.get(
                "SELECT COUNT(*) n FROM sync_items WHERE org_id=?", orgId).n,
            },
          });
        }

        if (rest[0] === "members" && rest.length === 1) {
          if (method === "GET") {
            app.requirePermission(user, orgId, "members:view");
            const rows = store.all(
              `SELECT m.role,m.suspended,m.created_at,u.id,u.username
               FROM members m JOIN users u ON u.id=m.user_id
               WHERE m.org_id=? ORDER BY m.created_at`, orgId);
            return send(res, 200, { members: rows.map((r) => ({
              userId: r.id, username: r.username, role: r.role,
              suspended: !!r.suspended, since: r.created_at })) });
          }
          if (method === "POST") {
            const ctx = app.requirePermission(user, orgId, "members:invite");
            const username = requireString(body, "username", { max: 64 });
            const role = requireString(body, "role", { max: 64 });
            if (!ENT_ROLES.includes(role) ||
                role === "platform-administrator") {
              throw badRequest("invalid organization role");
            }
            if (ENT_ROLE_RANK[role] > ENT_ROLE_RANK[ctx.role]) {
              throw forbidden("cannot grant a role above your own");
            }
            let target = store.get(
              "SELECT * FROM users WHERE username=?", username);
            if (!target) {
              const pw = requireString(body, "password", { max: 256 });
              const created = app.createUser(username, pw, false);
              target = store.get("SELECT * FROM users WHERE id=?", created.id);
            }
            try {
              store.run(
                `INSERT INTO members(org_id,user_id,role,created_at)
                 VALUES(?,?,?,?)`, orgId, target.id, role, nowIso());
            } catch { throw conflict("already a member"); }
            app.audit(orgId, user.username, "member.add", target.id, "ok",
              { username, role }, correlationId);
            return send(res, 201, { member: { username, role } });
          }
        }
        if (rest[0] === "members" && rest[1]) {
          const ctx = app.requirePermission(user, orgId, "members:manage");
          const targetId = rest[1];
          const member = store.get(
            "SELECT * FROM members WHERE org_id=? AND user_id=?",
            orgId, targetId);
          if (!member) throw notFound();
          if (method === "PATCH") {
            if (body.role !== undefined) {
              if (!ENT_ROLES.includes(body.role) ||
                  body.role === "platform-administrator") {
                throw badRequest("invalid organization role");
              }
              if (ENT_ROLE_RANK[body.role] > ENT_ROLE_RANK[ctx.role]) {
                throw forbidden("cannot grant a role above your own");
              }
              if (member.role === "organization-owner" &&
                  body.role !== "organization-owner") {
                const owners = store.get(
                  `SELECT COUNT(*) n FROM members WHERE org_id=?
                   AND role='organization-owner' AND suspended=0`, orgId).n;
                if (owners <= 1) {
                  throw conflict("cannot demote the last owner");
                }
              }
              store.run(
                "UPDATE members SET role=? WHERE org_id=? AND user_id=?",
                body.role, orgId, targetId);
            }
            if (body.suspended !== undefined) {
              store.run(
                "UPDATE members SET suspended=? WHERE org_id=? AND user_id=?",
                body.suspended ? 1 : 0, orgId, targetId);
              if (body.suspended) {
                store.run(
                  `UPDATE sessions SET revoked_at=? WHERE user_id=?
                   AND revoked_at IS NULL`, nowIso(), targetId);
              }
            }
            app.audit(orgId, user.username, "member.update", targetId, "ok",
              redact(body), correlationId);
            return send(res, 200, { ok: true });
          }
          if (method === "DELETE") {
            if (member.role === "organization-owner") {
              const owners = store.get(
                `SELECT COUNT(*) n FROM members WHERE org_id=?
                 AND role='organization-owner'`, orgId).n;
              if (owners <= 1) throw conflict("cannot remove the last owner");
            }
            store.run("DELETE FROM members WHERE org_id=? AND user_id=?",
              orgId, targetId);
            store.run(
              `UPDATE sessions SET revoked_at=? WHERE user_id=?
               AND revoked_at IS NULL`, nowIso(), targetId);
            app.audit(orgId, user.username, "member.remove", targetId, "ok",
              {}, correlationId);
            return send(res, 200, { ok: true });
          }
        }

        if (rest[0] === "enrollment-tokens") {
          if (method === "POST" && rest.length === 1) {
            app.requirePermission(user, orgId, "integrations:manage");
            const ttlHours = Math.min(
              Math.max(Number(body.ttlHours || 24), 1), 168);
            const token = randomToken();
            const id = newId("enr");
            const expires = new Date(
              Date.now() + ttlHours * 3600e3).toISOString();
            store.run(
              `INSERT INTO enrollment_tokens(id,org_id,token_hash,
               project_id,created_by,expires_at,created_at)
               VALUES(?,?,?,?,?,?,?)`,
              id, orgId, sha256hex(token),
              optionalString(body, "projectId", 128), user.id,
              expires, nowIso());
            app.audit(orgId, user.username, "enrollment.create", id, "ok",
              { ttlHours }, correlationId);
            return send(res, 201, {
              id, enrollmentToken: token, expiresAt: expires,
              note: "shown once; deliver to the device operator securely",
            });
          }
          if (method === "GET" && rest.length === 1) {
            app.requirePermission(user, orgId, "integrations:manage");
            const rows = store.all(
              `SELECT id,project_id,expires_at,used_at,revoked_at,created_at
               FROM enrollment_tokens WHERE org_id=? ORDER BY created_at DESC`,
              orgId);
            return send(res, 200, { enrollmentTokens: rows });
          }
          if (method === "DELETE" && rest[1]) {
            app.requirePermission(user, orgId, "integrations:manage");
            const r = store.run(
              `UPDATE enrollment_tokens SET revoked_at=?
               WHERE id=? AND org_id=?`, nowIso(), rest[1], orgId);
            if (!r.changes) throw notFound();
            return send(res, 200, { ok: true });
          }
        }

        if (rest[0] === "devices") {
          if (method === "GET" && rest.length === 1) {
            app.requirePermission(user, orgId, "org:view");
            const rows = store.all(
              "SELECT * FROM devices WHERE org_id=? ORDER BY enrolled_at",
              orgId);
            return send(res, 200, { devices: rows.map(publicDevice) });
          }
          if (rest[1]) {
            const device = store.get(
              "SELECT * FROM devices WHERE id=? AND org_id=?",
              rest[1], orgId);
            if (method === "GET") {
              app.requirePermission(user, orgId, "org:view");
              if (!device) throw notFound();
              return send(res, 200, { device: publicDevice(device) });
            }
            if (method === "PATCH") {
              app.requirePermission(user, orgId, "integrations:manage");
              if (!device) throw notFound();
              if (body.projectId !== undefined) {
                store.run("UPDATE devices SET project_id=? WHERE id=?",
                  body.projectId || null, device.id);
              }
              if (body.policyId !== undefined) {
                store.run("UPDATE devices SET policy_id=? WHERE id=?",
                  body.policyId || null, device.id);
              }
              app.audit(orgId, user.username, "device.update", device.id,
                "ok", redact(body), correlationId);
              return send(res, 200, { ok: true });
            }
            if (method === "DELETE") {
              app.requirePermission(user, orgId, "integrations:manage");
              if (!device) throw notFound();
              store.run(
                `UPDATE devices SET status='revoked', revoked_at=?
                 WHERE id=?`, nowIso(), device.id);
              store.run(
                `UPDATE device_access_tokens SET revoked_at=?
                 WHERE device_id=? AND revoked_at IS NULL`,
                nowIso(), device.id);
              app.audit(orgId, user.username, "device.revoke", device.id,
                "ok", {}, correlationId);
              return send(res, 200, { ok: true, revoked: device.id });
            }
          }
        }

        if (rest[0] === "policies") {
          if (method === "GET" && rest.length === 1) {
            app.requirePermission(user, orgId, "policies:view");
            const rows = store.all(
              `SELECT id,device_id,name,version,created_by,created_at
               FROM policies WHERE org_id=? ORDER BY name,version DESC`,
              orgId);
            return send(res, 200, { policies: rows });
          }
          if (method === "POST" && rest.length === 1) {
            app.requirePermission(user, orgId, "policies:manage");
            const name = requireString(body, "name", { max: 128 });
            const deviceId = optionalString(body, "deviceId", 128);
            if (deviceId && !store.get(
              "SELECT id FROM devices WHERE id=? AND org_id=?",
              deviceId, orgId)) throw notFound();
            const policyBody = body.policy;
            if (!policyBody || typeof policyBody !== "object") {
              throw badRequest("policy object required");
            }
            const errors = validatePolicy(
              { ...defaultPolicy(), ...policyBody });
            if (errors.length) {
              throw badRequest(`invalid policy: ${errors.join("; ")}`);
            }
            const prev = store.get(
              `SELECT MAX(version) v FROM policies WHERE org_id=?
               AND name=? AND device_id IS ?`, orgId, name, deviceId);
            const version = (prev?.v || 0) + 1;
            const id = newId("pol");
            store.run(
              `INSERT INTO policies(id,org_id,device_id,name,version,body,
               created_by,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?,?)`,
              id, orgId, deviceId, name, version,
              JSON.stringify({ ...defaultPolicy(), ...policyBody }),
              user.id, nowIso(),
              optionalString(body, "expiresAt", 64));
            app.audit(orgId, user.username, "policy.create", id, "ok",
              { name, version, deviceId }, correlationId);
            return send(res, 201, { policy: { id, name, version } });
          }
          if (method === "POST" && rest[1] === "rollback") {
            app.requirePermission(user, orgId, "policies:manage");
            const name = requireString(body, "name", { max: 128 });
            const deviceId = optionalString(body, "deviceId", 128);
            const toVersion = Number(body.toVersion);
            const source = store.get(
              `SELECT * FROM policies WHERE org_id=? AND name=?
               AND device_id IS ? AND version=?`,
              orgId, name, deviceId, toVersion);
            if (!source) throw notFound();
            const prev = store.get(
              `SELECT MAX(version) v FROM policies WHERE org_id=?
               AND name=? AND device_id IS ?`, orgId, name, deviceId);
            const version = (prev?.v || 0) + 1;
            const id = newId("pol");
            store.run(
              `INSERT INTO policies(id,org_id,device_id,name,version,body,
               created_by,created_at) VALUES(?,?,?,?,?,?,?,?)`,
              id, orgId, deviceId, name, version, source.body,
              user.id, nowIso());
            app.audit(orgId, user.username, "policy.rollback", id, "ok",
              { name, fromVersion: toVersion, version }, correlationId);
            return send(res, 201, { policy: { id, name, version } });
          }
        }

        if (rest[0] === "jobs") {
          if (method === "POST" && rest.length === 1) {
            app.requirePermission(user, orgId, "scans:run");
            const out = app.enqueueJob(orgId, user.username,
              requireString(body, "action", { max: 64 }),
              body.payload || {},
              optionalString(body, "idempotencyKey", 128),
              Number(body.timeoutMs || 30000));
            app.audit(orgId, user.username, "job.enqueue", out.job.id,
              "ok", { action: out.job.action }, correlationId);
            return send(res, out.deduplicated ? 200 : 201, out);
          }
          if (method === "GET" && rest.length === 1) {
            app.requirePermission(user, orgId, "org:view");
            const rows = store.all(
              `SELECT * FROM jobs WHERE org_id=?
               ORDER BY created_at DESC LIMIT 100`, orgId);
            return send(res, 200, { jobs: rows.map(publicJob) });
          }
          if (rest[1] && method === "GET") {
            app.requirePermission(user, orgId, "org:view");
            const job = store.get(
              "SELECT * FROM jobs WHERE id=? AND org_id=?", rest[1], orgId);
            if (!job) throw notFound();
            return send(res, 200, { job: publicJob(job) });
          }
          if (rest[1] && rest[2] === "cancel" && method === "POST") {
            app.requirePermission(user, orgId, "scans:run");
            const r = store.run(
              `UPDATE jobs SET status='cancelled', finished_at=?
               WHERE id=? AND org_id=? AND status='queued'`,
              nowIso(), rest[1], orgId);
            if (!r.changes) throw notFound();
            return send(res, 200, { ok: true });
          }
        }

        if (rest[0] === "sync-items" && method === "GET") {
          app.requirePermission(user, orgId, "findings:view");
          const rows = store.all(
            `SELECT id,device_id,kind,body,received_at FROM sync_items
             WHERE org_id=? ORDER BY received_at DESC LIMIT 100`, orgId);
          return send(res, 200, {
            items: rows.map((r) => ({
              id: r.id, deviceId: r.device_id, kind: r.kind,
              body: JSON.parse(r.body), receivedAt: r.received_at })),
          });
        }

        if (rest[0] === "audit" && method === "GET") {
          app.requirePermission(user, orgId, "audit:view");
          const rows = store.all(
            `SELECT seq,actor,action,target,result,detail,created_at,hash
             FROM audit WHERE org_id=? ORDER BY seq DESC LIMIT 200`, orgId);
          return send(res, 200, {
            audit: rows.map((r) => ({
              ...r, detail: JSON.parse(r.detail) })),
          });
        }
        if (rest[0] === "metrics" && method === "GET") {
          app.requirePermission(user, orgId, "org:view");
          return send(res, 200, {
            devices: store.get(
              "SELECT COUNT(*) n FROM devices WHERE org_id=?", orgId).n,
            activeDevices: store.get(
              `SELECT COUNT(*) n FROM devices WHERE org_id=?
               AND status='active'`, orgId).n,
            queuedJobs: store.get(
              `SELECT COUNT(*) n FROM jobs WHERE org_id=?
               AND status='queued'`, orgId).n,
            syncItems: store.get(
              "SELECT COUNT(*) n FROM sync_items WHERE org_id=?", orgId).n,
          });
        }
      }

      throw notFound();
    } catch (e) {
      app.metrics.errors += 1;
      const status = e instanceof HttpError ? e.status : 500;
      if (status >= 500) console.error("server error:", e);
      return send(res, status, {
        error: {
          code: e instanceof HttpError ? e.code : "internal",
          message: status >= 500 ? "internal error" : e.message,
          correlationId,
        },
      });
    } finally {
      app.metrics.latencyTotalMs += Date.now() - started;
    }
  };
}

export function startServer(config = loadConfig()) {
  const app = new SafePhoneServer(config);
  const handler = createHttpHandler(app);
  let server;
  if (config.tlsCert && config.tlsKey) {
    server = createHttpsServer({
      cert: readFileSync(config.tlsCert),
      key: readFileSync(config.tlsKey),
    }, handler);
  } else {
    server = createHttpServer(handler);
  }
  if (config.workerEnabled) app.startWorker();
  app.startBackupScheduler();
  app.recoverStaleJobs();
  return new Promise((resolve) => {
    server.listen(config.port, config.host, () => {
      resolve({ app, server, port: server.address().port });
    });
  });
}
