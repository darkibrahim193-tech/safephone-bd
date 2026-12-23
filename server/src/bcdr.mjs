/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// BCDR helpers (Phase 37): circuit breaker, backup retention
// selection, standalone database-file verification.
// Honest limits: retention locks are application-level policy on a
// local filesystem, NOT storage-enforced object-lock immutability.
import { DatabaseSync } from "node:sqlite";

/** Bounded circuit breaker for dependency calls (e.g. offsite copy).
 *  Opens after consecutive failures, half-opens after cooldown.
 *  Prevents infinite retry loops and cascading failure. */
export class CircuitBreaker {
  constructor({ failureThreshold = 3, cooldownMs = 60000 } = {}) {
    this.failureThreshold = failureThreshold;
    this.cooldownMs = cooldownMs;
    this.failures = 0;
    this.openedAt = null;
  }
  get state() {
    if (this.openedAt === null) return "closed";
    return Date.now() - this.openedAt >= this.cooldownMs
      ? "half-open" : "open";
  }
  async run(fn) {
    if (this.state === "open") {
      throw new Error("circuit breaker open — dependency calls paused");
    }
    try {
      const out = await fn();
      this.failures = 0; this.openedAt = null;
      return out;
    } catch (e) {
      this.failures += 1;
      if (this.failures >= this.failureThreshold) {
        this.openedAt = Date.now();
      }
      throw e;
    }
  }
}

/** Which backups may retention delete? Never the latest, never a
 *  retention-locked or failed/quarantined record, only beyond the
 *  keep-count AND older than max age. Pure function, unit-tested. */
export function retentionCandidates(backups, {
  keepCount = 7, maxAgeDays = 30, nowMs = Date.now(),
} = {}) {
  const ok = backups
    .filter((b) => b.status === "succeeded" && !b.deletedAt)
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  return ok.slice(Math.max(keepCount, 1)).filter((b) => {
    if (b.retentionLockUntil &&
        Date.parse(b.retentionLockUntil) > nowMs) return false;
    return nowMs - Date.parse(b.createdAt) > maxAgeDays * 86400e3;
  });
}

/** Open a database file read-only-ish and verify integrity +
 *  tenant inventory. Used for corruption detection and restore
 *  verification without touching the live database. */
export function verifyDatabaseFile(path) {
  let db;
  try {
    db = new DatabaseSync(path, { readOnly: true });
  } catch (e) {
    return { ok: false, integrity: `open failed: ${e.message}` };
  }
  try {
    const integrity = db.prepare("PRAGMA integrity_check").get()
      ?.integrity_check ?? "unknown";
    const fk = db.prepare("PRAGMA foreign_key_check").all().length;
    const tables = db.prepare(
      "SELECT name FROM sqlite_master WHERE type='table'").all()
      .map((r) => r.name);
    const counts = {};
    for (const t of ["users", "organizations", "members", "devices",
      "sync_items", "audit"]) {
      if (tables.includes(t)) {
        counts[t] = db.prepare(`SELECT COUNT(*) n FROM ${t}`).get().n;
      }
    }
    const orgIds = tables.includes("organizations")
      ? db.prepare("SELECT id FROM organizations ORDER BY id").all()
        .map((r) => r.id) : [];
    const schemaRow = tables.includes("meta")
      ? db.prepare(
        "SELECT value FROM meta WHERE key='schema_version'").get()
      : null;
    return {
      ok: integrity === "ok" && fk === 0, integrity,
      foreignKeyViolations: fk, counts, organizationIds: orgIds,
      schemaVersion: schemaRow ? Number(schemaRow.value) : null,
    };
  } catch (e) {
    return { ok: false, integrity: `check failed: ${e.message}` };
  } finally { try { db.close(); } catch { /* ignore */ } }
}

/** Exponential backoff with cap — bounded retries, no hot loops. */
export function retryDelayMs(attempt, baseMs = 1000, capMs = 60000) {
  return Math.min(capMs, baseMs * 2 ** Math.max(0, attempt - 1));
}
