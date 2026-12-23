/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Disaster Recovery & Business Continuity (Phase 37).
// Shared structured BCDR data (risk register, service criticality,
// recovery objectives) used by the web DR dashboard and imported by
// the self-hosted server, so both report the same facts.
// Honest limits: single-node SQLite, no multi-node HA, no object-lock
// immutability on a local filesystem, recovery points are full-backup
// snapshots (no point-in-time recovery). Measured RPO/RTO come only
// from recorded drills, never from this file.
// Server-URL validation mirrors fleet.ts validateServerUrl exactly
// (kept inline so the Node server can import this module directly;
// parity is covered by web tests).
export function validateDrServerUrl(input: string): string {
  const trimmed = input.trim().replace(/\/+$/, "");
  let url: URL;
  try { url = new URL(trimmed); } catch {
    throw new Error("invalid server URL");
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") {
    throw new Error("server URL must start with https:// (or http:// for localhost)");
  }
  const local = ["localhost", "127.0.0.1", "::1"].includes(url.hostname);
  if (url.protocol === "http:" && !local) {
    throw new Error(
      "refusing plain http to a remote server — use https so your " +
      "password and token are encrypted");
  }
  if (url.username || url.password) {
    throw new Error("do not put credentials in the server URL");
  }
  return trimmed;
}

export const DR_VERSION = "1.0.0";
export const DR_LIMITATIONS =
  "Single-node architecture: no multi-node high availability, no " +
  "database replication, no point-in-time recovery. Backups are " +
  "full snapshots with application-level retention locks — a local " +
  "filesystem does not enforce object-lock immutability. RPO/RTO " +
  "values are shown only from measured recovery drills.";

export interface RiskEntry {
  id: string; scenario: string; severity: string; likelihood: string;
  impact: string; mitigation: string; recovery: string;
}

export const RISK_REGISTER: RiskEntry[] = [
  ["R-01", "Server failure", "high", "medium",
    "All central services unavailable; local tools keep working",
    "Restart policy (compose/systemd), health checks, backups",
    "Restart service; if host lost, restore latest backup on new host (runbook 1)"],
  ["R-02", "Database corruption", "critical", "low",
    "Tenant data unreadable or inconsistent",
    "WAL mode, integrity checks, encrypted verified backups",
    "Quarantine corrupt DB, restore verified backup (runbook 2)"],
  ["R-03", "Storage failure", "critical", "low",
    "Database and local backups lost together",
    "Offsite backup copy, retention, integrity manifests",
    "Restore from offsite copy (runbook 3)"],
  ["R-04", "Network outage", "medium", "medium",
    "Devices cannot sync; local analysis unaffected",
    "Offline-first design, pending sync queue with idempotency",
    "Queue retries after connectivity returns (runbook 7)"],
  ["R-05", "API outage", "high", "medium",
    "Fleet/policy/sync unavailable",
    "Health/readiness endpoints, circuit breaker, restart policy",
    "Restart API, verify /ready, check audit (runbook 5)"],
  ["R-06", "Authentication service outage", "high", "low",
    "No new logins; existing local tools unaffected",
    "Auth is in-process (no external IdP dependency)",
    "Restore service; sessions re-issued after login (runbook 5)"],
  ["R-07", "Worker failure", "medium", "medium",
    "Queued jobs stall",
    "Worker heartbeat, stale-job recovery, bounded retries",
    "Restart worker; stale jobs re-queued automatically (runbook 6)"],
  ["R-08", "Power interruption", "medium", "medium",
    "Unclean shutdown; possible WAL recovery on start",
    "WAL journaling, graceful shutdown handler, backups",
    "Start service, run integrity check (runbook 1)"],
  ["R-09", "Deployment failure", "high", "medium",
    "Broken version serving traffic",
    "Pre-deploy checkpoint backup, health validation, manual approval",
    "Roll back to pre-deploy backup + previous version (runbook 9)"],
  ["R-10", "Configuration corruption", "medium", "low",
    "Server refuses to start or misbehaves",
    "Env-only config, deployment validator, config in backup manifest",
    "Restore known-good env, validate, restart (runbook 9)"],
  ["R-11", "Credential compromise", "critical", "medium",
    "Unauthorized tenant/device access",
    "Hashed credentials, lockout, revocation, audit trail",
    "Revoke sessions/devices/tokens, rotate secrets (runbook 8)"],
  ["R-12", "Ransomware / destructive incident", "critical", "low",
    "Database and backups encrypted or deleted",
    "Encrypted backups, retention lock, offsite copy, separate delete credential",
    "Isolate host, restore verified offsite backup (runbook 10)"],
  ["R-13", "Accidental deletion", "high", "medium",
    "Tenant records or backups removed",
    "Retention policy protects latest backup, deletion needs reason + separate credential",
    "Restore from recovery point; tenant-scoped recovery (runbook 11)"],
  ["R-14", "Software update failure", "high", "low",
    "Untrusted or broken update applied",
    "Signed update manifest verification, downgrade protection",
    "Reject update; roll back per runbook 9"],
].map(([id, scenario, severity, likelihood, impact, mitigation, recovery]) =>
  ({ id, scenario, severity, likelihood, impact, mitigation, recovery }));

export interface ServiceEntry {
  name: string; criticality: "critical" | "important" | "non-critical";
  dependsOn: string[]; recoveryPriority: number; offlineBehavior: string;
}

export const SERVICE_CATALOG: ServiceEntry[] = [
  { name: "Local security analysis (Android/Web)", criticality: "critical",
    dependsOn: [], recoveryPriority: 1,
    offlineBehavior: "Fully available offline; no server needed" },
  { name: "Authentication & authorization", criticality: "critical",
    dependsOn: ["Database"], recoveryPriority: 2,
    offlineBehavior: "Local identity tools work; server login unavailable" },
  { name: "Database (SQLite)", criticality: "critical",
    dependsOn: ["Storage"], recoveryPriority: 2,
    offlineBehavior: "Server data unavailable; local data unaffected" },
  { name: "Backend API", criticality: "critical",
    dependsOn: ["Database", "Authentication & authorization"],
    recoveryPriority: 3,
    offlineBehavior: "Fleet sync queued on devices" },
  { name: "Enterprise administration", criticality: "important",
    dependsOn: ["Backend API"], recoveryPriority: 4,
    offlineBehavior: "Local enterprise workspace remains usable" },
  { name: "Device fleet communication", criticality: "important",
    dependsOn: ["Backend API"], recoveryPriority: 4,
    offlineBehavior: "Pending sync queue; stale policy expires safely" },
  { name: "Background workers", criticality: "important",
    dependsOn: ["Database"], recoveryPriority: 5,
    offlineBehavior: "Jobs stay queued; bounded retry on recovery" },
  { name: "Threat intelligence storage", criticality: "important",
    dependsOn: [], recoveryPriority: 5,
    offlineBehavior: "Imported datasets remain available locally" },
  { name: "Forensic evidence storage", criticality: "important",
    dependsOn: ["Storage"], recoveryPriority: 5,
    offlineBehavior: "Local cases unaffected; server evidence in backups" },
  { name: "Web/PWA hosting", criticality: "non-critical",
    dependsOn: [], recoveryPriority: 6,
    offlineBehavior: "Offline preview/PWA shell keeps working" },
];

export const RECOVERY_OBJECTIVES = {
  // Targets are planning assumptions, NOT measured guarantees.
  targetRpoHours: 24,
  targetRtoHours: 4,
  maximumTolerableDowntimeHours: 24,
  retention: "Keep at least 7 backups and 30 days (configurable); " +
    "latest backup is never auto-deleted",
  assumptions: [
    "Single server, operator available to run restore commands",
    "Backup key and offsite copy survive the incident",
    "Measured values come only from recorded drills",
  ],
};

export interface BackupLike {
  file: string; createdAt: string; bytes: number; encrypted: boolean;
  kind?: string; status?: string;
}
export interface DrillLike {
  kind: string; status: string; durationMs: number; createdAt: string;
}

export interface DrSummary {
  backups: number; latestBackupAt: string | null;
  backupAgeHours: number | null; encryptedBackups: number;
  drills: number; successfulDrills: number;
  measuredRtoMs: number | null; measuredRpoHours: number | null;
  readiness: { check: string; ok: boolean; detail: string }[];
}

export function summarizeDr(
  backups: BackupLike[], drills: DrillLike[], nowMs: number,
  opts: { integrityOk?: boolean; auditOk?: boolean;
    schedulerEnabled?: boolean; offsiteConfigured?: boolean } = {},
): DrSummary {
  const ok = backups.filter((b) => b.status !== "failed");
  const latest = ok.length
    ? ok.reduce((a, b) => (a.createdAt > b.createdAt ? a : b)) : null;
  const ageH = latest
    ? Math.max(0, (nowMs - Date.parse(latest.createdAt)) / 3600e3) : null;
  const goodDrills = drills.filter((d) => d.status === "succeeded");
  const readiness = [
    { check: "At least one backup exists", ok: ok.length > 0,
      detail: `${ok.length} backup(s)` },
    { check: "Latest backup within target RPO",
      ok: ageH !== null && ageH <= RECOVERY_OBJECTIVES.targetRpoHours,
      detail: ageH === null ? "no backup"
        : `age ${ageH.toFixed(1)}h, target ${RECOVERY_OBJECTIVES.targetRpoHours}h` },
    { check: "Backups encrypted",
      ok: ok.length > 0 && ok.every((b) => b.encrypted),
      detail: `${ok.filter((b) => b.encrypted).length}/${ok.length} encrypted` },
    { check: "Restore drill succeeded", ok: goodDrills.length > 0,
      detail: `${goodDrills.length}/${drills.length} drill(s) succeeded` },
    { check: "Database integrity", ok: opts.integrityOk === true,
      detail: opts.integrityOk === undefined ? "not checked"
        : opts.integrityOk ? "integrity_check ok" : "integrity_check FAILED" },
    { check: "Audit chain", ok: opts.auditOk === true,
      detail: opts.auditOk === undefined ? "not checked"
        : opts.auditOk ? "hash chain ok" : "hash chain BROKEN" },
    { check: "Scheduled backups enabled",
      ok: opts.schedulerEnabled === true,
      detail: opts.schedulerEnabled ? "scheduler on" : "scheduler off/unset" },
    { check: "Offsite backup copy configured",
      ok: opts.offsiteConfigured === true,
      detail: opts.offsiteConfigured ? "configured" : "not configured" },
  ];
  return {
    backups: ok.length,
    latestBackupAt: latest?.createdAt ?? null,
    backupAgeHours: ageH,
    encryptedBackups: ok.filter((b) => b.encrypted).length,
    drills: drills.length, successfulDrills: goodDrills.length,
    // Measured RTO: slowest successful drill is the honest bound.
    measuredRtoMs: goodDrills.length
      ? Math.max(...goodDrills.map((d) => d.durationMs)) : null,
    // Measured RPO bound: age of latest recovery point right now.
    measuredRpoHours: ageH,
    readiness,
  };
}

/** Pending offline sync queue: never silently discards items.
 *  Conflicts and failures stay queued with their error recorded. */
export interface PendingItem {
  idempotencyKey: string; kind: string; body: unknown;
  queuedAt: string; attempts: number; lastError: string | null;
  conflict: boolean;
}
export interface QueueStorage {
  load(): PendingItem[]; save(items: PendingItem[]): void;
}
export class PendingSyncQueue {
  private items: PendingItem[];
  private storage: QueueStorage;
  private maxAttempts: number;
  constructor(storage: QueueStorage, maxAttempts = 5) {
    this.storage = storage;
    this.maxAttempts = maxAttempts;
    this.items = storage.load();
  }
  get size(): number { return this.items.length; }
  list(): PendingItem[] { return [...this.items]; }
  enqueue(kind: string, body: unknown, idempotencyKey: string): PendingItem {
    const existing = this.items.find(
      (i) => i.idempotencyKey === idempotencyKey);
    if (existing) return existing; // dedup, never duplicate
    const item: PendingItem = {
      idempotencyKey, kind, body, queuedAt: new Date().toISOString(),
      attempts: 0, lastError: null, conflict: false,
    };
    this.items.push(item); this.storage.save(this.items);
    return item;
  }
  /** sender resolves {accepted, deduplicated, conflicts} like the
   *  server sync endpoint; throws on transport failure. */
  async flush(sender: (items: PendingItem[]) => Promise<{
    acceptedKeys: string[]; conflictKeys: string[];
  }>): Promise<{ sent: number; conflicts: number; remaining: number }> {
    const ready = this.items.filter(
      (i) => !i.conflict && i.attempts < this.maxAttempts);
    if (!ready.length) {
      return { sent: 0, conflicts: 0, remaining: this.items.length };
    }
    let result: { acceptedKeys: string[]; conflictKeys: string[] };
    try {
      result = await sender(ready);
    } catch (e) {
      for (const i of ready) {
        i.attempts += 1;
        i.lastError = e instanceof Error ? e.message : String(e);
      }
      this.storage.save(this.items);
      return { sent: 0, conflicts: 0, remaining: this.items.length };
    }
    const accepted = new Set(result.acceptedKeys);
    const conflicts = new Set(result.conflictKeys);
    let sent = 0;
    this.items = this.items.filter((i) => {
      if (accepted.has(i.idempotencyKey)) { sent += 1; return false; }
      if (conflicts.has(i.idempotencyKey)) {
        i.conflict = true;
        i.lastError = "server already has different data for this key";
      }
      return true; // conflicts/failures are kept, never discarded
    });
    this.storage.save(this.items);
    return { sent, conflicts: conflicts.size, remaining: this.items.length };
  }
}

type FetchFn = (url: string, init?: RequestInit) => Promise<Response>;

/** DR dashboard client: connects only to the user's own server,
 *  token in memory only, no network until explicitly connected. */
export class DrClient {
  baseUrl: string;
  private token: string | null = null;
  private fetchFn: FetchFn;
  constructor(baseUrl: string, fetchFn?: FetchFn) {
    this.baseUrl = validateDrServerUrl(baseUrl);
    this.fetchFn = fetchFn ?? ((u, i) => fetch(u, i));
  }
  get connected(): boolean { return this.token !== null; }
  private async request(path: string, init: RequestInit = {}):
      Promise<Record<string, unknown>> {
    const res = await this.fetchFn(this.baseUrl + path, {
      ...init,
      headers: {
        "content-type": "application/json",
        ...(this.token ? { authorization: `Bearer ${this.token}` } : {}),
        ...(init.headers || {}),
      },
    });
    const data = await res.json().catch(() => ({})) as
      Record<string, unknown>;
    if (!res.ok) {
      const err = data.error as { message?: string } | undefined;
      throw new Error(err?.message || `server error ${res.status}`);
    }
    return data;
  }
  async login(username: string, password: string): Promise<void> {
    const data = await this.request("/api/auth/login", {
      method: "POST", body: JSON.stringify({ username, password }),
    });
    this.token = String(data.token || "");
    if (!this.token) throw new Error("server did not return a token");
  }
  disconnect(): void { this.token = null; }
  async status(): Promise<Record<string, unknown>> {
    return this.request("/api/admin/bcdr");
  }
  async runDrill(): Promise<Record<string, unknown>> {
    return this.request("/api/admin/bcdr/drill", { method: "POST" });
  }
  async createBackup(): Promise<Record<string, unknown>> {
    return this.request("/api/admin/backup", { method: "POST" });
  }
}
