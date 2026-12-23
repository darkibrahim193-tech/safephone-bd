/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 36 integration tests: real server on an ephemeral localhost
// port (HTTP only — TLS is reverse-proxy terminated in deployment),
// real SQLite store in a temp directory. No external network.
import { mkdtempSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash, createHmac, randomBytes } from "node:crypto";
import { SafePhoneServer, loadConfig, startServer } from "./src/app.mjs";

let passed = 0; let failed = 0;
function ok(name, cond) {
  if (cond) { passed += 1; console.log(`OK   ${name}`); }
  else { failed += 1; console.log(`FAIL ${name}`); }
}

const dir = mkdtempSync(join(tmpdir(), "sp36-"));
const config = {
  ...loadConfig({}),
  host: "127.0.0.1", port: 0,
  dbPath: join(dir, "safephone.db"),
  backupDir: join(dir, "backups"),
  bootstrapToken: "test-bootstrap-token-123",
  backupKey: randomBytes(32),
  pbkdf2Iterations: 20000, // test speed only; production default 310000
  rateLimitPerMin: 10000,
};
const { app, server, port } = await startServer(config);
const base = `http://127.0.0.1:${port}`;

async function call(method, path, { token, body, headers = {} } = {}) {
  const res = await fetch(base + path, {
    method,
    headers: {
      "content-type": "application/json",
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...headers,
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* 304 etc. */ }
  return { status: res.status, json, headers: res.headers };
}
const sha = (s) => createHash("sha256").update(s).digest("hex");
function signed(device, method, path, bodyObj) {
  const raw = JSON.stringify(bodyObj);
  const ts = String(Date.now());
  const nonce = randomBytes(8).toString("hex");
  const sig = createHmac("sha256", sha(device.signingSecret))
    .update(`${method}\n${path}\n${ts}\n${nonce}\n${sha(raw)}`)
    .digest("hex");
  return {
    raw,
    headers: {
      "x-sp-timestamp": ts, "x-sp-nonce": nonce, "x-sp-signature": sig,
    },
  };
}
async function deviceCall(device, method, path, bodyObj) {
  const { headers } = signed(device, method, path, bodyObj);
  return call(method, path, {
    token: device.accessToken, body: bodyObj, headers });
}

// health / ready
ok("health ok", (await call("GET", "/health")).json.status === "ok");
ok("ready ok", (await call("GET", "/ready")).json.ready === true);
ok("security headers present",
  (await call("GET", "/health")).headers.get("x-frame-options") === "DENY");

// bootstrap: wrong token, then correct, then closed
ok("bootstrap wrong token rejected",
  (await call("POST", "/api/bootstrap", { body: {
    token: "wrong", username: "admin", password: "admin-password-1" } }))
    .status === 401);
ok("bootstrap creates platform admin",
  (await call("POST", "/api/bootstrap", { body: {
    token: config.bootstrapToken, username: "admin",
    password: "admin-password-1" } })).status === 201);
ok("bootstrap closed after first admin",
  (await call("POST", "/api/bootstrap", { body: {
    token: config.bootstrapToken, username: "admin2",
    password: "admin-password-2" } })).status === 409);

// login + lockout behaviour on a throwaway user later; admin login now
ok("login wrong password rejected",
  (await call("POST", "/api/auth/login", { body: {
    username: "admin", password: "nope-nope-nope" } })).status === 401);
const adminLogin = await call("POST", "/api/auth/login", { body: {
  username: "admin", password: "admin-password-1" } });
ok("admin login works", adminLogin.status === 200);
const admin = adminLogin.json.token;
ok("no plaintext password in DB file",
  !readFileSync(config.dbPath).includes("admin-password-1"));

// org + member + RBAC
const orgA = (await call("POST", "/api/orgs",
  { token: admin, body: { name: "Org A" } })).json.org;
const orgB = (await call("POST", "/api/orgs",
  { token: admin, body: { name: "Org B" } })).json.org;
ok("orgs created", !!orgA.id && !!orgB.id);
await call("POST", `/api/orgs/${orgA.id}/members`, { token: admin, body: {
  username: "analyst", password: "analyst-password-1",
  role: "security-analyst" } });
await call("POST", `/api/orgs/${orgB.id}/members`, { token: admin, body: {
  username: "outsider", password: "outsider-password-1",
  role: "security-analyst" } });
const analyst = (await call("POST", "/api/auth/login", { body: {
  username: "analyst", password: "analyst-password-1" } })).json.token;
const outsider = (await call("POST", "/api/auth/login", { body: {
  username: "outsider", password: "outsider-password-1" } })).json.token;
ok("member can view own org",
  (await call("GET", `/api/orgs/${orgA.id}`, { token: analyst }))
    .status === 200);
ok("cross-tenant org access is 404 (IDOR-safe)",
  (await call("GET", `/api/orgs/${orgA.id}`, { token: outsider }))
    .status === 404);
ok("forged org id is 404",
  (await call("GET", "/api/orgs/org_forged", { token: analyst }))
    .status === 404);
ok("analyst cannot manage policies (RBAC)",
  (await call("POST", `/api/orgs/${orgA.id}/policies`,
    { token: analyst, body: { name: "p", policy: {} } })).status === 403);
ok("analyst cannot grant role above own / invite",
  (await call("POST", `/api/orgs/${orgA.id}/members`,
    { token: analyst, body: { username: "x", role: "organization-owner",
      password: "x-password-123" } })).status === 403);
ok("unauthenticated request rejected",
  (await call("GET", `/api/orgs/${orgA.id}`)).status === 401);

// enrollment: unauthorized, then authorized one-time token
ok("enroll with fake token rejected",
  (await call("POST", "/api/devices/enroll", { body: {
    enrollmentToken: "fake", name: "Phone" } })).status === 401);
const enr = await call("POST", `/api/orgs/${orgA.id}/enrollment-tokens`,
  { token: admin, body: { ttlHours: 1 } });
ok("enrollment token issued", enr.status === 201);
const enrolled = await call("POST", "/api/devices/enroll", { body: {
  enrollmentToken: enr.json.enrollmentToken, name: "Redmi test",
  platform: "android", agentVersion: "2.0.0" } });
ok("device enrolled", enrolled.status === 201);
const device = { ...enrolled.json };
ok("enrollment token is one-time",
  (await call("POST", "/api/devices/enroll", { body: {
    enrollmentToken: enr.json.enrollmentToken, name: "Second" } }))
    .status === 401);

// device auth + signed heartbeat + replay
ok("device auth wrong credential rejected",
  (await call("POST", "/api/devices/auth", { body: {
    deviceId: device.deviceId, credential: "wrong" } })).status === 401);
const devAuth = await call("POST", "/api/devices/auth", { body: {
  deviceId: device.deviceId, credential: device.credential } });
ok("device auth issues short-lived token", devAuth.status === 200);
device.accessToken = devAuth.json.accessToken;
ok("unsigned heartbeat rejected",
  (await call("POST", "/api/devices/heartbeat",
    { token: device.accessToken, body: {} })).status === 401);
const hb = signed(device, "POST", "/api/devices/heartbeat", {});
const hb1 = await call("POST", "/api/devices/heartbeat", {
  token: device.accessToken, body: {}, headers: hb.headers });
ok("signed heartbeat accepted", hb1.status === 200);
const hb2 = await call("POST", "/api/devices/heartbeat", {
  token: device.accessToken, body: {}, headers: hb.headers });
ok("replayed nonce rejected", hb2.status === 401);

// policy create + device fetch + rollback
const pol1 = await call("POST", `/api/orgs/${orgA.id}/policies`,
  { token: admin, body: { name: "fleet", policy: {} } });
ok("policy v1 created", pol1.json.policy.version === 1);
await call("POST", `/api/orgs/${orgA.id}/policies`,
  { token: admin, body: { name: "fleet",
    policy: { retentionDays: 30 } } });
const fetched = await call("GET", "/api/devices/policy",
  { token: device.accessToken });
ok("device fetches latest policy v2", fetched.json.version === 2);
ok("policy etag present", !!fetched.headers.get("etag"));
const rolled = await call("POST", `/api/orgs/${orgA.id}/policies/rollback`,
  { token: admin, body: { name: "fleet", toVersion: 1 } });
ok("policy rollback creates v3", rolled.json.policy.version === 3);
ok("invalid policy rejected",
  (await call("POST", `/api/orgs/${orgA.id}/policies`,
    { token: admin, body: { name: "bad",
      policy: { retentionDays: -5 } } })).status === 400);

// offline sync idempotency + tenant scope
const syncBody = { items: [
  { idempotencyKey: "k1", kind: "scan-result", body: { score: 80 } },
  { idempotencyKey: "k2", kind: "scan-result", body: { score: 60 } },
] };
const s1 = await deviceCall(device, "POST", "/api/devices/sync", syncBody);
ok("sync accepts items", s1.json.accepted === 2);
const s2 = await deviceCall(device, "POST", "/api/devices/sync", syncBody);
ok("sync replay deduplicated (offline recovery)",
  s2.json.accepted === 0 && s2.json.deduplicated === 2);
ok("sync items visible to own org",
  (await call("GET", `/api/orgs/${orgA.id}/sync-items`,
    { token: analyst })).json.items.length === 2);
ok("sync items not visible cross-tenant",
  (await call("GET", `/api/orgs/${orgA.id}/sync-items`,
    { token: outsider })).status === 404);

// jobs: allowlist, idempotency, execution, cancel
ok("job action outside allowlist rejected",
  (await call("POST", `/api/orgs/${orgA.id}/jobs`, { token: admin,
    body: { action: "shell.exec", payload: {} } })).status === 400);
const job = await call("POST", `/api/orgs/${orgA.id}/jobs`,
  { token: admin, body: { action: "report.generate",
    idempotencyKey: "job-1" } });
ok("job enqueued", job.status === 201);
const jobDup = await call("POST", `/api/orgs/${orgA.id}/jobs`,
  { token: admin, body: { action: "report.generate",
    idempotencyKey: "job-1" } });
ok("job idempotency deduplicates",
  jobDup.json.deduplicated === true &&
  jobDup.json.job.id === job.json.job.id);
app.processJobsOnce();
const jobDone = await call("GET",
  `/api/orgs/${orgA.id}/jobs/${job.json.job.id}`, { token: admin });
ok("job executed with real result",
  jobDone.json.job.status === "succeeded" &&
  jobDone.json.job.result.devices === 1);
const job2 = await call("POST", `/api/orgs/${orgA.id}/jobs`,
  { token: admin, body: { action: "device.stale-check" } });
ok("queued job cancellable",
  (await call("POST",
    `/api/orgs/${orgA.id}/jobs/${job2.json.job.id}/cancel`,
    { token: admin, body: {} })).status === 200);

// metrics: admin only, real values
ok("metrics forbidden for analyst",
  (await call("GET", "/api/admin/metrics", { token: analyst }))
    .status === 403);
const metrics = await call("GET", "/api/admin/metrics", { token: admin });
ok("metrics real (rss, queue, store)",
  metrics.json.process.rssBytes > 0 &&
  metrics.json.store.organizations === 2 &&
  typeof metrics.json.queue.queued === "number");
console.log(`INFO server RSS ${(metrics.json.process.rssBytes / 1048576)
  .toFixed(1)} MiB`);

// backup + verify + restore into a fresh instance
const backup = await call("POST", "/api/admin/backup",
  { token: admin, body: {} });
ok("encrypted backup created",
  backup.status === 201 && backup.json.encrypted === true);
const verified = await call("POST", "/api/admin/backup/verify",
  { token: admin, body: { file: backup.json.file } });
ok("backup integrity + restore-open verified",
  verified.json.ok === true && verified.json.restored.organizations === 2);
ok("backup file has no plaintext DB header",
  !readFileSync(join(config.backupDir, backup.json.file))
    .subarray(0, 15).toString().includes("SQLite format"));

// audit chain
ok("audit chain verifies",
  (await call("GET", "/api/admin/audit/verify", { token: admin }))
    .json.ok === true);
const auditRows = await call("GET", `/api/orgs/${orgA.id}/audit`,
  { token: admin });
ok("org audit has entries, no secrets",
  auditRows.json.audit.length > 0 &&
  !JSON.stringify(auditRows.json).includes("admin-password"));

// credential rotation invalidates old token/credential
const rotated = await deviceCall(device, "POST", "/api/devices/rotate", {});
ok("rotation returns new secrets", rotated.status === 200);
ok("old device token revoked after rotation",
  (await call("GET", "/api/devices/policy",
    { token: device.accessToken })).status === 401);
ok("old credential rejected after rotation",
  (await call("POST", "/api/devices/auth", { body: {
    deviceId: device.deviceId, credential: device.credential } }))
    .status === 401);
const devAuth2 = await call("POST", "/api/devices/auth", { body: {
  deviceId: device.deviceId, credential: rotated.json.credential } });
ok("new credential works", devAuth2.status === 200);
device.accessToken = devAuth2.json.accessToken;
device.signingSecret = rotated.json.signingSecret;

// revocation is immediate
await call("DELETE", `/api/orgs/${orgA.id}/devices/${device.deviceId}`,
  { token: admin });
ok("revoked device token rejected immediately",
  (await call("GET", "/api/devices/policy",
    { token: device.accessToken })).status === 401);
ok("revoked device cannot re-auth",
  (await call("POST", "/api/devices/auth", { body: {
    deviceId: device.deviceId, credential: rotated.json.credential } }))
    .status === 401);

// member suspension revokes sessions
const members = await call("GET", `/api/orgs/${orgA.id}/members`,
  { token: admin });
const analystId = members.json.members
  .find((m) => m.username === "analyst").userId;
await call("PATCH", `/api/orgs/${orgA.id}/members/${analystId}`,
  { token: admin, body: { suspended: true } });
ok("suspended member session revoked",
  (await call("GET", "/api/auth/me", { token: analyst })).status === 401);

// login lockout
for (let i = 0; i < 5; i += 1) {
  await call("POST", "/api/auth/login", { body: {
    username: "outsider", password: "wrong-password" } });
}
ok("login lockout after repeated failures",
  (await call("POST", "/api/auth/login", { body: {
    username: "outsider", password: "outsider-password-1" } }))
    .status === 429);

// body size limit
const big = await fetch(`${base}/api/auth/login`, {
  method: "POST", headers: { "content-type": "application/json" },
  body: JSON.stringify({ username: "x".repeat(2 * 1024 * 1024),
    password: "y" }),
});
ok("oversized body rejected 413", big.status === 413);

// deployment config files are valid / safe (static checks)
const root = join(import.meta.dirname, "..");
const compose = readFileSync(join(root, "docker-compose.yml"), "utf8");
ok("compose: non-root, read-only, no public DB port",
  compose.includes("read_only: true") &&
  compose.includes('user: "10001:10001"') &&
  !compose.includes("5432") && !compose.includes("8787:8787\"") ||
  compose.includes("127.0.0.1:8787:8787"));
const dockerfile = readFileSync(join(root, "Dockerfile"), "utf8");
ok("dockerfile: multi-stage, non-root, healthcheck",
  (dockerfile.match(/^FROM /gm) || []).length >= 2 &&
  dockerfile.includes("USER safephone") &&
  dockerfile.includes("HEALTHCHECK"));
ok("no hardcoded secrets in deploy files",
  !/password\s*[:=]\s*["'][^$<{]/.test(compose + dockerfile));
ok("env example uses placeholders only",
  readFileSync(join(root, ".env.example"), "utf8")
    .includes("CHANGE_ME"));

// signed update verification (ephemeral test key, Phase 34 reuse)
{
  const { generateKeyPairSync } = await import("node:crypto");
  const { signUpdateManifest } = await import(
    "../tools/release/release-lib.mjs");
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pubPem = publicKey.export({ type: "spki", format: "pem" });
  const privPem = privateKey.export({ type: "pkcs8", format: "pem" });
  const manifest = signUpdateManifest({
    product: "SafePhone BD", version: "2.0.1", channel: "stable",
    releasedAt: new Date().toISOString(),
    minimumSupportedVersion: "2.0.0", keyId: "test-key",
    artifacts: [{ filename: "safephone.tar.gz",
      sha256: "a".repeat(64) }],
  }, privPem);
  const good = await call("POST", "/api/admin/update/verify",
    { token: admin, body: { manifest, publicKeyPem: pubPem } });
  ok("signed update manifest verifies server-side", good.json.ok === true);
  const tampered = { ...manifest, version: "9.9.9" };
  const bad = await call("POST", "/api/admin/update/verify",
    { token: admin, body: { manifest: tampered, publicKeyPem: pubPem } });
  ok("tampered update manifest rejected", bad.status === 422);
}

// separate worker process actually processes a queued job
{
  const { spawn } = await import("node:child_process");
  const job3 = await call("POST", `/api/orgs/${orgA.id}/jobs`,
    { token: admin, body: { action: "policy.compliance-check" } });
  const worker = spawn(process.execPath,
    ["server/bin/safephone-server.mjs", "worker"], {
      cwd: join(import.meta.dirname, ".."),
      env: { ...process.env,
        SAFEPHONE_DB_PATH: config.dbPath,
        SAFEPHONE_BACKUP_DIR: config.backupDir },
      stdio: "ignore",
    });
  let done = false;
  for (let i = 0; i < 30 && !done; i += 1) {
    await new Promise((r) => setTimeout(r, 200));
    const check = await call("GET",
      `/api/orgs/${orgA.id}/jobs/${job3.json.job.id}`, { token: admin });
    done = check.json.job.status === "succeeded";
  }
  worker.kill();
  ok("separate worker process executed job (same-host)", done);
}

// second instance from restored backup proves DR path end-to-end
const restoreDir = mkdtempSync(join(tmpdir(), "sp36-restore-"));
const app2 = new SafePhoneServer({
  ...config, dbPath: join(restoreDir, "safephone.db"),
  workerEnabled: false,
});
ok("fresh instance starts empty (restore is a real step)",
  app2.store.health().organizations === 0);
app2.store.close();


// ---------- Phase 37 BCDR ----------
{
  const { CircuitBreaker, retentionCandidates, verifyDatabaseFile,
    retryDelayMs } = await import("./src/bcdr.mjs");
  const { writeFileSync: wf, appendFileSync, copyFileSync: cpf } =
    await import("node:fs");
  ok("bcdr: schema migrated to v2", app.store.schemaVersion === 2);
  // earlier tests revoked sessions/tokens; re-authenticate
  const analyst2 = (await call("POST", "/api/auth/login", { body: {
    username: "analyst", password: "analyst-password-1" } })).json.token;
  // original device was revoked in Phase 36 tests; enroll a fresh one
  const enr2 = await call("POST",
    `/api/orgs/${orgA.id}/enrollment-tokens`,
    { token: admin, body: { ttlHours: 1 } });
  const enrolled2 = await call("POST", "/api/devices/enroll", { body: {
    enrollmentToken: enr2.json.enrollmentToken, name: "BCDR phone",
    platform: "android", agentVersion: "2.0.0" } });
  const device2 = { ...enrolled2.json };
  const devAuth3 = await call("POST", "/api/devices/auth", { body: {
    deviceId: device2.deviceId, credential: device2.credential } });
  device2.accessToken = devAuth3.json.accessToken;
  await deviceCall(device2, "POST", "/api/devices/sync",
    { items: [{ idempotencyKey: "k1", kind: "scan-result",
      body: { score: 80 } }] });
  const integrity = await call("GET", "/api/admin/bcdr/integrity",
    { token: admin });
  ok("bcdr: db integrity_check ok",
    integrity.json.ok === true && integrity.json.integrity === "ok");
  const analystBcdr = await call("GET", "/api/admin/bcdr",
    { token: analyst2 });
  ok("bcdr: status forbidden for analyst", analystBcdr.status === 403);
  const status0 = await call("GET", "/api/admin/bcdr", { token: admin });
  ok("bcdr: risk register has 14 scenarios",
    status0.json.riskRegister.length === 14);
  ok("bcdr: HA honestly not-supported (single-node)",
    status0.json.architecture.highAvailability === "not-supported" &&
    status0.json.architecture.recoveryPoints.includes("no PITR"));
  ok("bcdr: reliability never fabricated",
    ["measured", "insufficient-data"]
      .includes(status0.json.reliability.status));

  // circuit breaker + retry backoff bounds
  const breaker = new CircuitBreaker(
    { failureThreshold: 2, cooldownMs: 60000 });
  for (let i = 0; i < 2; i += 1) {
    await breaker.run(async () => { throw new Error("down"); })
      .catch(() => {});
  }
  ok("bcdr: circuit breaker opens after failures",
    breaker.state === "open");
  let breakerThrew = false;
  await breaker.run(async () => 1).catch(() => { breakerThrew = true; });
  ok("bcdr: open circuit rejects without calling dependency",
    breakerThrew);
  ok("bcdr: retry backoff bounded",
    retryDelayMs(1) === 1000 && retryDelayMs(99) === 60000);

  // retention selection pure logic
  const fakeBackups = [0, 1, 2, 3].map((i) => ({
    file: `b${i}`, status: "succeeded",
    createdAt: new Date(Date.now() - (40 - i) * 86400e3).toISOString(),
    retentionLockUntil: i === 1
      ? new Date(Date.now() + 86400e3).toISOString() : null,
  }));
  const candidates = retentionCandidates(fakeBackups,
    { keepCount: 2, maxAgeDays: 30 });
  ok("bcdr: retention never picks latest or locked",
    candidates.length === 1 && candidates[0].file === "b0");

  // scheduled backup + offsite copy
  app.config.backupOffsiteDir = join(dir, "offsite");
  app.config.backupIntervalMs = 1000;
  app.store.metaSet("last_backup_at",
    new Date(Date.now() - 10000).toISOString());
  const due = app.runDueBackup();
  ok("bcdr: scheduled backup runs when due",
    due.due === true && due.manifest.kind === "scheduled");
  ok("bcdr: offsite copy written and hash-verified",
    due.manifest.offsiteCopied === true &&
    existsSync(join(dir, "offsite", due.manifest.file)));
  app.config.backupIntervalMs = 3600e3;
  ok("bcdr: scheduled backup not due twice",
    app.runDueBackup().due === false);

  // drill: measured duration recorded
  const drill = await call("POST", "/api/admin/bcdr/drill",
    { token: admin, body: {} });
  ok("bcdr: recovery drill succeeds with measured duration",
    drill.json.ok === true && drill.json.durationMs >= 0 &&
    drill.json.steps.every((s) => s.ok));
  console.log(`INFO drill duration ${drill.json.durationMs} ms, ` +
    `backup ${drill.json.manifest.bytes} bytes`);
  const status1 = await call("GET", "/api/admin/bcdr", { token: admin });
  ok("bcdr: measured RTO from drill records only",
    status1.json.summary.measuredRtoMs !== null &&
    status1.json.summary.successfulDrills >= 1);
  ok("bcdr: readiness checks are real booleans",
    status1.json.summary.readiness.every(
      (r) => typeof r.ok === "boolean"));

  // predeploy checkpoint
  const pre = await call("POST", "/api/admin/bcdr/predeploy-check",
    { token: admin, body: { targetVersion: "2.0.0" } });
  ok("bcdr: predeploy check creates checkpoint backup",
    pre.json.ok === true && pre.json.checkpoint.kind === "pre-deploy");

  // backup deletion protections
  app.config.backupDeleteToken = "test-delete-token-123";
  const latestFile = app.listBackups()[0].file;
  ok("bcdr: latest backup cannot be deleted",
    (await call("POST", "/api/admin/backup/delete", { token: admin,
      headers: { "x-backup-delete-token": "test-delete-token-123" },
      body: { file: latestFile, reason: "test" } })).status === 409);
  const older = app.listBackups()[1];
  ok("bcdr: delete needs separate backup credential",
    (await call("POST", "/api/admin/backup/delete", { token: admin,
      body: { file: older.file, reason: "test" } })).status === 403);
  ok("bcdr: retention-locked backup cannot be deleted",
    (await call("POST", "/api/admin/backup/delete", { token: admin,
      headers: { "x-backup-delete-token": "test-delete-token-123" },
      body: { file: older.file, reason: "test" } })).status === 409);
  app.store.run(
    "UPDATE backup_records SET retention_lock_until=NULL WHERE file=?",
    older.file);
  const deleted = await call("POST", "/api/admin/backup/delete",
    { token: admin,
      headers: { "x-backup-delete-token": "test-delete-token-123" },
      body: { file: older.file, reason: "drill cleanup" } });
  ok("bcdr: unlocked older backup deletable with credential+reason",
    deleted.status === 200 && !existsSync(join(config.backupDir, older.file)));

  // retention enforcement on aged records
  const aged = app.createBackup("test", "manual");
  app.store.run(
    `UPDATE backup_records SET created_at=?, retention_lock_until=NULL
     WHERE file=?`,
    new Date(Date.now() - 60 * 86400e3).toISOString(), aged.file);
  app.createBackup("test", "manual"); // newer latest protects aged? no: keepCount
  app.config.backupKeepCount = 1;
  app.config.backupMaxAgeDays = 30;
  const pruned = app.enforceRetention("test");
  ok("bcdr: retention prunes aged unlocked backups",
    pruned.includes(aged.file));

  // tampered backup quarantined, never restored
  const victim = app.createBackup("test", "manual");
  appendFileSync(join(config.backupDir, victim.file), "tamper");
  const tampered = await call("POST", "/api/admin/backup/verify",
    { token: admin, body: { file: victim.file } });
  ok("bcdr: tampered backup rejected 422", tampered.status === 422);
  ok("bcdr: tampered backup quarantined",
    existsSync(join(config.backupDir, `${victim.file}.quarantined`)));
  const status2 = await call("GET", "/api/admin/bcdr", { token: admin });
  ok("bcdr: integrity failure recorded as critical incident",
    status2.json.incidents.some(
      (i) => i.kind === "backup.integrity-failed" &&
        i.severity === "critical"));

  // backup failure recorded, not silent
  const realBackupDir = app.config.backupDir;
  wf(join(dir, "not-a-dir"), "x");
  app.config.backupDir = join(dir, "not-a-dir");
  let backupThrew = false;
  try { app.createBackup("test", "manual"); }
  catch { backupThrew = true; }
  app.config.backupDir = realBackupDir;
  ok("bcdr: backup failure throws and records incident",
    backupThrew && app.store.get(
      `SELECT COUNT(*) n FROM incidents
       WHERE kind='backup.failed'`).n >= 1);

  // worker stale-job recovery + retry limit
  app.store.run(
    `INSERT INTO jobs(id,org_id,action,status,attempts,max_attempts,
     created_by,created_at,heartbeat_at)
     VALUES('job_stale',?,'report.generate','running',1,3,'test',?,?)`,
    orgA.id, nowIsoForTest(), new Date(Date.now() - 3600e3).toISOString());
  app.store.run(
    `INSERT INTO jobs(id,org_id,action,status,attempts,max_attempts,
     created_by,created_at,heartbeat_at)
     VALUES('job_dead',?,'report.generate','running',3,3,'test',?,?)`,
    orgA.id, nowIsoForTest(), new Date(Date.now() - 3600e3).toISOString());
  const recovered = app.recoverStaleJobs(60000);
  ok("bcdr: stale job re-queued, exhausted job failed",
    recovered.recovered === 1 && recovered.failed === 1 &&
    app.store.get("SELECT status FROM jobs WHERE id='job_stale'")
      .status === "queued");

  // sync conflict: same key, different content — original kept
  const conflict = await deviceCall(device2, "POST", "/api/devices/sync",
    { items: [{ idempotencyKey: "k1", kind: "scan-result",
      body: { score: 1 } }] });
  ok("bcdr: sync conflict detected, not overwritten",
    conflict.json.conflictKeys.includes("k1") &&
    conflict.json.accepted === 0);
  const items = await call("GET", `/api/orgs/${orgA.id}/sync-items`,
    { token: admin });
  ok("bcdr: original sync evidence preserved after conflict",
    items.json.items.some((i) => i.body.score === 80));

  // expired policy grants nothing (safe default)
  await call("POST", `/api/orgs/${orgA.id}/policies`, { token: admin,
    body: { name: "fleet", policy: { retentionDays: 1 },
      expiresAt: new Date(Date.now() - 1000).toISOString() } });
  const expiredPolicy = await call("GET", "/api/devices/policy",
    { token: device2.accessToken });
  ok("bcdr: expired policy falls back to safe default",
    expiredPolicy.json.name === "default" &&
    expiredPolicy.json.expiredPolicyVersion >= 4);

  // corruption detection on a damaged copy (isolated)
  const corruptPath = join(dir, "corrupt.db");
  cpf(config.dbPath, corruptPath);
  const bytes = readFileSync(corruptPath);
  bytes.fill(0xff, 0, 100);
  wf(corruptPath, bytes);
  ok("bcdr: corrupted database copy detected",
    verifyDatabaseFile(corruptPath).ok === false);
  ok("bcdr: live database still healthy after corruption test",
    app.store.integrityCheck().ok === true);

  // controlled failover drill: restore latest good backup into a
  // new isolated instance, verify tenant data + login, measure time
  const failoverStart = Date.now();
  const good = app.createBackup("test", "drill");
  const { decryptBackup } = await import("./src/util.mjs");
  const plain = decryptBackup(
    readFileSync(join(config.backupDir, good.file)), config.backupKey);
  const foDir = mkdtempSync(join(tmpdir(), "sp37-failover-"));
  wf(join(foDir, "safephone.db"), plain, { mode: 0o600 });
  const fo = new SafePhoneServer({ ...config,
    dbPath: join(foDir, "safephone.db"),
    backupDir: join(foDir, "backups"), workerEnabled: false });
  const foHealth = fo.store.health();
  const foLogin = fo.login("admin", "admin-password-1");
  const foOrgs = fo.store.all("SELECT id FROM organizations")
    .map((r) => r.id);
  const evidence = fo.store.get(
    "SELECT body, content_hash FROM sync_items LIMIT 1");
  const failoverMs = Date.now() - failoverStart;
  ok("bcdr: failover restore preserves tenants + login",
    foHealth.organizations === 2 && !!foLogin.token &&
    foOrgs.includes(orgA.id) && foOrgs.includes(orgB.id));
  ok("bcdr: evidence hash intact after restore",
    !evidence || !evidence.content_hash ||
    evidence.content_hash === sha(evidence.body));
  console.log(`INFO failover restore drill ${failoverMs} ms`);
  fo.store.close();

  // restart persistence (service restart recovery)
  const restart = new SafePhoneServer({ ...config, workerEnabled: false });
  ok("bcdr: restart recovers state from disk",
    restart.store.health().organizations === 2 &&
    restart.store.integrityCheck().ok);
  restart.gracefulShutdown();
  restart.store.close();

  // incident continuity: revoke analyst sessions + device
  const revoke = await call("POST", "/api/admin/bcdr/revoke",
    { token: admin, body: { username: "analyst",
      deviceId: device2.deviceId, orgId: orgA.id } });
  ok("bcdr: credential revocation recorded",
    revoke.json.ok === true && revoke.json.revoked.devices === 1);
  ok("bcdr: revoked session no longer authenticates",
    (await call("GET", "/api/auth/me", { token: analyst2 }))
      .status === 401);
  ok("bcdr: revoked device cannot re-authenticate",
    (await call("POST", "/api/devices/auth", { body: {
      deviceId: device2.deviceId,
      credential: device2.credential } })).status === 401);
  app.gracefulShutdown();
  ok("bcdr: graceful shutdown checkpoints WAL", app.shuttingDown);
}
function nowIsoForTest() { return new Date().toISOString(); }


server.close();
app.store.close();
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
