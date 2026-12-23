#!/usr/bin/env node
/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// SafePhone BD self-hosted server entry point (Phase 36).
// Usage:
//   safephone-server.mjs serve          start API server (+ in-process worker)
//   safephone-server.mjs worker         run only the job worker loop
//   safephone-server.mjs backup         create a backup, print manifest JSON
//   safephone-server.mjs verify-backup <file>
//   safephone-server.mjs drill          backup+verify+restore drill
//   safephone-server.mjs integrity      database integrity check
//   safephone-server.mjs bcdr-status    BCDR status JSON
//   safephone-server.mjs retention      enforce backup retention
//   safephone-server.mjs restore <file> restore backup over the DB
//                                       (server must be stopped; the
//                                       current DB is kept as .pre-restore)
// Configuration is environment-only; see docs/ENVIRONMENT_CONFIGURATION.md.
import { existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { join, basename } from "node:path";
import {
  SafePhoneServer, loadConfig, startServer,
} from "../src/app.mjs";
import {
  sha256hex, decryptBackup,
} from "../src/util.mjs";

const [command, arg] = process.argv.slice(2);
const config = loadConfig();

async function main() {
  if (command === "serve" || command === undefined) {
    const { app, server, port } = await startServer(config);
    for (const signal of ["SIGTERM", "SIGINT"]) {
      process.on(signal, () => {
        console.log(`${signal}: graceful shutdown (drain + checkpoint)`);
        app.gracefulShutdown();
        server.close(() => { app.store.close(); process.exit(0); });
        setTimeout(() => process.exit(0), 5000).unref();
      });
    }
    console.log(
      `SafePhone BD server v2.0.0 listening on ${config.host}:${port}` +
      `${config.tlsCert ? " (TLS)" : " (HTTP — put a TLS reverse proxy in front)"}`);
    return;
  }
  if (command === "worker") {
    const app = new SafePhoneServer({ ...config, workerEnabled: false });
    console.log("SafePhone BD worker loop started (Ctrl+C to stop)");
    setInterval(() => {
      const n = app.processJobsOnce(20);
      if (n) console.log(`processed ${n} job(s)`);
    }, 1000);
    return;
  }
  if (command === "backup") {
    const app = new SafePhoneServer(config);
    console.log(JSON.stringify(app.createBackup("cli"), null, 2));
    app.store.close();
    return;
  }
  if (command === "verify-backup") {
    if (!arg) throw new Error("usage: verify-backup <file>");
    const app = new SafePhoneServer(config);
    console.log(JSON.stringify(app.verifyBackup(arg), null, 2));
    app.store.close();
    return;
  }
  if (command === "drill") {
    const app = new SafePhoneServer(config);
    console.log(JSON.stringify(app.runDrill("cli"), null, 2));
    app.store.close();
    return;
  }
  if (command === "integrity") {
    const app = new SafePhoneServer(config);
    const result = app.store.integrityCheck();
    console.log(JSON.stringify(result, null, 2));
    app.store.close();
    if (!result.ok) process.exit(1);
    return;
  }
  if (command === "bcdr-status") {
    const app = new SafePhoneServer(config);
    console.log(JSON.stringify(app.bcdrStatus(), null, 2));
    app.store.close();
    return;
  }
  if (command === "retention") {
    const app = new SafePhoneServer(config);
    console.log(JSON.stringify(
      { deleted: app.enforceRetention("cli") }, null, 2));
    app.store.close();
    return;
  }
  if (command === "restore") {
    if (!arg) throw new Error("usage: restore <file>");
    const safe = basename(arg);
    const path = join(config.backupDir, safe);
    const manifest = JSON.parse(readFileSync(`${path}.json`, "utf8"));
    const bytes = readFileSync(path);
    if (sha256hex(bytes) !== manifest.sha256) {
      throw new Error("backup checksum mismatch — restore refused");
    }
    let plain = bytes;
    if (manifest.encrypted) {
      if (!config.backupKey) {
        throw new Error("SAFEPHONE_BACKUP_KEY required for encrypted backup");
      }
      plain = decryptBackup(bytes, config.backupKey);
    }
    const { verifyDatabaseFile } = await import("../src/bcdr.mjs");
    const tmpCheck = `${config.dbPath}.restore-check`;
    writeFileSync(tmpCheck, plain, { mode: 0o600 });
    const verification = verifyDatabaseFile(tmpCheck);
    if (!verification.ok) {
      throw new Error(
        `restored database failed integrity (${verification.integrity})` +
        " — restore refused, live DB untouched");
    }
    if (existsSync(config.dbPath)) {
      renameSync(config.dbPath, `${config.dbPath}.pre-restore`);
    }
    renameSync(tmpCheck, config.dbPath);
    console.log(
      `restored ${safe} -> ${config.dbPath} ` +
      "(previous DB kept as .pre-restore; start the server to verify)");
    return;
  }
  console.error(`unknown command: ${command}`);
  process.exit(2);
}

main().catch((e) => {
  console.error(`error: ${e.message}`);
  process.exit(1);
});
