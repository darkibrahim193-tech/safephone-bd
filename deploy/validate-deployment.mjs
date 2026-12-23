#!/usr/bin/env node
/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Deployment validation: checks config files statically and, when
// SAFEPHONE_URL is set, probes a running instance's /health and
// /ready. Exits non-zero on any failure. No changes are made.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dirname, "..");
let failures = 0;
const check = (name, cond) => {
  console.log(`${cond ? "OK  " : "FAIL"} ${name}`);
  if (!cond) failures += 1;
};

for (const f of ["Dockerfile", "docker-compose.yml", ".env.example",
  "server/bin/safephone-server.mjs", "deploy/Caddyfile.example"]) {
  check(`exists: ${f}`, existsSync(join(root, f)));
}
const compose = readFileSync(join(root, "docker-compose.yml"), "utf8");
check("compose binds API to localhost only",
  compose.includes("127.0.0.1:8787:8787"));
check("compose runs non-root", compose.includes('user: "10001:10001"'));
check("compose read-only rootfs", compose.includes("read_only: true"));
check("compose drops capabilities", compose.includes("cap_drop"));
const dockerfile = readFileSync(join(root, "Dockerfile"), "utf8");
check("dockerfile non-root USER", dockerfile.includes("USER safephone"));
check("dockerfile healthcheck", dockerfile.includes("HEALTHCHECK"));
if (existsSync(join(root, ".env"))) {
  const env = readFileSync(join(root, ".env"), "utf8");
  check(".env bootstrap token replaced",
    !env.includes("CHANGE_ME") &&
    /SAFEPHONE_BOOTSTRAP_TOKEN=\S{16,}/.test(env));
} else {
  console.log("NOTE no .env yet — copy .env.example and fill it in");
}

const url = process.env.SAFEPHONE_URL;
if (url) {
  for (const path of ["/health", "/ready"]) {
    try {
      const res = await fetch(url.replace(/\/$/, "") + path);
      check(`live ${path} -> ${res.status}`, res.ok);
    } catch (e) {
      check(`live ${path} reachable (${e.message})`, false);
    }
  }
} else {
  console.log("NOTE set SAFEPHONE_URL to probe a running instance");
}
process.exit(failures ? 1 : 0);
