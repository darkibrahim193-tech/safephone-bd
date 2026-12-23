/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Zero-dependency production build for the SafePhone BD web app.
// TypeScript is compiled with Node's built-in type stripping
// (module.stripTypeScriptTypes, Node >= 22.13) — no npm packages,
// nothing paid, reproducible offline. Output: web/dist/
import { stripTypeScriptTypes } from "node:module";
import {
  cpSync, existsSync, mkdirSync, readFileSync, rmSync,
  statSync, writeFileSync,
} from "node:fs";
import { createHash } from "node:crypto";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, "dist");

if (!existsSync(join(here, "public", "safephone_engine.wasm"))) {
  console.error("Missing public/safephone_engine.wasm — run ../rust-engine/build-wasm.sh first");
  process.exit(1);
}

rmSync(dist, { recursive: true, force: true });
mkdirSync(dist, { recursive: true });

for (const name of ["types", "i18n", "i18n-ui", "tools", "cert", "password", "priority", "java", "kotlin", "jsts", "python", "php", "go", "cxx", "rust", "csharp", "swift", "dart", "ruby", "sql", "bash", "source", "intel", "sbom", "api", "forensics", "supply", "plugins", "risk", "research", "soc", "identity", "crypto", "network", "malware", "cloud", "infra", "universal", "universal-report", "automation", "secintel", "lab", "devws", "release", "enterprise", "fleet", "dr", "zip", "toolcenter", "offline", "ownership", "engine", "worker", "main"]) {
  const src = readFileSync(join(here, "src", `${name}.ts`), "utf8");
  writeFileSync(join(dist, `${name}.js`), stripTypeScriptTypes(src));
}
cpSync(join(here, "src", "styles.css"), join(dist, "styles.css"));
cpSync(join(here, "index.html"), join(dist, "index.html"));
cpSync(join(here, "public"), dist, { recursive: true });

// Phase 22: stamp the service-worker cache name with a content hash of
// the built shell, so any asset change automatically invalidates the
// old cache (cache-first fetch can never serve a stale shell).
{
  const hash = createHash("sha256");
  for (const name of ["index.html", "styles.css", "main.js", "engine.js",
    "i18n.js", "i18n-ui.js", "tools.js", "cert.js", "password.js",
    "priority.js", "java.js", "kotlin.js", "jsts.js", "python.js", "php.js", "go.js", "cxx.js", "rust.js", "csharp.js", "swift.js", "dart.js", "ruby.js", "sql.js", "bash.js", "source.js", "intel.js", "sbom.js", "api.js",
    "forensics.js", "supply.js", "plugins.js", "risk.js", "research.js", "soc.js", "identity.js", "crypto.js", "network.js", "malware.js", "cloud.js", "infra.js", "universal.js", "universal-report.js", "automation.js", "secintel.js", "lab.js", "devws.js", "release.js", "enterprise.js", "fleet.js", "dr.js", "zip.js", "offline.js",
    "worker.js", "toolcenter.js", "ownership.js", "safephone_engine.wasm", "manifest.webmanifest",
    "icons/icon-192.png", "icons/icon-512.png", "icons/icon-maskable-512.png"]) {
    hash.update(readFileSync(join(dist, name)));
  }
  const cacheName = `safephone-bd-${hash.digest("hex").slice(0, 12)}`;
  const swPath = join(dist, "sw.js");
  const sw = readFileSync(swPath, "utf8").replace(
    /const CACHE = "[^"]+";/, `const CACHE = "${cacheName}";`);
  writeFileSync(swPath, sw);
  console.log(`service worker cache: ${cacheName}`);
}

let total = 0;
for (const name of ["index.html", "styles.css", "main.js", "engine.js",
  "i18n.js", "i18n-ui.js", "tools.js", "cert.js", "password.js", "priority.js", "java.js", "kotlin.js", "jsts.js", "python.js", "php.js", "go.js", "cxx.js", "rust.js", "csharp.js", "swift.js", "dart.js", "ruby.js", "sql.js", "bash.js", "source.js", "intel.js", "sbom.js", "api.js", "forensics.js", "supply.js", "plugins.js", "risk.js", "research.js", "soc.js", "identity.js", "crypto.js", "network.js", "malware.js", "cloud.js", "infra.js", "universal.js", "universal-report.js", "automation.js", "secintel.js", "lab.js", "devws.js", "release.js", "enterprise.js", "fleet.js", "dr.js", "zip.js", "offline.js", "types.js", "worker.js", "toolcenter.js", "ownership.js",
  "safephone_engine.wasm", "manifest.webmanifest",
  "sw.js", "icons/icon-192.png", "icons/icon-512.png", "icons/icon-maskable-512.png",
  "icons/apple-touch-icon.png", "icons/favicon-32.png", "icons/favicon-16.png", "icons/favicon.ico"]) {
  const size = statSync(join(dist, name)).size;
  total += size;
  console.log(`${String(size).padStart(8)}  ${name}`);
}
console.log(`${String(total).padStart(8)}  TOTAL dist bytes`);
