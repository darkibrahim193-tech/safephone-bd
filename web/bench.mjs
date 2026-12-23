/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Host-only performance benchmarks (Phase 22). Numbers describe the
// build host, NOT a phone. Run after `node build.mjs`:
//   node bench.mjs
import { analyzeSource } from "./dist/source.js";
import { parseDataset, IntelStore, correlateManifests } from "./dist/intel.js";
import { sha256Bytes } from "./dist/forensics.js";
import { analyzeSupplyChain } from "./dist/supply.js";
import { statSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
function bench(name, reps, fn) {
  fn(); // warmup
  const t0 = performance.now();
  let sink = 0;
  for (let i = 0; i < reps; i++) sink += fn() || 0;
  const ms = performance.now() - t0;
  console.log(`${name}: ${(ms / reps).toFixed(3)} ms/op (${reps} reps, sink ${sink})`);
  return ms / reps;
}

// Bundle size
let total = 0, js = 0;
for (const f of readdirSync(join(here, "dist"))) {
  const p = join(here, "dist", f);
  try {
    const s = statSync(p).size;
    total += s;
    if (f.endsWith(".js")) js += s;
  } catch { /* icons dir */ }
}
for (const f of readdirSync(join(here, "dist", "icons")))
  total += statSync(join(here, "dist", "icons", f)).size;
console.log(`dist total: ${total} bytes, JS: ${js} bytes`);

// Source analyzer, ~40 KB PHP
const php = "<?php\n" + "echo $_GET['x'];\n$query = \"SELECT * FROM t WHERE id=\" . $_GET['id'];\n".repeat(400);
bench("source deep analyze ~40KB", 50, () =>
  analyzeSource(php, "php", "deep").findings.length);

// Intel dataset parse, 5k synthetic OSV-style records via SafePhone format
const records = Array.from({ length: 5000 }, (_, i) => ({
  id: `CVE-2024-${10000 + i}`, summary: "bench",
  affected: [{ package: { ecosystem: "npm", name: `pkg-${i}` },
    ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "2.0.0" }] }] }],
}));
const dataset = JSON.stringify(records);
bench("intel parse 5k records", 10, () => {
  const parsed = parseDataset(dataset, "bench");
  return parsed.records?.length || parsed.accepted || 0;
});

// SHA-256 of 1 MiB
const buf = new Uint8Array(1024 * 1024).fill(7);
bench("sha256 1MiB (pure TS)", 20, () => sha256Bytes(buf).length);

// Supply chain: package-lock with 2k entries
const packages = { "": { name: "bench", version: "1.0.0", dependencies: { "pkg-0": "1.0.0" } } };
for (let i = 0; i < 2000; i++)
  packages[`node_modules/pkg-${i}`] = { version: "1.0.0", license: "MIT",
    integrity: "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" };
const lock = JSON.stringify({ name: "bench", lockfileVersion: 3, packages });
bench("supply analyze 2k-entry package-lock", 20, () =>
  analyzeSupplyChain([{ name: "package-lock.json", text: lock }]).inventory.components.length);
