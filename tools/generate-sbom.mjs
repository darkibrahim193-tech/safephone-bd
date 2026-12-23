/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Generate SafePhone BD's own CycloneDX SBOM with SafePhone BD's own
// supply-chain tooling (Phase 22). Inputs are the repository's real
// manifests/lockfiles; components come only from what the parsers
// extract — nothing is invented. Run after `node web/build.mjs`:
//   node tools/generate-sbom.mjs [output-path]
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { analyzeSupplyChain, generateSupplySbom } from "../web/dist/supply.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const candidates = [
  "web/package.json",
  "rust-engine/Cargo.toml",
  "rust-engine/Cargo.lock",
  "go-engine/go.mod",
  "app/build.gradle.kts",
];
const files = [];
for (const rel of candidates) {
  const path = join(root, rel);
  if (existsSync(path)) {
    files.push({ name: rel.split("/").pop(), text: readFileSync(path, "utf8") });
    console.log("input:", rel);
  } else {
    console.log("absent (skipped):", rel);
  }
}
const analysis = analyzeSupplyChain(files);
const sbom = generateSupplySbom(analysis.inventory.components, analysis.matches);
const out = process.argv[2] || join(root, "safephone-bd-2.0.0.cdx.json");
writeFileSync(out, JSON.stringify(sbom.cyclonedx, null, 2) + "\n");
console.log(`components: ${analysis.inventory.components.length}`);
for (const c of analysis.inventory.components)
  console.log(` - ${c.ecosystem} ${c.sourceName} ${c.pinnedVersion ?? c.versionSpec ?? "(unpinned)"}`);
console.log("wrote", out);
