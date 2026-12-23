/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// SHA-256 release checksums for SafePhone BD artifacts.
//
//   Create: node tools/ownership/release-checksums.mjs create <dir>
//   Verify: node tools/ownership/release-checksums.mjs verify <dir>
//
// `create` writes <dir>/SHA256SUMS.txt covering every file in the
// directory (sorted, excluding SHA256SUMS.txt itself and signature
// files). `verify` recomputes and compares: any missing, extra or
// altered file is reported as UNVERIFIED / MODIFIED COPY with exit
// code 1. Checksums prove a download matches what was checksummed;
// official origin additionally requires the owner's published
// SHA256SUMS values and/or a verified release signature — see
// docs/OWNERSHIP-AND-SIGNING.md. © DARK IBRAHIM — All Rights Reserved.

import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync }
  from "node:fs";
import { join, resolve } from "node:path";

const [mode, dirArg] = process.argv.slice(2);
if (!["create", "verify"].includes(mode) || !dirArg) {
  console.error("usage: release-checksums.mjs create|verify <dir>");
  process.exit(2);
}
const dir = resolve(dirArg);
const SUMS = "SHA256SUMS.txt";
const isExcluded = (name) =>
  name === SUMS || name.endsWith(".sig.json") || name.endsWith(".sig");

function artifactFiles() {
  return readdirSync(dir)
    .filter((name) => !isExcluded(name) &&
      statSync(join(dir, name)).isFile())
    .sort();
}
const sha256 = (name) => createHash("sha256")
  .update(readFileSync(join(dir, name))).digest("hex");

if (mode === "create") {
  const lines = [
    "# SafePhone BD v2.0.0 — SHA-256 release checksums",
    "# Copyright (c) 2026 DARK IBRAHIM. All rights reserved.",
    "# © DARK IBRAHIM — All Rights Reserved. License: CUSTOM-PROPRIETARY.",
    "# Verify: node tools/ownership/release-checksums.mjs verify <dir>",
    ...artifactFiles().map((name) => `${sha256(name)}  ${name}`),
  ];
  writeFileSync(join(dir, SUMS), lines.join("\n") + "\n");
  console.log(`wrote ${join(dir, SUMS)} (${lines.length - 4} artifacts)`);
} else {
  const sumsPath = join(dir, SUMS);
  if (!existsSync(sumsPath)) {
    console.log("UNVERIFIED / MODIFIED COPY — SHA256SUMS.txt missing");
    process.exit(1);
  }
  const expected = new Map();
  for (const line of readFileSync(sumsPath, "utf8").split("\n")) {
    const m = /^([0-9a-f]{64})  (.+)$/.exec(line.trim());
    if (m) expected.set(m[2], m[1]);
  }
  let fail = 0;
  for (const [name, hash] of expected) {
    if (!existsSync(join(dir, name))) {
      console.log(`FAIL missing: ${name}`); fail++;
    } else if (sha256(name) !== hash) {
      console.log(`FAIL checksum mismatch (modified): ${name}`); fail++;
    } else {
      console.log(`PASS ${name}`);
    }
  }
  for (const name of artifactFiles()) {
    if (!expected.has(name)) {
      console.log(`FAIL unlisted extra file: ${name}`); fail++;
    }
  }
  console.log(fail === 0
    ? "checksums verified — files match SHA256SUMS.txt " +
      "(official origin still requires the owner's published " +
      "values/signature)"
    : "UNVERIFIED / MODIFIED COPY");
  process.exit(fail === 0 ? 0 : 1);
}
