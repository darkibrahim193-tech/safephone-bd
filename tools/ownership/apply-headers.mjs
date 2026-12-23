/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Apply the standardized copyright header to every first-party source
// file that requires one (see ownership-lib.mjs for the classification
// and exclusions). Idempotent: files that already carry the header
// are left untouched. Usage: node tools/ownership/apply-headers.mjs [--dry-run]

import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  REPO_ROOT, headerExclusion, headerRequired, insertHeader, repoFiles,
} from "./ownership-lib.mjs";

const dryRun = process.argv.includes("--dry-run");
let updated = 0;
let already = 0;
const excluded = [];
for (const path of repoFiles()) {
  const why = headerExclusion(path);
  if (why) {
    excluded.push(`${path} (${why})`);
    continue;
  }
  if (!headerRequired(path)) continue;
  const full = join(REPO_ROOT, path);
  const text = readFileSync(full, "utf8");
  const next = insertHeader(path, text);
  if (next === null) {
    already++;
    continue;
  }
  if (!dryRun) writeFileSync(full, next);
  updated++;
  console.log(`${dryRun ? "would update" : "updated"}: ${path}`);
}
console.log(`headers: ${updated} ${dryRun ? "to add" : "added"}, ` +
  `${already} already present, ${excluded.length} excluded`);
for (const line of excluded) console.log(`excluded: ${line}`);
