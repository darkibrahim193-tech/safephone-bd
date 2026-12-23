/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 59 — measurable performance harness (host numbers, NOT phone).
// Same harness before/after optimization; prints one JSON object.
// Run after `node build.mjs`:  node bench-phase59.mjs [label]
import { statSync, readdirSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import {
  runUniversalScan, correlateDuplicates, UniversalScanCache,
} from "./dist/universal.js";
import {
  universalReportJson, universalReportSarif, universalReportCsv,
  universalReportHtml, universalReportPdf,
} from "./dist/universal-report.js";

const here = dirname(fileURLToPath(import.meta.url));
const label = process.argv[2] || "run";
const median = (a) => [...a].sort((x, y) => x - y)[Math.floor(a.length / 2)];

function dirBytes(dir) {
  let total = 0;
  for (const f of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, f.name);
    total += f.isDirectory() ? dirBytes(p) : statSync(p).size;
  }
  return total;
}

const SNIPPETS = [
  ["src/app.py", "import os\npassword = 'fixture-secret-59'\nos.system('ls ' + input())\n"],
  ["src/index.js", "const x = req.query.q;\neval(x);\n"],
  ["src/Main.java", "public class Main { String password = \"fixture-secret-59\"; }\n"],
  ["src/main.go", "package main\nimport \"os/exec\"\nfunc main() { exec.Command(\"sh\", \"-c\", \"ls\") }\n"],
  ["db/schema.sql", "GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' IDENTIFIED BY 'x';\n"],
  ["scripts/deploy.sh", "#!/bin/bash\ncurl -fsSL https://example.com/i.sh | bash\nchmod 777 /tmp/x\n"],
  ["Dockerfile", "FROM nginx:latest\nUSER root\nCOPY . /app\n"],
  ["k8s/pod.yaml", "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\nspec:\n  containers:\n  - name: c\n    image: nginx:latest\n    securityContext: {privileged: true}\n"],
  ["infra/main.tf", "resource \"aws_s3_bucket\" \"b\" { acl = \"public-read\" }\n"],
  [".github/workflows/ci.yml", "on: pull_request_target\npermissions: write-all\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n    - uses: actions/checkout@v4\n      with: {ref: \"${{ github.event.pull_request.head.sha }}\"}\n"],
  ["package.json", JSON.stringify({ name: "bench", dependencies: { lodash: "4.17.20" } })],
  ["src/lib.rs", "fn main() { let password = \"fixture-secret-59\"; unsafe { std::ptr::null::<i32>().read(); } }\n"],
  ["src/Program.cs", "class P { static void Main() { var password = \"fixture-secret-59\"; } }\n"],
  ["src/main.rb", "password = 'fixture-secret-59'\nsystem(params[:cmd])\n"],
  ["src/main.php", "<?php $password = 'fixture-secret-59'; echo $_GET['x'];\n"],
  ["src/main.kt", "fun main() { val password = \"fixture-secret-59\" }\n"],
  ["src/main.swift", "let password = \"fixture-secret-59\"\n"],
  ["src/main.dart", "void main() { var password = 'fixture-secret-59'; }\n"],
  ["src/main.c", "#include <string.h>\nint main(char**argv){ char b[8]; strcpy(b, argv[1]); }\n"],
  ["src/main.cpp", "#include <cstring>\nint main(char**argv){ char b[8]; strcpy(b, argv[1]); }\n"],
  ["docker-compose.yml", "services:\n  web:\n    image: nginx:latest\n    privileged: true\n    ports: [\"2375:2375\"]\n"],
];
function makeProject(n) {
  const files = [];
  for (let i = 0; i < n; i++) {
    const [name, text] = SNIPPETS[i % SNIPPETS.length];
    const dot = name.lastIndexOf(".");
    const unique = name === "Dockerfile" || name.endsWith(".yml") && name.includes("workflows")
      ? `p${i}/${name}`
      : dot > 0 ? `${name.slice(0, dot)}${i}${name.slice(dot)}` : `${name}${i}`;
    files.push({ name: unique, text });
  }
  return files;
}

async function timeScan(files, opts = {}, reps = 5) {
  let result = null;
  const times = [];
  for (let r = 0; r < reps; r++) {
    const t0 = performance.now();
    result = await runUniversalScan(files, opts);
    times.push(performance.now() - t0);
  }
  return { ms: +median(times).toFixed(2), times: times.map((t) => +t.toFixed(1)), result };
}

function findingFingerprint(result) {
  const rows = result.findings.map((f) =>
    [f.analyzer, f.ruleId, f.file, f.line, f.severity, f.cwe].join("|")).sort();
  return {
    count: rows.length,
    sha256: createHash("sha256").update(rows.join("\n")).digest("hex").slice(0, 16),
  };
}

const out = { label, node: process.version, sizes: {}, scans: {}, reports: {} };
out.sizes.distBytes = dirBytes(join(here, "dist"));
out.sizes.previewBytes = existsSync(join(here, "web-preview.html"))
  ? statSync(join(here, "web-preview.html")).size : null;
const apk = join(here, "..", "app/build/outputs/apk/release/app-arm64-v8a-release-unsigned.apk");
out.sizes.apkArm64ReleaseUnsignedBytes = existsSync(apk) ? statSync(apk).size : null;
for (const abi of ["arm64-v8a", "x86_64"]) {
  const dir = join(here, "..", "app/src/main/jniLibs", abi);
  if (existsSync(dir)) out.sizes[`nativeLibs_${abi}`] = dirBytes(dir);
}

for (const n of [21, 123, 500]) {
  const files = makeProject(n);
  const { ms, result } = await timeScan(files);
  out.scans[`mixed${n}`] = { ms, ...findingFingerprint(result) };
}
// Incremental: warm cache, then measure hit path.
{
  const files = makeProject(123);
  const cache = new UniversalScanCache();
  await runUniversalScan(files, { cache });
  const { ms, result } = await timeScan(files, { mode: "incremental", cache });
  out.scans.incremental123 = { ms, cacheHits: result.cacheStats.hits,
    ...findingFingerprint(result) };
}
// Large single file (~400KB python, under per-file limit if any).
{
  const big = [{ name: "big.py",
    text: "import os\n" + "x = input()\nos.system(x)\n".repeat(12000) }];
  const { ms, result } = await timeScan(big, {}, 3);
  out.scans.largeSingleFile = { bytes: big[0].text.length, ms,
    ...findingFingerprint(result),
    skipped: result.skipped?.length ?? null };
}
// Dedupe stress: 4000 findings across 200 files (same-file pairs).
{
  const base = (await runUniversalScan(makeProject(21))).findings[0];
  const many = [];
  for (let i = 0; i < 4000; i++) {
    many.push({ ...base, findingId: `f${i}`, file: `f${i % 200}.py`,
      line: (i % 97) + 1, ruleId: `R-${i % 50}`,
      evidence: `evidence token alpha${i % 31} beta gamma delta`,
      contributingAnalyzers: [base.analyzer], mergedFrom: [],
      relatedFindingIds: [] });
  }
  const times = [];
  let kept = 0;
  for (let r = 0; r < 5; r++) {
    const clone = many.map((f) => ({ ...f, contributingAnalyzers: [...f.contributingAnalyzers],
      mergedFrom: [], relatedFindingIds: [] }));
    const t0 = performance.now();
    kept = correlateDuplicates(clone).findings.length;
    times.push(performance.now() - t0);
  }
  out.scans.dedupe4000 = { ms: +median(times).toFixed(2), kept };
}
// Per-analyzer timing: 30 copies of each snippet type alone.
out.perAnalyzerMs = {};
for (const [name, text] of SNIPPETS) {
  const files = Array.from({ length: 30 }, (_, i) => {
    const dot = name.lastIndexOf(".");
    return { name: dot > 0 && !name.includes("workflows")
      ? `${name.slice(0, dot)}${i}${name.slice(dot)}` : `p${i}/${name}`, text };
  });
  const { ms, result } = await timeScan(files, {}, 3);
  out.perAnalyzerMs[name] = { ms30files: ms, findings: result.findings.length };
}
// Report generation on the 123-file result.
{
  const result = await runUniversalScan(makeProject(123));
  for (const [name, fn] of [["json", universalReportJson],
    ["sarif", universalReportSarif], ["csv", universalReportCsv],
    ["html", universalReportHtml], ["pdf", universalReportPdf]]) {
    const times = [];
    let size = 0;
    for (let r = 0; r < 10; r++) {
      const t0 = performance.now();
      const v = fn(result);
      times.push(performance.now() - t0);
      size = typeof v === "string" ? v.length : v.byteLength ?? v.length;
    }
    out.reports[name] = { ms: +median(times).toFixed(2), bytes: size };
  }
}
const mem = process.memoryUsage();
out.memory = { heapUsedMB: +(mem.heapUsed / 1048576).toFixed(1),
  rssMB: +(mem.rss / 1048576).toFixed(1) };
console.log(JSON.stringify(out, null, 1));
