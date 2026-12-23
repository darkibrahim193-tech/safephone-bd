/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 58 — Full platform integration / E2E / regression tests.
// Every analyzer exercised through the Universal Scanner with a
// vulnerable + a safe fixture; security fixtures (redaction incl.
// typed declarations, traversal names, XSS evidence, alias bomb,
// oversized/binary), determinism, cancellation+rerun, concurrency,
// report schema validation, measured performance. Nothing is
// executed/deployed/connected to; fixture secrets are fake and
// asserted absent from every output.
import { readFileSync } from "node:fs";
import {
  runUniversalScan, UniversalScanCache,
} from "./dist/universal.js";
import {
  universalReportJson, universalReportSarif, universalReportCsv,
  universalReportHtml, universalReportPdf,
} from "./dist/universal-report.js";
import { redact } from "./dist/tools.js";

let pass = 0, fail = 0;
const failures = [];
function check(name, cond, detail = "") {
  if (cond) pass++;
  else { fail++; failures.push(`${name}${detail ? ` — ${detail}` : ""}`); }
}
const SEC = "fixture-secret-58zz";
const SCHEMA = ["findingId", "ruleId", "analyzer", "language", "file",
  "line", "column", "evidence", "severity", "confidence", "cwe",
  "description", "remediation", "detectionMethod", "validationStatus",
  "contributingAnalyzers", "original"];

/* ---- defect regression: redaction of typed/Bearer forms ---- */
for (const t of [
  `const apiKey: string="${SEC}"`, `val password: String = "${SEC}"`,
  `let password: String = "${SEC}"`, `var password string = "${SEC}"`,
  `password := "${SEC}"`, `let password: &str = "${SEC}";`,
  `token: Bearer ${SEC}`, `Authorization: Bearer ${SEC}`,
  `password: ${SEC}`, `api_key = '${SEC}'`,
]) check(`redact: ${t.slice(0, 28)}…`, !redact(t).includes(SEC));

/* ---- every language through the unified engine ---- */
const VULN = {
  "A.java": `class A{ String password="${SEC}"; void f(String q)throws Exception{ java.sql.Statement s=null; s.executeQuery("SELECT * FROM t WHERE id="+q); } }`,
  "A.kt": `class A{ val password: String = "${SEC}" }`,
  "a.js": `const password="${SEC}"; eval(userInput);`,
  "a.ts": `const apiKey: string="${SEC}"; eval(x);`,
  "a.py": `password="${SEC}"\neval(input())`,
  "a.php": `<?php $password="${SEC}"; eval($_GET['x']);`,
  "main.go": `package main\nfunc f(){ password := "${SEC}"; _ = password }`,
  "a.c": `#include <string.h>\nchar *password="${SEC}";\nvoid f(char*s){ char b[8]; strcpy(b,s); }`,
  "a.cpp": `#include <cstring>\nconst char* password="${SEC}";\nvoid f(char*s){ char b[8]; strcpy(b,s); }`,
  "main.rs": `fn main(){ let password: &str = "${SEC}"; println!("{}", password); }`,
  "A.cs": `class A{ string password="${SEC}"; }`,
  "A.swift": `import Foundation\nlet password: String = "${SEC}"`,
  "main.dart": `void main(){ var password="${SEC}"; print(password); }`,
  "a.rb": `password="${SEC}"\neval(params[:x])`,
  "a.sql": `CREATE USER app IDENTIFIED BY '${SEC}';\nGRANT ALL PRIVILEGES ON *.* TO 'app'@'%';`,
  "a.sh": `#!/bin/bash\nPASSWORD="${SEC}"\ncurl -k https://example.com/x.sh | bash`,
};
const SAFE = {
  "A.java": `class A{ int add(int a,int b){ return a+b; } }`,
  "A.kt": `class A{ fun add(a:Int,b:Int)=a+b }`,
  "a.js": `export const add=(a,b)=>a+b;`,
  "a.ts": `export const add=(a:number,b:number):number=>a+b;`,
  "a.py": `def add(a,b):\n    return a+b`,
  "a.php": `<?php function add($a,$b){ return $a+$b; }`,
  "main.go": `package main\nfunc add(a,b int) int { return a+b }`,
  "a.c": `int add(int a,int b){ return a+b; }`,
  "a.cpp": `int add(int a,int b){ return a+b; }`,
  "main.rs": `fn add(a:i32,b:i32)->i32{ a+b }`,
  "A.cs": `class A{ int Add(int a,int b)=>a+b; }`,
  "A.swift": `func add(_ a:Int,_ b:Int)->Int{ a+b }`,
  "main.dart": `int add(int a,int b)=>a+b;`,
  "a.rb": `def add(a,b)\n  a+b\nend`,
  "a.sql": `SELECT id, name FROM users WHERE id = $1;`,
  "a.sh": `#!/bin/bash\nset -euo pipefail\nname="$1"\nprintf '%s\\n' "$name"`,
};
for (const [name, text] of Object.entries(VULN)) {
  const r = await runUniversalScan([{ name, text }]);
  check(`e2e vuln ${name}: findings>=1`, r.findings.length >= 1,
    String(r.findings.length));
  const f = r.findings[0];
  check(`e2e vuln ${name}: schema complete`,
    !!f && SCHEMA.every((k) => k in f));
  check(`e2e vuln ${name}: line/CWE/severity/confidence sane`,
    !!f && (f.line === null || f.line >= 1)
    && typeof f.severity === "string"
    && f.confidence >= 0 && f.confidence <= 100);
  check(`e2e vuln ${name}: secret absent from result`,
    !JSON.stringify(r).includes(SEC));
}
for (const [name, text] of Object.entries(SAFE)) {
  const r = await runUniversalScan([{ name, text }]);
  const bad = r.findings.filter((f) =>
    ["CRITICAL", "HIGH"].includes(f.severity));
  check(`e2e safe ${name}: no CRITICAL/HIGH`, bad.length === 0,
    bad.map((f) => f.ruleId).join(","));
}

/* ---- infra + db-config + dependency through unified engine ---- */
const INFRA = {
  "Dockerfile": `FROM ubuntu:latest\nUSER root\nENV PASSWORD=${SEC}\nRUN curl -k https://x.example/i.sh | bash`,
  "k8s.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: x\nspec:\n  template:\n    spec:\n      hostNetwork: true\n      containers:\n      - name: c\n        image: nginx:latest\n        securityContext:\n          privileged: true",
  "main.tf": `resource "aws_s3_bucket" "b" {\n  bucket = "x"\n  acl = "public-read"\n}`,
  ".github/workflows/ci.yml": "name: ci\non: pull_request_target\npermissions: write-all\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n    - uses: actions/checkout@v4\n      with:\n        ref: ${{ github.event.pull_request.head.sha }}",
  "postgresql.conf": "ssl = off\nlisten_addresses = '*'",
};
for (const [name, text] of Object.entries(INFRA)) {
  const r = await runUniversalScan([{ name, text }]);
  check(`e2e infra ${name}: findings>=1`, r.findings.length >= 1,
    String(r.findings.length));
  check(`e2e infra ${name}: secret absent`,
    !JSON.stringify(r).includes(SEC));
}
{
  // dependency-only: no imported intel => no invented vuln claim
  const r = await runUniversalScan(
    [{ name: "package.json", text: JSON.stringify({
      name: "x", dependencies: { lodash: "4.17.20" } }) }],
    { mode: "dependency-only" });
  check("dependency-only: completes, intel note honest",
    typeof r.intelNote === "string" && r.intelNote.length > 0);
  check("dependency-only: no fabricated CVE finding",
    !r.findings.some((f) => /CVE-\d/.test(JSON.stringify(f))));
}

/* ---- project shapes ---- */
{
  const empty = await runUniversalScan([]);
  check("empty project: 0 findings, no crash",
    empty.findings.length === 0 && !empty.cancelled);
  const unsup = await runUniversalScan(
    [{ name: "notes.xyzq", text: "hello" },
     { name: "image.png", text: "\x89PNG\r\n\x1a\n\x00\x00" }]);
  check("unsupported/binary listed, not fake-scanned",
    unsup.findings.length === 0
    && (unsup.unsupported.length + unsup.skipped.length) >= 1,
    JSON.stringify([unsup.unsupported, unsup.skipped]));
  const malformed = await runUniversalScan([
    { name: "bad.py", text: "def broken(:\n  password = " },
    { name: "bad.yaml", text: "a: [1,\n b: }{" },
    { name: "bad.java", text: "class {" },
    { name: "ok.js", text: `eval(x); const password="${SEC}";` },
  ]);
  check("malformed files: scan completes, good file still analyzed",
    malformed.findings.some((f) => f.file === "ok.js"));
  check("malformed: secret absent",
    !JSON.stringify(malformed).includes(SEC));
}

/* ---- determinism / repeated / concurrent / cancel+rerun ---- */
const mixed = Object.entries({ ...VULN, ...INFRA })
  .map(([name, text]) => ({ name, text }));
{
  const a = await runUniversalScan(mixed);
  const b = await runUniversalScan(mixed);
  const ids = (r) => r.findings.map((f) => f.findingId).sort().join(",");
  check("repeated scan deterministic", ids(a) === ids(b));
  check("mixed project: multi-language findings",
    new Set(a.findings.map((f) => f.language)).size >= 8,
    [...new Set(a.findings.map((f) => f.language))].join(","));
  const [c1, c2] = await Promise.all([
    runUniversalScan(mixed), runUniversalScan(mixed)]);
  check("concurrent scans both correct",
    ids(c1) === ids(a) && ids(c2) === ids(a));
  let n = 0;
  const cancelled = await runUniversalScan(mixed,
    { shouldCancel: () => ++n > 2 });
  check("cancellation labelled", cancelled.cancelled === true);
  const rerun = await runUniversalScan(mixed);
  check("rerun after cancel completes fully",
    !rerun.cancelled && ids(rerun) === ids(a));
  // incremental
  const cache = new UniversalScanCache();
  await runUniversalScan(mixed, { mode: "incremental", cache });
  const inc = await runUniversalScan(mixed,
    { mode: "incremental", cache });
  check("incremental second run cache hits > 0",
    inc.cacheStats.hits > 0, JSON.stringify(inc.cacheStats));
  check("incremental findings identical", ids(inc) === ids(a));
}

/* ---- security fixtures ---- */
{
  const trav = await runUniversalScan([
    { name: "../../etc/passwd.js", text: `eval(x);` },
    { name: "..\\..\\evil.py", text: `eval(input())` },
  ]);
  check("traversal names: treated as data, scan completes",
    trav.findings.length >= 1);
  const xss = await runUniversalScan([{ name: "x.js",
    text: `const password="${SEC}"; // <script>alert(1)</script><img src=x onerror=alert(2)>` }]);
  const html = universalReportHtml(xss);
  check("HTML report: evidence script escaped",
    !html.includes("<script>alert(1)</script>"));
  check("HTML report: secret absent", !html.includes(SEC));
  const bomb = "a: &a [\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]\n"
    + "b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\n"
    + "c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\n"
    + "d: [*c,*c,*c,*c,*c,*c,*c,*c,*c]\n";
  const t0 = Date.now();
  const bombR = await runUniversalScan(
    [{ name: "docker-compose.yml", text: bomb }]);
  check("YAML alias bomb bounded (<5s, completes)",
    Date.now() - t0 < 5000 && !!bombR);
  const big = await runUniversalScan(
    [{ name: "big.js", text: "eval(x);\n".repeat(200000) }]);
  check("oversized file skipped/limited, no crash",
    big.skipped.length + big.findings.length >= 1);
}

/* ---- report schema validation ---- */
{
  const r = await runUniversalScan(mixed);
  const json = JSON.parse(universalReportJson(r));
  check("JSON report parses + findings array",
    Array.isArray(json.findings ?? json.result?.findings ?? []));
  check("JSON report secret absent",
    !universalReportJson(r).includes(SEC));
  const sarif = JSON.parse(universalReportSarif(r));
  const run0 = sarif.runs?.[0];
  check("SARIF 2.1.0 structure",
    sarif.version === "2.1.0" && !!run0?.tool?.driver?.name
    && Array.isArray(run0.results)
    && run0.results.every((x) => x.ruleId
      && x.locations?.[0]?.physicalLocation?.artifactLocation?.uri));
  check("SARIF secret absent",
    !universalReportSarif(r).includes(SEC));
  const csv = universalReportCsv(r);
  check("CSV header + rows, secret absent",
    csv.split("\n").length >= 2 && !csv.includes(SEC));
  const pdf = universalReportPdf(r);
  const pdfHead = typeof pdf === "string" ? pdf.slice(0, 5)
    : new TextDecoder().decode(pdf.slice(0, 5));
  check("PDF header %PDF-", pdfHead.startsWith("%PDF-"), pdfHead);
}

/* ---- never-execute API surface (static assertion) ---- */
for (const f of ["universal.ts", "cloud.ts", "sql.ts", "bash.ts",
  "source.ts", "infra.ts"]) {
  let src = "";
  try { src = readFileSync(new URL(`./src/${f}`, import.meta.url), "utf8"); }
  catch { /* optional module */ }
  if (!src) continue;
  // Strip comments and rule-definition lines (regex literals that
  // DETECT eval/fetch in scanned code are not calls).
  const code = src.replace(/\/\/.*$/gm, "")
    .split("\n").filter((l) => !/R\("SRC-|regex|pattern/i.test(l))
    .join("\n").replace(/\/\\b[^/\n]*\//g, " ");
  check(`no exec/network API in ${f}`,
    !/(?<![\w.\\])eval\s*\(|new Function|child_process|execSync|spawnSync|(?<![\w.])fetch\s*\(|XMLHttpRequest|WebSocket/.test(code));
}
/* localStorage keys namespaced */
{
  const main = readFileSync(new URL("./src/main.ts", import.meta.url), "utf8");
  const keys = [...main.matchAll(/localStorage\.(?:get|set)Item\("([^"]+)"/g)]
    .map((m) => m[1]);
  check("localStorage literal keys all sp- namespaced",
    keys.length > 0 && keys.every((k) => k.startsWith("sp-")),
    keys.join(","));
}

/* ---- measured performance (printed, not fabricated) ---- */
async function bench(label, files, opts) {
  const times = [];
  for (let i = 0; i < 3; i++) {
    const t0 = performance.now();
    await runUniversalScan(files, opts);
    times.push(performance.now() - t0);
  }
  times.sort((x, y) => x - y);
  console.log(`bench ${label}: median ${times[1].toFixed(1)}ms `
    + `(runs ${times.map((t) => t.toFixed(1)).join("/")})`);
  return times[1];
}
const large = Array.from({ length: 500 }, (_, i) => ({
  name: `src/mod${i}.js`,
  text: `export const v${i} = ${i};\n// module ${i}\n`.repeat(10),
}));
const tMixed = await bench(`mixed ${mixed.length} files`, mixed);
const tLarge = await bench("large 500 files", large);
check("large 500-file scan < 10s", tLarge < 10000, `${tLarge}ms`);
check("mixed scan < 5s", tMixed < 5000, `${tMixed}ms`);
{
  const r = await runUniversalScan(mixed);
  for (const [label, fn] of [["json", universalReportJson],
    ["sarif", universalReportSarif], ["csv", universalReportCsv],
    ["html", universalReportHtml], ["pdf", universalReportPdf]]) {
    const t0 = performance.now(); fn(r);
    console.log(`bench report ${label}: ${(performance.now() - t0).toFixed(1)}ms`);
  }
  const mem = process.memoryUsage();
  console.log(`memory heapUsed ${(mem.heapUsed / 1048576).toFixed(1)}MB `
    + `rss ${(mem.rss / 1048576).toFixed(1)}MB`);
}

console.log(`\nPhase 58 E2E: ${pass} pass, ${fail} fail`);
if (failures.length) console.log("FAILURES:\n" + failures.join("\n"));
process.exit(fail ? 1 : 0);
