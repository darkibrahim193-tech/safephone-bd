/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 57 — Universal Code Analysis Integration & Unified
// Scanning Engine tests. Real integration: mixed-language +
// infrastructure + dependency project through existing engines.
// Nothing is executed/deployed/connected to; secret fixture
// values are fake and asserted absent everywhere.
import {
  UNIVERSAL_ANALYZERS, UNIVERSAL_LIMITATIONS,
  universalCapabilityMatrix, detectProjects, routeFile,
  correlateDuplicates, computeUniversalRisk,
  UniversalScanCache, runUniversalScan, benchmarkUniversal,
} from "./dist/universal.js";
import {
  universalReportJson, universalReportSarif, universalReportCsv,
  universalReportHtml, universalReportPdf,
  universalExecutiveSummary,
} from "./dist/universal-report.js";
import { UI2 } from "./dist/i18n-ui.js";

let pass = 0;
let fail = 0;
const failures = [];
function check(name, condition, detail = "") {
  if (condition) { pass++; }
  else { fail++; failures.push(`${name}${detail ? ` — ${detail}` : ""}`); }
}
const SECRET = "fixture-secret-value-57aa";
const S = (...lines) => lines.join("\n");

/* ---- registry / capability matrix (verified counts) ---- */
const matrix = universalCapabilityMatrix();
check("matrix has 16 language + infra + dependency entries",
  matrix.length === 18, String(matrix.length));
const rulesOf = (id) => UNIVERSAL_ANALYZERS.find((a) => a.id === id)?.ruleCount;
check("java rules 51", rulesOf("lang-java") === 51);
check("kotlin rules 60", rulesOf("lang-kotlin") === 60);
check("jsts shared rules 66", rulesOf("lang-javascript") === 66
  && rulesOf("lang-typescript") === 66);
check("python rules 66", rulesOf("lang-python") === 66);
check("php rules 80", rulesOf("lang-php") === 80);
check("go rules 66", rulesOf("lang-go") === 66);
check("cxx shared rules 71", rulesOf("lang-c") === 71
  && rulesOf("lang-cpp") === 71);
check("rust rules 77", rulesOf("lang-rust") === 77);
check("csharp rules 105", rulesOf("lang-csharp") === 105);
check("swift rules 99", rulesOf("lang-swift") === 99);
check("dart rules 113", rulesOf("lang-dart") === 113);
check("ruby rules 126", rulesOf("lang-ruby") === 126);
check("sql rules 126", rulesOf("lang-sql") === 126);
check("bash rules 89", rulesOf("lang-bash") === 89);
check("infra rules 196 (85 CLD + 111 INFRA)", rulesOf("infra") === 196);
check("no FULLY SUPPORTED label",
  matrix.every((m) => m.label === "PARTIALLY SUPPORTED"));
check("limitations honest (cooperative, no worker, intel empty)",
  UNIVERSAL_LIMITATIONS.some((l) => /cooperative/.test(l))
  && UNIVERSAL_LIMITATIONS.some((l) => /No Web Worker/.test(l))
  && UNIVERSAL_LIMITATIONS.some((l) => /intelligence is empty/.test(l)));

/* ---- routing / detection ---- */
check("Dockerfile routes infra not bash",
  routeFile({ name: "Dockerfile", text: "FROM nginx\n" }).analyzerId === "infra");
check("shebang routes bash",
  routeFile({ name: "deploy", text: "#!/bin/bash\necho hi\n" }).language === "bash");
check("python shebang routes python",
  routeFile({ name: "tool", text: "#!/usr/bin/env python3\nprint(1)\n" }).language === "python");
check("package.json routes dependency",
  routeFile({ name: "package.json", text: "{}" }).kind === "dependency");
check("Gemfile routes dependency",
  routeFile({ name: "Gemfile", text: "source 'https://rubygems.org'\n" }).kind === "dependency");
check("Jenkinsfile routes infra",
  routeFile({ name: "Jenkinsfile", text: "pipeline { agent any }" }).kind === "infra");
check("workflow routes infra",
  routeFile({ name: ".github/workflows/ci.yml", text: "on: push\njobs: {}\n" }).kind === "infra");
check("terraform routes infra",
  routeFile({ name: "main.tf", text: 'resource "aws_s3_bucket" "b" {}\n' }).kind === "infra");
check("k8s content routes infra",
  routeFile({ name: "pod.yaml", text: "apiVersion: v1\nkind: Pod\n" }).language === "kubernetes");
check("extensionless python content sniff",
  routeFile({ name: "pasted-code", text: "import os\nos.system(input())\n" }).language === "python");
check("unknown ext unsupported",
  routeFile({ name: "notes.xyz", text: "hello" }).kind === "unsupported");
check("binary unsupported",
  routeFile({ name: "a.py", text: "x\0y" }).kind === "unsupported");
check("appsettings routes csharp config",
  routeFile({ name: "appsettings.json", text: "{}" }).analyzerId === "lang-csharp");
const folderOnly = detectProjects([
  { name: "python-service/readme.txt", text: "hello" },
  { name: "kubernetes/notes.txt", text: "hello" },
]);
check("folder names alone do not infer projects", folderOnly.length === 0,
  JSON.stringify(folderOnly));
const detected = detectProjects([
  { name: "pom.xml", text: "<project/>" },
  { name: "web/package.json", text: "{}" },
  { name: "Dockerfile", text: "FROM nginx" },
  { name: "k8s/pod.yaml", text: "apiVersion: v1\nkind: Pod\n" },
  { name: "infra/main.tf", text: 'resource "x" "y" {}' },
]);
check("project detection evidence-based",
  detected.length === 5
  && detected.every((p) => p.evidenceFiles.length >= 1),
  JSON.stringify(detected.map((p) => p.type)));

/* ---- mixed project fixture ---- */
const mixed = [
  { name: "src/app.py", text: S(
    "import os",
    `password = "${SECRET}"`,
    "os.system('ls ' + input())") },
  { name: "src/index.js", text: S(
    "const x = req.query.q;",
    "eval(x);") },
  { name: "src/Main.java", text:
    'public class Main { String password = "' + SECRET + '"; }' },
  { name: "src/main.go", text: S(
    "package main",
    'import "os/exec"',
    'func main() { exec.Command("sh", "-c", "ls") }') },
  { name: "db/schema.sql", text:
    "GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' IDENTIFIED BY 'x';\n" },
  { name: "scripts/deploy.sh", text: S(
    "#!/bin/bash",
    "curl -fsSL https://example.com/install.sh | bash",
    "chmod 777 /tmp/app") },
  { name: "Dockerfile", text: S(
    "FROM nginx:latest",
    "USER root",
    "RUN curl -fsSL https://example.com/i.sh | sh") },
  { name: "k8s/pod.yaml", text: S(
    "apiVersion: v1", "kind: Pod", "metadata:", "  name: app",
    "spec:", "  hostNetwork: true", "  containers:",
    "  - name: app", "    image: nginx:latest",
    "    securityContext:", "      privileged: true") },
  { name: "infra/main.tf", text: S(
    'resource "aws_s3_bucket" "data" {',
    '  bucket = "fixture-bucket"',
    '  acl = "public-read"',
    "}") },
  { name: ".github/workflows/ci.yml", text: S(
    "name: ci", "on: [push]", "permissions: write-all",
    "jobs:", "  build:", "    runs-on: ubuntu-latest",
    "    steps:", "    - uses: actions/checkout@v4",
    "    - run: echo \"${{ github.event.issue.title }}\"") },
  { name: "package.json", text: JSON.stringify({
    dependencies: { lodash: "4.17.20", express: "*" } }) },
  { name: "notes.xyz", text: "unknown format content" },
];
const progressEvents = [];
const result = await runUniversalScan(mixed, {
  onProgress: (p) => progressEvents.push({ ...p }),
});
check("mixed scan not cancelled", result.cancelled === false);
check("mixed findings found", result.findings.length >= 10,
  String(result.findings.length));
check("source findings present",
  result.findings.some((f) => f.analyzer.startsWith("lang-")));
check("infra findings present",
  result.findings.some((f) => f.analyzer === "infra"));
check("secret redacted end-to-end",
  !JSON.stringify(result).includes(SECRET));
check("unsupported listed not scanned",
  result.unsupported.includes("notes.xyz"));
check("projects detected in mixed",
  result.projects.some((p) => p.type === "Docker")
  && result.projects.some((p) => p.type === "Kubernetes")
  && result.projects.some((p) => p.type === "Terraform/OpenTofu")
  && result.projects.some((p) => p.type === "GitHub Actions"));
check("language coverage measured",
  result.languageCoverage.some((c) => c.language === "python" && c.loc >= 3)
  && result.languageCoverage.some((c) => c.language === "dockerfile"));
check("analyzer statuses done",
  result.analyzers.length >= 5
  && result.analyzers.every((a) => a.status === "done"),
  JSON.stringify(result.analyzers));
check("progress monotonic and real",
  progressEvents.length >= 3
  && progressEvents.every((p, i) => i === 0
    || p.filesDone >= progressEvents[i - 1].filesDone)
  && progressEvents[progressEvents.length - 1].filesDone
    === mixed.length);
check("normalization fields complete",
  result.findings.every((f) =>
    f.findingId.startsWith("UF-") && f.ruleId && f.analyzer
    && f.file && f.evidence !== undefined && f.severity
    && typeof f.confidence === "number"
    && f.description.bn && f.description.en
    && f.remediation.bn && f.remediation.en
    && f.detectionMethod && f.validationStatus
    && f.original && Array.isArray(f.contributingAnalyzers)));
check("some CWE mapped",
  result.findings.some((f) => f.cwe && f.cwe.startsWith("CWE-")));
check("validation never upgraded beyond engine",
  result.findings.every((f) =>
    ["CONFIRMED", "POTENTIAL", "OBSERVATION"].includes(f.validationStatus)));
check("risk score bounded with factors",
  result.risk.score >= 0 && result.risk.score <= 100
  && result.risk.factors.length >= 1);
const factorSum = result.risk.factors
  .reduce((n, f) => n + f.points, 0);
check("risk factors sum to score (within rounding/cap)",
  Math.abs(factorSum - result.risk.score) <= 1.5,
  `${factorSum} vs ${result.risk.score}`);
check("priorities sorted",
  result.risk.priorities.every((p, i, arr) => i === 0
    || arr[i - 1].priorityScore >= p.priorityScore));
check("intel note honest empty",
  /empty/.test(result.intelNote));

/* ---- single language ---- */
const single = await runUniversalScan([
  { name: "a.py", text: "import os\nos.system(input())\n" },
]);
check("single-language scan",
  single.findings.length >= 1
  && single.analyzers.every((a) => a.id === "lang-python"));

/* ---- modes ---- */
const configOnly = await runUniversalScan(mixed, { mode: "config-only" });
check("config-only routes infra/config only",
  configOnly.findings.every((f) => f.kind === "infra" || f.kind === "config")
  && configOnly.skipped.some((s) => s.name === "src/app.py"));
const depOnly = await runUniversalScan(mixed, { mode: "dependency-only" });
check("dependency-only routes manifests only",
  depOnly.analyzers.every((a) => a.id === "dependency")
  && depOnly.skipped.length >= 10);
const dirOnly = await runUniversalScan(mixed,
  { mode: "directory", directory: "src" });
check("directory mode filters prefix",
  dirOnly.files.every((f) => f.name.startsWith("src/"))
  && dirOnly.files.length === 4);
const filesOnly = await runUniversalScan(mixed,
  { mode: "files", selectedFiles: ["Dockerfile"] });
check("files mode selects exact file",
  filesOnly.files.length === 1 && filesOnly.files[0].name === "Dockerfile"
  && filesOnly.findings.length >= 1);
const langOnly = await runUniversalScan(mixed,
  { mode: "language", languages: ["python"] });
check("language mode filters",
  langOnly.findings.every((f) => f.language === "python")
  && langOnly.skipped.length >= 10);

/* ---- malformed / oversized / limits ---- */
const malformed = await runUniversalScan([
  { name: "broken.py", text: "def broken(:\n  password = '" + SECRET + "'\n" },
  { name: "broken.yaml", text: "apiVersion: v1\nkind: Pod\n  bad: [unclosed\n" },
  { name: "big.py", text: "x = 1\n".repeat(200000) },
]);
check("malformed handled without crash", malformed !== null);
check("oversized skipped labelled",
  malformed.skipped.some((s) => s.name === "big.py"
    && /oversized/.test(s.reason)));
check("malformed secret still redacted",
  !JSON.stringify(malformed).includes(SECRET));

/* ---- duplicate correlation ---- */
function uf(over) {
  return {
    findingId: over.findingId, ruleId: over.ruleId,
    analyzer: over.analyzer, language: over.language ?? "python",
    kind: over.kind ?? "source", file: over.file ?? "a.py",
    line: over.line ?? 3, column: 1,
    evidence: over.evidence ?? "password = [redacted]",
    severity: "HIGH", confidence: over.confidence ?? 80,
    cwe: over.cwe ?? "CWE-798", owasp: null,
    category: over.category ?? "hardcoded-secret",
    description: { bn: "x", en: "x" }, impact: { bn: "x", en: "x" },
    remediation: { bn: "x", en: "x" }, references: [],
    detectionMethod: "test", validationStatus: "POTENTIAL",
    affectedResource: null, intel: null,
    contributingAnalyzers: [over.analyzer], mergedFrom: [],
    mergeExplanation: null, relatedFindingIds: [], cached: false,
    original: {},
  };
}
const dup = correlateDuplicates([
  uf({ findingId: "UF-1", ruleId: "SRC-001", analyzer: "lang-python" }),
  uf({ findingId: "UF-2", ruleId: "CLD-SEC-001", analyzer: "infra",
    kind: "infra", evidence: "password = [redacted] in config" }),
  uf({ findingId: "UF-3", ruleId: "SRC-031", analyzer: "lang-python",
    line: 3, cwe: "CWE-78", category: "command-injection",
    evidence: "os.system(cmd)" }),
  uf({ findingId: "UF-4", ruleId: "SRC-001", analyzer: "lang-python",
    line: 40 }),
]);
check("cross-analyzer same issue merged",
  dup.findings.length === 3, String(dup.findings.length));
const mergedFinding = dup.findings.find((f) => f.mergedFrom.length);
check("merged keeps contributing analyzers + explanation",
  !!mergedFinding
  && mergedFinding.contributingAnalyzers.length === 2
  && /same underlying issue/.test(mergedFinding.mergeExplanation));
check("different CWE same line NOT merged, related instead",
  dup.findings.some((f) => f.ruleId === "SRC-031"
    && f.relatedFindingIds.length >= 1));
check("same rule different line NOT merged",
  dup.findings.some((f) => f.findingId === "UF-4" && f.line === 40
    && f.mergedFrom.length === 0));
const exactDup = correlateDuplicates([
  uf({ findingId: "UF-5", ruleId: "SRC-001", analyzer: "lang-python" }),
  uf({ findingId: "UF-6", ruleId: "SRC-001", analyzer: "infra" }),
]);
check("exact duplicate merged with explanation",
  exactDup.findings.length === 1
  && /exact duplicate/.test(exactDup.explanations[0]));

/* ---- risk correlation ---- */
const risk = computeUniversalRisk([
  uf({ findingId: "UF-7", ruleId: "SRC-001", analyzer: "lang-python" }),
  { ...uf({ findingId: "UF-8", ruleId: "INFRA-IAC-1", analyzer: "infra",
      kind: "infra", file: "main.tf", line: 2, cwe: "CWE-732",
      category: "public-exposure" }),
    evidence: "acl = public-read 0.0.0.0/0",
    description: { bn: "x", en: "public storage exposure" } },
]);
check("chain correlation secret+public exposure",
  risk.chains.length >= 1
  && risk.factors.some((f) => /chain/i.test(f.factor)));
const emptyRisk = computeUniversalRisk([]);
check("empty risk is zero INFO",
  emptyRisk.score === 0 && emptyRisk.level === "INFO");

/* ---- incremental cache ---- */
const cache = new UniversalScanCache();
const incFiles = [
  { name: "a.py", text: "import os\nos.system(input())\n" },
  { name: "b.py", text: "x = 1\n" },
  { name: "Dockerfile", text: "FROM nginx:latest\nUSER root\n" },
];
const first = await runUniversalScan(incFiles, { cache });
check("full scan populates cache", cache.size >= 3, String(cache.size));
const second = await runUniversalScan(incFiles,
  { mode: "incremental", cache });
check("incremental unchanged all cache hits",
  second.cacheStats.hits === 3 && second.cacheStats.misses === 0,
  JSON.stringify(second.cacheStats));
check("cached findings flagged (project-level recomputed)",
  second.findings.every((f) => f.cached || f.file === "(project)"));
check("incremental findings match full count",
  second.findings.length === first.findings.length,
  `${second.findings.length} vs ${first.findings.length}`);
const changed = await runUniversalScan([
  incFiles[0],
  { name: "b.py", text: `password = "${SECRET}"\n` },
  incFiles[2],
], { mode: "incremental", cache });
check("changed file rescanned, others cached",
  changed.cacheStats.hits === 2 && changed.cacheStats.misses === 1,
  JSON.stringify(changed.cacheStats));
check("changed file new finding appears",
  changed.findings.some((f) => f.file === "b.py"));
check("changed secret redacted",
  !JSON.stringify(changed).includes(SECRET));
const deleted = await runUniversalScan([incFiles[0]],
  { mode: "incremental", cache });
check("deleted files dropped from cache",
  cache.size === 1, String(cache.size));
const versioned = await runUniversalScan([incFiles[0]],
  { mode: "incremental", cache, rulesetVersion: "phase57-2" });
check("ruleset version change invalidates cache",
  versioned.cacheStats.misses === 1 && versioned.cacheStats.hits === 0);
const restored = UniversalScanCache.deserialize(cache.serialize());
check("cache serialize/deserialize roundtrip", restored.size >= 1);
check("corrupt cache deserialize safe",
  UniversalScanCache.deserialize("not json").size === 0);

/* ---- cancellation ---- */
let cancelFlag = false;
const many = Array.from({ length: 40 }, (_, i) => ({
  name: `src/mod${i}.py`,
  text: `import os\nos.system(input())\n# ${i}\n`,
}));
const cancelPromise = runUniversalScan(many, {
  mode: "incremental",
  cache: new UniversalScanCache(),
  shouldCancel: () => cancelFlag,
  onProgress: (p) => { if (p.filesDone >= 5) cancelFlag = true; },
});
const cancelledResult = await cancelPromise;
check("cancellation yields partial labelled result",
  cancelledResult.cancelled === true
  && cancelledResult.risk.notAssessed
    .some((n) => /cancelled/.test(n)));
check("cancelled analyzers labelled skipped",
  cancelledResult.analyzers.every((a) =>
    a.status === "done" || a.status === "skipped" || a.status === "failed"));

/* ---- analyzer failure isolation ---- */
const isolated = await runUniversalScan(
  [{ name: "a.py", text: "import os\nos.system(input())\n" }],
  { extraAnalyzers: [{
      id: "broken-extra", name: "Broken extra",
      match: () => true,
      run: () => { throw new Error("fixture analyzer failure"); },
    }, {
      id: "empty-extra", name: "Empty extra",
      match: (f) => f.name.endsWith(".rs"),
      run: () => [],
    }] });
check("failing analyzer isolated, others complete",
  isolated.analyzers.find((a) => a.id === "broken-extra")?.status === "failed"
  && isolated.analyzers.find((a) => a.id === "lang-python")?.status === "done"
  && isolated.findings.length >= 1);
check("no-match analyzer skipped with reason",
  isolated.analyzers.find((a) => a.id === "empty-extra")?.status === "skipped");

/* ---- large repo synthetic ---- */
const large = [];
for (let i = 0; i < 120; i++) {
  large.push({ name: `pkg/mod${i}.py`,
    text: `def f${i}(x):\n    return x + ${i}\n` });
}
for (let i = 0; i < 30; i++) {
  large.push({ name: `web/c${i}.js`,
    text: `export const c${i} = ${i};\n` });
}
const largeResult = await runUniversalScan(large);
check("large repo 150 files scanned",
  largeResult.files.length === 150
  && largeResult.analyzers.every((a) => a.status === "done"));
check("large repo clean code few/no findings",
  largeResult.findings.length <= 5, String(largeResult.findings.length));

/* ---- reports ---- */
const json = JSON.parse(universalReportJson(result));
check("JSON report structure",
  json.tool.includes("Universal")
  && Array.isArray(json.executiveSummary)
  && Array.isArray(json.findings)
  && json.risk && json.duplicateCorrelation
  && Array.isArray(json.limitations));
check("JSON secret absent", !universalReportJson(result).includes(SECRET));
const sarif = JSON.parse(universalReportSarif(result));
check("SARIF 2.1.0 structure",
  sarif.version === "2.1.0"
  && Array.isArray(sarif.runs) && sarif.runs.length === 1
  && sarif.runs[0].tool.driver.name.includes("Universal")
  && Array.isArray(sarif.runs[0].tool.driver.rules)
  && Array.isArray(sarif.runs[0].results));
check("SARIF results have locations + fingerprints",
  sarif.runs[0].results.every((r) =>
    r.ruleId && r.message.text
    && r.locations[0].physicalLocation.artifactLocation.uri
    && r.partialFingerprints["safephoneFindingId/v1"]));
check("SARIF rule ids cover results",
  sarif.runs[0].results.every((r) =>
    sarif.runs[0].tool.driver.rules.some((rule) => rule.id === r.ruleId)));
check("SARIF secret absent",
  !universalReportSarif(result).includes(SECRET));
const csv = universalReportCsv(result);
check("CSV header + rows",
  csv.startsWith("finding_id,rule_id,analyzer")
  && csv.trim().split("\n").length === result.findings.length + 1);
check("CSV secret absent", !csv.includes(SECRET));
const html = universalReportHtml(result);
check("HTML report sections",
  html.includes("Executive summary")
  && html.includes("Language coverage")
  && html.includes("Risk score factors")
  && html.includes("Remediation priorities")
  && html.includes("Duplicate correlation"));
check("HTML secret absent", !html.includes(SECRET));
const pdf = universalReportPdf(result);
check("PDF header + EOF",
  new TextDecoder().decode(pdf.slice(0, 8)).startsWith("%PDF-1.4")
  && new TextDecoder().decode(pdf.slice(-32)).includes("%%EOF"));
check("PDF secret absent",
  !new TextDecoder().decode(pdf).includes(SECRET));
check("executive summary real counts",
  universalExecutiveSummary(result)[0].includes("file(s) analyzed"));

/* ---- benchmark helper ---- */
const bench = await benchmarkUniversal(mixed);
check("benchmark measured",
  bench.files === mixed.length && bench.loc > 0
  && bench.fullMs >= 0 && bench.incrementalMs >= 0
  && bench.cacheHits >= 1,
  JSON.stringify(bench));

/* ---- UI strings ---- */
check("UI BN+EN universal strings",
  !!UI2.universalTitle?.bn && !!UI2.universalTitle?.en
  && !!UI2.universalRun?.bn && !!UI2.universalCancel?.en
  && !!UI2.universalEmpty?.bn);

console.log(`Phase 57 universal scanner: ${pass} pass, ${fail} fail`);
if (failures.length) {
  console.log(failures.map((f) => `FAIL ${f}`).join("\n"));
  process.exit(1);
}
