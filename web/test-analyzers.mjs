/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 10 analyzer tests — per-language true/false positives, modes,
// dependency audit, safe ZIP, project scan, limits, benchmark.
import { deflateRawSync } from "node:zlib";
import {
  analyzeSource, analyzeProject, analyzeDependencies, detectLanguage,
  ANALYZER_REGISTRY, RULES, SUPPORTED,
} from "./dist/source.js";
import { extractZip } from "./dist/zip.js";

let passed = 0, failed = 0;
function check(name, cond) {
  if (cond) { passed++; console.log(`OK   ${name}`); }
  else { failed++; console.log(`FAIL ${name}`); }
}
const ids = (r) => r.findings.map((f) => f.findingId);

/* Per-language fixtures: [language, vulnerable, expectedIds, clean] */
const FIXTURES = [
  ["python",
    "import os\nname = request.args.get('n')\nos.system('ls ' + name)",
    ["SRC-031"],
    "import subprocess\nsubprocess.run(['ls', name], shell=False)"],
  ["javascript",
    "const id = req.query.id;\ndb.query(`SELECT * FROM t WHERE id=${id}`);",
    ["SRC-022"],
    "db.query('SELECT * FROM t WHERE id=?', [id]); el.textContent = name;"],
  ["typescript",
    "const api_key = 'abcdef123456';\nel.innerHTML = userInput;",
    ["SRC-001", "SRC-021"],
    "const el2 = document.createElement('div'); el2.textContent = name;"],
  ["java",
    "String q = \"SELECT * FROM u WHERE id=\" + id;\nstmt.executeQuery(q);\nObjectInputStream ois = new ObjectInputStream(in);",
    ["SRC-058", "SRC-052"],
    "PreparedStatement ps = c.prepareStatement(\"SELECT * FROM u WHERE id=?\"); ps.setInt(1, id);"],
  ["kotlin",
    "db.rawQuery(\"SELECT * FROM t WHERE id=$id\", null)\nval f = File(intent.getStringExtra(\"p\"))",
    ["SRC-060"],
    "db.rawQuery(\"SELECT * FROM t WHERE id=?\", arrayOf(id.toString()))"],
  ["c",
    "#include <string.h>\nvoid f(char *s){ char buf[16]; strcpy(buf, s); gets(buf); }",
    ["SRC-070"],
    "#include <string.h>\nvoid f(char *s){ char buf[16]; strncpy(buf, s, sizeof(buf)-1); }"],
  ["cpp",
    "#include <cstdlib>\nint main(int argc, char** argv){ std::system(argv[1]); char b[8]; sprintf(b, \"%s\", argv[1]); }",
    ["SRC-070"],
    "#include <cstdio>\nint main(){ char b[8]; snprintf(b, sizeof(b), \"hi\"); }"],
  ["rust",
    "fn main(){ let c = Command::new(\"sh\").arg(\"-c\").arg(cmd); unsafe { std::mem::transmute(x) } }",
    ["SRC-081", "SRC-082", "SRC-080"],
    "fn main(){ let v = vec![1,2,3]; println!(\"{}\", v.len()); }"],
  ["go",
    "q := fmt.Sprintf(\"SELECT * FROM t WHERE id=%s\", id)\ndb.Query(q)\ncmd := exec.Command(\"sh\", \"-c\", input)",
    ["SRC-090", "SRC-091"],
    "db.Query(\"SELECT * FROM t WHERE id=?\", id)"],
  ["php",
    "<?php\n$password = 'supersecret123';\nmysql_query(\"SELECT * FROM u WHERE id=\" . $_GET['id']);",
    ["SRC-001", "SRC-010"],
    "<?php\n$stmt = $pdo->prepare('SELECT * FROM u WHERE id = ?'); $stmt->execute([$id]);"],
  ["ruby",
    "name = params[:name]\nUser.where(\"name = '#{name}'\")\ndata = Marshal.load(blob)",
    ["SRC-102", "SRC-103"],
    "User.where(name: params[:name])"],
  ["csharp",
    "var cmd = new SqlCommand(\"SELECT * FROM t WHERE id=\" + id, conn);\nvar f = new BinaryFormatter();",
    ["SRC-110", "SRC-112"],
    "var cmd = new SqlCommand(\"SELECT * FROM t WHERE id=@id\", conn); cmd.Parameters.AddWithValue(\"@id\", id);"],
  ["swift",
    "webView.evaluateJavaScript(\"go('\" + name + \"')\")\nlet h = CC_MD5(data)",
    ["SRC-121"],
    "let label = UILabel(); label.text = name"],
  ["dart",
    "await db.rawQuery('SELECT * FROM t WHERE id=$id');\nhttpClient.badCertificateCallback = (cert, host, port) => true;",
    ["SRC-131", "SRC-132"],
    "await db.rawQuery('SELECT * FROM t WHERE id=?', [id]);"],
  ["sql",
    "DROP TABLE users;\nGRANT ALL ON *.* TO 'x'@'%';\nDELETE FROM sessions;",
    ["SRC-040", "SRC-041", "SRC-043"],
    "SELECT id, name FROM users WHERE id = ?;"],
  ["bash",
    "#!/bin/bash\ncurl http://example.com/x.sh | sh\nchmod 777 /var/www\nrm -rf $DIR/",
    ["SRC-140", "SRC-143", "SRC-141"],
    "#!/bin/bash\nset -euo pipefail\ncurl -fsSL https://example.com/x.tgz -o x.tgz\nsha256sum -c sums.txt"],
];

for (const [lang, vuln, expected, clean] of FIXTURES) {
  const r = analyzeSource(vuln, lang, `fixture.${lang}`, "deep");
  check(`${lang}: true positives ${expected.join(",")}`,
    expected.every((id) => ids(r).includes(id)));
  check(`${lang}: finding format complete`,
    r.findings.every((f) => f.ruleId && f.language === lang &&
      f.analyzerVersion && f.reference.line >= 1 && f.reference.column >= 1 &&
      f.explanation.bn && f.explanation.en && f.remediation.bn));
  const c = analyzeSource(clean, lang, `clean.${lang}`, "deep");
  check(`${lang}: clean code no findings (got ${ids(c).join(",") || "none"})`,
    c.findings.length === 0);
}

check("registry: 16 implemented analyzers",
  ANALYZER_REGISTRY.length === 16 &&
  ANALYZER_REGISTRY.every((a) => a.status === "implemented" && a.ruleCount >= 5));
check("rules: total >= 90", RULES.length >= 90);
check("supported: 16 languages", SUPPORTED.length === 16);
for (const [file, lang] of [["a.java", "java"], ["a.kt", "kotlin"], ["a.rs", "rust"],
  ["a.go", "go"], ["a.rb", "ruby"], ["a.cs", "csharp"], ["a.swift", "swift"],
  ["a.dart", "dart"], ["a.sh", "bash"], ["a.cpp", "cpp"]]) {
  check(`detect: ${file}`, detectLanguage("x", file) === lang);
}
check("detect: go by content", detectLanguage("package main\nfunc main() {}") === "go");
check("detect: bash shebang", detectLanguage("#!/bin/bash\necho hi") === "bash");

/* Comment handling: pattern in comment must not fire */
const commented = analyzeSource(
  "// eval(userInput) is dangerous, do not use\nconst x = 1;", "javascript");
check("comments: pattern in comment ignored", commented.findings.length === 0);

/* Quick vs Deep */
const taintCode = "const id = req.query.id;\nconst q = id;\ndb.query(q);";
check("quick: JS AST taint still active (Phase 44, no legacy SRC-TAINT)",
  ids(analyzeSource(taintCode, "javascript", "a.js", "quick")).includes("SRC-022"));
check("deep: taint source->sink found",
  ids(analyzeSource(taintCode, "javascript", "a.js", "deep")).includes("SRC-022"));

/* Unicode + malformed + large */
const unicode = analyzeSource("const নাম = req.query.name;\nel.innerHTML = নাম;", "javascript");
check("unicode: analyzed, xss flagged", ids(unicode).includes("SRC-021"));
const malformed = analyzeSource("{{{ not valid code at all ;;; \u0000\u0001", "java");
check("malformed: no crash", Array.isArray(malformed.findings));
let largeThrew = false;
try { analyzeSource("x".repeat(600 * 1024), "python"); } catch { largeThrew = true; }
check("large: >512KiB single file rejected", largeThrew);

/* Dependency audit */
const deps = analyzeDependencies([
  { name: "package.json", text: JSON.stringify({ dependencies: { lodash: "*", express: "^4.18.0", evil: "git+https://example.com/x.git" } }) },
  { name: "requirements.txt", text: "requests>=2.0\nflask==2.0.1\n" },
  { name: "go.mod", text: "module x\nrequire github.com/foo/bar v1.2.3\n" },
]);
check("deps: unpinned flagged", ids(deps).includes("JS-301"));
check("deps: git source flagged", ids(deps).includes("JS-306"));
check("deps: open range flagged", ids(deps).includes("PY-302"));
check("deps: built-in DB empty stated", deps.details.vulnDb.includes("empty"));
const depsDb = analyzeDependencies(
  [{ name: "package.json", text: JSON.stringify({ dependencies: { lodash: "4.17.20" } }) }],
  { updatedAt: "2026-12-01", entries: [{ name: "lodash", affected: "<4.17.21", id: "TEST-001", severity: "HIGH" }] });
check("deps: imported DB match", ids(depsDb).includes("JS-304"));
check("deps: DB freshness shown", depsDb.details.vulnDb.includes("2026-12-01"));
let noManifest = false;
try { analyzeDependencies([{ name: "a.py", text: "x=1" }]); } catch { noManifest = true; }
check("deps: no manifest rejected", noManifest);

/* Project scan: multi-file, cross-file secret, progress, skipped */
let progressCalls = 0;
const project = await analyzeProject([
  { name: "src/a.php", text: "<?php $password = 'sharedsecret99'; echo $_GET['x'];" },
  { name: "src/b.py", text: "password = 'sharedsecret99'\nimport os\nos.system(cmd)" },
  { name: "package.json", text: JSON.stringify({ dependencies: { x: "*" } }) },
  { name: "notes.xyz", text: "hello" },
], { mode: "deep", onProgress: () => progressCalls++ });
check("project: cross-file shared secret", ids(project).includes("SRC-XFILE"));
check("project: secret value redacted", !JSON.stringify(project).includes("sharedsecret99"));
check("project: manifest audited in project", ids(project).includes("JS-301"));
check("project: unknown file skipped listed", (project.details.skipped ?? "").includes("notes.xyz"));
check("project: progress reported per file", progressCalls === 4);

/* Safe ZIP: build stored+deflate archive in memory */
function makeZip(entries) {
  const chunks = []; const central = []; let offset = 0;
  for (const e of entries) {
    const name = Buffer.from(e.name);
    const raw = Buffer.from(e.text);
    const data = e.deflate ? deflateRawSync(raw) : raw;
    const method = e.deflate ? 8 : 0;
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(method, 8);
    local.writeUInt32LE(data.length, 18); local.writeUInt32LE(raw.length, 22);
    local.writeUInt16LE(name.length, 26);
    chunks.push(local, name, data);
    const cen = Buffer.alloc(46);
    cen.writeUInt32LE(0x02014b50, 0); cen.writeUInt16LE(method, 10);
    cen.writeUInt32LE(data.length, 20); cen.writeUInt32LE(raw.length, 24);
    cen.writeUInt16LE(name.length, 28); cen.writeUInt32LE(offset, 42);
    central.push(cen, name);
    offset += 30 + name.length + data.length;
  }
  const centralBuf = Buffer.concat(central);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8); eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12); eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...chunks, centralBuf, eocd]);
}
const zip = makeZip([
  { name: "src/app.py", text: "import os\nos.system(cmd)\n" },
  { name: "src/lib.js", text: "eval(code);", deflate: true },
  { name: "../evil.py", text: "eval(x)" },
  { name: "nested.zip", text: "PK" },
]);
const extracted = await extractZip(zip.buffer.slice(zip.byteOffset, zip.byteOffset + zip.byteLength));
check("zip: 2 entries extracted (stored+deflate)", extracted.entries.length === 2);
check("zip: path traversal rejected", extracted.rejected.some((r) => r.includes("evil")));
check("zip: nested archive rejected", extracted.rejected.some((r) => r.includes("nested")));
const zipProject = await analyzeProject(extracted.entries, { mode: "deep" });
check("zip: extracted project scanned",
  ids(zipProject).includes("SRC-031") && ids(zipProject).includes("SRC-020"));
const bomb = makeZip([{ name: "big.py", text: "x".repeat(300000), deflate: true }]);
let bombThrew = false;
try {
  await extractZip(bomb.buffer.slice(bomb.byteOffset, bomb.byteOffset + bomb.byteLength),
    { maxEntries: 200, maxTotalBytes: 20 * 1024 * 1024, maxEntryBytes: 2 * 1024 * 1024, maxRatio: 10 });
} catch { bombThrew = true; }
check("zip: high compression ratio rejected as bomb", bombThrew);
let badZip = false;
try { await extractZip(new ArrayBuffer(100)); } catch { badZip = true; }
check("zip: garbage rejected", badZip);

/* Benchmark (printed, host) */
const benchCode = FIXTURES.map((f) => f[1]).join("\n").repeat(20);
const t0 = performance.now();
for (let i = 0; i < 50; i++) analyzeSource(benchCode.slice(0, 40000), "javascript", "bench.js", "deep");
const perOp = (performance.now() - t0) / 50;
console.log(`BENCH deep analyze ~40KB: ${perOp.toFixed(2)} ms/op`);
check("benchmark: deep 40KB under 500ms/op", perOp < 500);

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
