/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/** Phase 33 CLI + LSP tests — run real commands on synthetic
 * fixtures in a temp directory. No network, no external targets. */
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const cli = join(here, "safephone.mjs");
const lsp = resolve(here, "..", "lsp", "safephone-lsp.mjs");
let passed = 0;
let failed = 0;
function check(name, cond) {
  if (cond) { passed++; console.log(`OK   ${name}`); }
  else { failed++; console.log(`FAIL ${name}`); }
}
function run(args, cwd) {
  const proc = spawnSync(process.execPath, [cli, ...args],
    { encoding: "utf8", cwd, timeout: 60000 });
  return { code: proc.status, out: proc.stdout ?? "", err: proc.stderr ?? "" };
}

const dir = mkdtempSync(join(tmpdir(), "safephone-cli-test-"));
writeFileSync(join(dir, "app.js"), "eval(userInput);\nconst DEBUG = true;\n");
writeFileSync(join(dir, "clean.js"), "const x = 1 + 2;\n");
writeFileSync(join(dir, "package.json"),
  JSON.stringify({ dependencies: { lodash: "*" } }));
writeFileSync(join(dir, "Dockerfile"), "FROM node:latest\nUSER root\n");
writeFileSync(join(dir, "deploy.yaml"),
  "apiVersion: apps/v1\nkind: Deployment\nspec:\n  template:\n"
  + "    spec:\n      containers:\n        - name: app\n"
  + "          image: nginx:latest\n          securityContext:\n"
  + "            privileged: true\n");
writeFileSync(join(dir, "openapi.json"), JSON.stringify({
  openapi: "3.0.0", info: { title: "x", version: "1" },
  paths: { "/a": { get: { responses: { 200: { description: "ok" } } } } },
}));
writeFileSync(join(dir, "safephone.config.json"),
  JSON.stringify({ failOn: "CRITICAL", exclude: [] }));

let r = run(["version"], dir);
check("cli: version", r.code === 0 && r.out.includes("v2.0.0"));
r = run(["doctor", "--format", "json"], dir);
check("cli: doctor json ok", r.code === 0 && JSON.parse(r.out).ok === true);
r = run(["status", dir, "--format", "json"], dir);
check("cli: status counts files by kind",
  r.code === 0 && JSON.parse(r.out).files >= 5);
r = run(["scan", "file", join(dir, "app.js"), "--fail-on", "HIGH"], dir);
check("cli: scan file detects eval, gate fails exit 1",
  r.code === 1 && r.out.includes("SRC-020"));
r = run(["scan", "file", join(dir, "clean.js")], dir);
check("cli: clean file passes gate exit 0", r.code === 0);
r = run(["scan", "project", dir, "--format", "json", "--quiet"], dir);
const report = JSON.parse(r.out);
check("cli: scan project json report with real findings",
  (r.code === 0 || r.code === 1) && report.findings.length > 0
  && report.toolVersion === "2.0.0");
r = run(["scan", "project", dir, "--fail-on", "HIGH", "--quiet"], dir);
check("cli: --fail-on HIGH overrides config, exit 1", r.code === 1);
r = run(["scan", "dependencies", dir, "--quiet"], dir);
check("cli: scan dependencies finds unpinned lodash",
  r.out.includes("SUP-007"));
r = run(["scan", "container", dir, "--quiet"], dir);
check("cli: scan container finds Dockerfile issues",
  r.out.includes("CLD-DKR"));
r = run(["scan", "kubernetes", dir, "--quiet"], dir);
check("cli: scan kubernetes runs cloud engine on manifests",
  r.code === 0 || r.code === 1);
r = run(["scan", "api", join(dir, "openapi.json"), "--quiet"], dir);
check("cli: scan api audits OpenAPI spec", r.out.includes("API-"));
r = run(["scan", "network", join(dir, "app.js"), "--quiet"], dir);
check("cli: scan network on local file, no network use",
  r.code === 0 || r.code === 1);
r = run(["findings", join(dir, "app.js")], dir);
check("cli: findings lists findings", r.out.includes("SRC-020"));
r = run(["analyze", join(dir, "app.js"), "--format", "csv"], dir);
check("cli: analyze csv output", r.out.startsWith('"ruleId"'));
r = run(["report", dir, "--format", "sarif",
  "--out", join(dir, "out.sarif.json"), "--quiet"], dir);
check("cli: report writes valid SARIF file",
  existsSync(join(dir, "out.sarif.json"))
  && JSON.parse(readFileSync(join(dir, "out.sarif.json"), "utf8"))
    .version === "2.1.0");
r = run(["workflow", "list", "--format", "json"], dir);
check("cli: workflow list exposes automation catalog",
  JSON.parse(r.out).length === 26);
writeFileSync(join(dir, "wf.json"), JSON.stringify({
  id: "cli-hash", name: "hash", version: 1, description: "",
  trigger: { type: "manual" }, enabled: true,
  steps: [{ id: "s1", action: "file.hash",
    input: { name: "a.txt", text: "hello" } }],
}));
r = run(["workflow", "run", join(dir, "wf.json")], dir);
check("cli: workflow run executes real action",
  r.code === 0 && r.out.includes("completed"));
r = run(["plugin", "list", "--format", "json"], dir);
check("cli: plugin list shows 5 first-party plugins",
  JSON.parse(r.out).length === 5);
writeFileSync(join(dir, "plugin-input.json"),
  JSON.stringify({ text: "HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n" }));
r = run(["plugin", "run", "bd.safephone.headers",
  "--input", join(dir, "plugin-input.json")], dir);
check("cli: plugin run executes first-party plugin", r.code === 0);
r = run(["rules", "list"], dir);
check("cli: rules list shows 95 source rules, honest AST note",
  r.out.includes("95") && r.out.includes("Java/Kotlin/JS-TS/Python/PHP/Go/C-C++/Rust/C#/Swift/Dart/Ruby AST"));
r = run(["rules", "init", join(dir, "rule.json")], dir);
check("cli: rules init writes example", r.code === 0
  && existsSync(join(dir, "rule.json")));
r = run(["rules", "validate", join(dir, "rule.json")], dir);
check("cli: rules validate ok", r.code === 0 && r.out.includes("OK"));
r = run(["rules", "test", join(dir, "rule.json")], dir);
check("cli: rules test fixtures pass", r.code === 0
  && r.out.includes("2 passed"));
r = run(["rules", "package", join(dir, "rule.json"),
  join(dir, "pack.json")], dir);
check("cli: rules package with sha256 integrity",
  r.code === 0 && JSON.parse(readFileSync(join(dir, "pack.json"), "utf8"))
    .sha256.length === 64);
writeFileSync(join(dir, "bad-rule.json"), JSON.stringify({
  id: "BAD-001", name: "x", description: "x", severity: "HIGH",
  confidence: 50, languages: ["all"],
  match: { kind: "literal", pattern: "x" },
  evidence: "x", remediation: "x", version: "1.0.0",
  code: "process.exit(1)",
}));
r = run(["rules", "validate", join(dir, "bad-rule.json")], dir);
check("cli: rule with code field rejected exit 1", r.code === 1);
r = run(["scan", "file", join(dir, "app.js"),
  "--rules", join(dir, "rule.json"), "--quiet"], dir);
check("cli: custom rule applied during scan",
  r.out.includes("CUSTOM-001"));
r = run(["config", "show"], dir);
check("cli: config show reads safephone.config.json",
  JSON.parse(r.out).failOn === "CRITICAL");
r = run(["config", "validate", join(dir, "safephone.config.json")], dir);
check("cli: config validate ok", r.code === 0);
writeFileSync(join(dir, "bad-config.json"),
  JSON.stringify({ failOn: "SEVERE" }));
r = run(["config", "validate", join(dir, "bad-config.json")], dir);
check("cli: invalid config exit 1", r.code === 1);
r = run(["test"], dir);
check("cli: self-test passes", r.code === 0
  && r.out.includes("4/4 self-tests passed"));
r = run(["bogus-command"], dir);
check("cli: unknown command usage exit 2", r.code === 2);
r = run(["scan"], dir);
check("cli: missing scan args usage exit 2", r.code === 2);
r = run(["scan", "file", join(dir, "missing.js")], dir);
check("cli: missing path runtime exit 3", r.code === 3);
r = run(["scan", "file", join(dir, "app.js"), "--format", "yaml"], dir);
check("cli: unknown format usage exit 2", r.code === 2);
r = run(["help"], dir);
check("cli: help documents exit codes",
  r.code === 0 && r.out.includes("Exit codes"));

/* ---------- scripted LSP client ---------- */
async function lspTest() {
  const proc = spawn(process.execPath, [lsp],
    { stdio: ["pipe", "pipe", "pipe"] });
  const messages = [];
  let buffer = Buffer.alloc(0);
  proc.stdout.on("data", (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    for (;;) {
      const headerEnd = buffer.indexOf("\r\n\r\n");
      if (headerEnd === -1) return;
      const length = Number(/Content-Length:\s*(\d+)/
        .exec(buffer.subarray(0, headerEnd).toString())[1]);
      const start = headerEnd + 4;
      if (buffer.length < start + length) return;
      messages.push(JSON.parse(
        buffer.subarray(start, start + length).toString()));
      buffer = buffer.subarray(start + length);
    }
  });
  const send = (msg) => {
    const body = JSON.stringify(msg);
    proc.stdin.write(`Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`);
  };
  const waitFor = async (pred, label) => {
    for (let i = 0; i < 100; i++) {
      const found = messages.find(pred);
      if (found) return found;
      await new Promise((res) => setTimeout(res, 50));
    }
    throw new Error(`LSP timeout: ${label}`);
  };
  send({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} });
  const init = await waitFor((m) => m.id === 1, "initialize");
  check("lsp: initialize returns capabilities + serverInfo",
    init.result.capabilities.textDocumentSync === 1
    && init.result.serverInfo.name.includes("SafePhone"));
  send({ jsonrpc: "2.0", method: "initialized", params: {} });
  send({ jsonrpc: "2.0", method: "textDocument/didOpen", params: {
    textDocument: { uri: "file:///tmp/app.js", languageId: "javascript",
      version: 1, text: "eval(userInput);\n" },
  } });
  const diag = await waitFor(
    (m) => m.method === "textDocument/publishDiagnostics"
      && m.params.diagnostics.length > 0, "diagnostics");
  check("lsp: didOpen publishes diagnostics with severity mapping",
    diag.params.diagnostics.some((d) => d.code === "SRC-020"
      && d.severity === 1 && d.range.start.line === 0));
  send({ jsonrpc: "2.0", method: "textDocument/didChange", params: {
    textDocument: { uri: "file:///tmp/app.js", version: 2 },
    contentChanges: [{ text: "const x = 1;\n" }],
  } });
  await new Promise((res) => setTimeout(res, 300));
  const lastDiag = [...messages].reverse().find(
    (m) => m.method === "textDocument/publishDiagnostics");
  check("lsp: didChange to clean code clears diagnostics",
    lastDiag.params.diagnostics.length === 0);
  send({ jsonrpc: "2.0", id: 2, method: "safephone/scanWorkspace",
    params: { project: "ws", files: [
      { name: "a.js", text: "eval(x);\n" }] } });
  const scan = await waitFor((m) => m.id === 2, "scanWorkspace");
  check("lsp: scanWorkspace returns findings and gate",
    scan.result.findings.length > 0
    && scan.result.gate.passed === false);
  send({ jsonrpc: "2.0", id: 3, method: "unknown/method", params: {} });
  const unknown = await waitFor((m) => m.id === 3, "unknown");
  check("lsp: unknown method returns JSON-RPC error",
    unknown.error?.code === -32601);
  send({ jsonrpc: "2.0", id: 4, method: "shutdown", params: null });
  await waitFor((m) => m.id === 4, "shutdown");
  send({ jsonrpc: "2.0", method: "exit" });
  const exitCode = await new Promise((res) => proc.on("exit", res));
  check("lsp: shutdown + exit terminates with code 0", exitCode === 0);
}

/* Phase 35: enterprise CLI (local state file, central authz). */
{
  const state = join(dir, "enterprise-state.json");
  let e = run(["enterprise", "init-org", "Acme", "--actor", "alice",
    "--state", state], dir);
  check("cli enterprise: init-org", e.code === 0
    && e.out.includes("org-0001"));
  e = run(["enterprise", "invite", "org-0001", "carol",
    "security-analyst", "--actor", "alice", "--state", state], dir);
  const token = e.out.split(": ").pop().trim();
  check("cli enterprise: invite issues token once",
    e.code === 0 && token.length === 48
    && !readFileSync(state, "utf8").includes(token));
  e = run(["enterprise", "accept", token, "--actor", "carol",
    "--state", state], dir);
  check("cli enterprise: accept joins", e.code === 0
    && e.out.includes("security-analyst"));
  e = run(["enterprise", "check", "org-0001", "findings:export",
    "--actor", "mallory", "--state", state], dir);
  check("cli enterprise: non-member denied exit 1",
    e.code === 1 && e.out.includes("DENY"));
  e = run(["enterprise", "add-record", "org-0001", "Finding-1",
    "--actor", "carol", "--state", state], dir);
  check("cli enterprise: member adds tenant record", e.code === 0);
  e = run(["enterprise", "records", "org-0001", "--actor",
    "mallory", "--state", state], dir);
  check("cli enterprise: cross-tenant records denied", e.code === 1);
  e = run(["enterprise", "audit", "org-0001", "--actor", "alice",
    "--state", state], dir);
  check("cli enterprise: audit chain valid via CLI",
    e.code === 0 && e.out.includes("audit chain valid: true"));
}

await lspTest();
console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
