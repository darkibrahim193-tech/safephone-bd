/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 44 — JS/TS AST analyzer tests: every rule has a positive
// fixture and a safe (negative) fixture, plus parser coverage,
// framework context, dependencies, malformed/large input, reports
// and benchmark.
import {
  analyzeJs, analyzeJsProject, analyzeJsDependencySpecs, parseJs,
  JSTS_RULES, jstsReportSarif, jstsReportCsv, jstsReportHtml,
  benchmarkJs,
} from "./dist/jsts.js";
import { analyzeSource, analyzeProject, ANALYZER_REGISTRY } from "./dist/source.js";
import { builtinRuleCatalog } from "./dist/research.js";

let passed = 0, failed = 0;
function check(name, cond) {
  if (cond) { passed++; console.log(`OK   ${name}`); }
  else { failed++; console.log(`FAIL ${name}`); }
}
const ids = (r) => r.findings.map((f) => f.findingId);
const H = (body) => `app.get("/x", (req, res) => { ${body} });`;

/* [ruleId, vulnerableCode, safeCode, filename?] */
const FIXTURES = [
  ["SRC-001", `const password = "supersecret123";`,
    `const password = process.env.DB_PASSWORD;`],
  ["SRC-002", `const k = "-----BEGIN PRIVATE KEY----- abc";`,
    `const k = process.env.KEY;`],
  ["SRC-013", `const h = crypto.createHash("md5");`,
    `const h = crypto.createHash("sha256");`],
  ["SRC-020", H(`eval(req.body.code);`),
    H(`const data = JSON.parse(req.body.code);`)],
  ["SRC-021", `el.innerHTML = location.hash;`,
    `el.textContent = location.hash;`],
  ["SRC-022", H("db.query(`SELECT * FROM u WHERE id=${req.query.id}`);"),
    H(`db.query("SELECT * FROM u WHERE id=?", [req.query.id]);`)],
  ["SRC-023", H("exec(`ls ${req.query.dir}`);"),
    `execFile("ls", ["-la"]);`],
  ["SRC-024", `const token = Math.random().toString(36);`,
    `const token = crypto.randomBytes(32).toString("hex");`],
  ["SRC-025", H(`fs.readFile(req.query.path, cb);`),
    `fs.readFile("data.txt", cb);`],
  ["SRC-026", `import express from "express";\n` + H(`fetch(req.query.url);`),
    `fetch("https://api.example.com/data");`],
  ["SRC-027", `import jwt from "jsonwebtoken"; jwt.verify(t, s, { algorithms: ["none"] });`,
    `import jwt from "jsonwebtoken"; jwt.verify(t, s, { algorithms: ["HS256"] });`],
  ["SRC-034", `const opts = { rejectUnauthorized: false };`,
    `const opts = { rejectUnauthorized: true };`],
  ["JS-101", H(`db.collection("u").find(req.body);`),
    H(`db.collection("u").find({ id: String(req.query.id) });`)],
  ["JS-102", `import ldap from "ldapjs";\n` +
    H("client.search('dc=x', { filter: `(uid=${req.query.uid})` });"),
    `import ldap from "ldapjs"; client.search("dc=x", { filter: "(uid=admin)" });`],
  ["JS-103", `import xpath from "xpath";\n` +
    H("xpath.select(`//user[name='${req.query.name}']`, doc);"),
    `import xpath from "xpath"; xpath.select("//user[@id=1]", doc);`],
  ["JS-104", `import ejs from "ejs";\n` + H(`ejs.render(req.body.template, {});`),
    `import ejs from "ejs"; ejs.render("<h1><%= name %></h1>", { name: req.query.name });`],
  ["JS-105", H(`_.merge({}, req.body);`),
    `_.merge({}, { a: 1 });`],
  ["JS-106", H(`res.redirect(req.query.next);`),
    H(`res.redirect("/home");`)],
  ["JS-107", `app.use(cors({ origin: "*", credentials: true }));`,
    `app.use(cors({ origin: ["https://app.example.com"], credentials: true }));`],
  ["JS-108", `import express from "express";
    import session from "express-session";
    const app = express();
    app.use(session({ secret: process.env.S, cookie: { secure: true, httpOnly: true, sameSite: "lax" } }));
    app.post("/transfer", (req, res) => { transfer(req.body); });`,
    `import express from "express";
    import session from "express-session";
    import csrf from "csurf";
    const app = express();
    app.use(session({ secret: process.env.S, cookie: { secure: true, httpOnly: true, sameSite: "lax" } }));
    app.use(csrf());
    app.post("/transfer", (req, res) => { transfer(req.body); });`],
  ["JS-109", H(`res.cookie("session", token, {});`),
    H(`res.cookie("session", token, { httpOnly: true, secure: true, sameSite: "lax" });`)],
  ["JS-110", `import express from "express";
    const app = express();
    app.get("/x", (req, res) => res.send("hi"));`,
    `import express from "express";
    import helmet from "helmet";
    const app = express();
    app.use(helmet());
    app.get("/x", (req, res) => res.send("hi"));`],
  ["JS-111", `app.use(session({ secret: process.env.S }));`,
    `app.use(session({ secret: process.env.S, cookie: { secure: true, httpOnly: true, sameSite: "lax" } }));`],
  ["JS-112", `import jwt from "jsonwebtoken"; const user = jwt.decode(token);`,
    `import jwt from "jsonwebtoken"; const user = jwt.verify(token, secret, { algorithms: ["HS256"] });`],
  ["JS-113", `localStorage.setItem("authToken", token);`,
    `localStorage.setItem("theme", "dark");`],
  ["JS-114", `app.get("/admin/users", (req, res) => { listUsers(res); });`,
    `app.get("/admin/users", requireAuth, (req, res) => { listUsers(res); });`],
  ["JS-115", `console.log("login token", token);`,
    `console.log("login succeeded");`],
  ["JS-116", `if (password === storedPassword) { login(); }`,
    `const ok = await bcrypt.compare(password, storedHash);`],
  ["JS-117", `crypto.createCipheriv("aes-256-gcm", "0123456789abcdef0123456789abcdef", iv);`,
    `crypto.createCipheriv("aes-256-gcm", process.env.KEY, crypto.randomBytes(12));`],
  ["JS-118", `crypto.createCipher("aes192", password);`,
    `crypto.createCipheriv("aes-256-gcm", process.env.KEY, crypto.randomBytes(12));`],
  ["JS-119", `spawn("ls", [dir], { shell: true });`,
    `spawn("ls", ["-la"]);`],
  ["JS-120", `fs.writeFile("/tmp/" + name, data);`,
    `const dir = fs.mkdtempSync("/tmp/app-");`],
  ["JS-121", H(`serialize.unserialize(req.body.data);`),
    H(`const data = JSON.parse(req.body.data);`)],
  ["JS-122", `window.addEventListener("message", (e) => { show(e.data); });`,
    `window.addEventListener("message", (e) => {
       if (e.origin !== "https://app.example.com") return; show(e.data); });`],
  ["JS-123", `location.href = "javascript:alert(1)";`,
    `location.href = "/home";`],
  ["JS-124", `export const C = ({ url }) => <iframe src={url} />;`,
    `export const C = ({ url }) => <iframe src={url} sandbox="allow-scripts" />;`,
    "C.tsx"],
  ["JS-125", `const k = process.env.NEXT_PUBLIC_API_SECRET;`,
    `const u = process.env.NEXT_PUBLIC_API_URL;`],
  ["JS-126", `fetch("http://api.example.com/login");`,
    `fetch("https://api.example.com/login");`],
  ["JS-127", H(`res.status(500).send(err.stack);`),
    H(`res.status(500).json({ error: "failed" });`)],
  ["JS-128", `app.use(express.json());`,
    `app.use(express.json({ limit: "100kb" }));`],
  ["JS-129", `app.post("/login", (req, res) => { login(req, res); });`,
    `app.post("/login", limiter, (req, res) => { login(req, res); });`],
  ["JS-130", H(`fs.writeFile(req.body.path, data);`),
    `fs.writeFile("out.txt", data);`],
  ["JS-131", H(`const re = new RegExp(req.query.pattern);`),
    `const re = new RegExp("^a+$");`],
  ["JS-132", "fetch(`https://api.example.com/x?token=${token}`);",
    `fetch("https://api.example.com/x", { headers: { Authorization: "Bearer " + token } });`],
  ["FW-201", `export const C = ({ html }) => <div dangerouslySetInnerHTML={{ __html: html }} />;`,
    `export const C = ({ html }) => <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />;`,
    "C.tsx"],
  ["FW-202", `export const C = () => <a href="javascript:alert(1)">x</a>;`,
    `export const C = () => <a href="https://example.com">x</a>;`, "C.tsx"],
  ["FW-203", `const isAdmin = role === "admin"; if (isAdmin) showAdmin();`,
    `const canWrite = user.permissions.includes("admin:write");`, "C.tsx"],
  ["FW-204", `"use server";\nexport async function deleteUser(id) { await db.delete(id); }`,
    `"use server";\nexport async function deleteUser(id) {
       const session = await auth(); if (!session) throw new Error("no");
       await db.delete(id); }`, "app/actions.ts"],
  ["FW-205", `export async function POST(req) {
      const body = await req.json(); return Response.json(body); }`,
    `export async function POST(req) {
      const session = await auth();
      const data = schema.parse(await req.json());
      return Response.json(data); }`, "app/api/users/route.ts"],
  ["FW-206", `export const config = { matcher: ["/dashboard/:path*"] };`,
    `export const config = { matcher: ["/((?!api|_next/static|favicon.ico).*)"] };`,
    "middleware.ts"],
  ["FW-207", `import { redirect } from "next/navigation";\n` +
    `export function go(req) { redirect(req.query.next); }`,
    `import { redirect } from "next/navigation";\n` +
    `export function go() { redirect("/home"); }`],
  ["FW-208", `fetch(url, { headers: { Authorization: "Bearer " + token }, cache: "force-cache" });`,
    `fetch(url, { headers: { Authorization: "Bearer " + token }, cache: "no-store" });`,
    "app/page.tsx"],
  ["FW-209", `import express from "express";
    const app = express();
    app.get("/admin", (req, res) => { admin(res); });
    app.use(requireAuth);`,
    `import express from "express";
    const app = express();
    app.use(requireAuth);
    app.get("/admin", (req, res) => { admin(res); });`],
  ["FW-210", `import { createApp } from "vue";
    const c = { template: '<div v-html="userHtml"></div>' };`,
    `import { createApp } from "vue";
    const c = { template: '<div v-html="sanitizedHtml"></div>' };`],
  ["FW-211", `import { createApp } from "vue";
    const c = { template: '<a :href="userUrl">x</a>' };`,
    `import { createApp } from "vue";
    const c = { template: '<a :href="safeUrl">x</a>' };`],
  ["FW-212", `import { DomSanitizer } from "@angular/platform-browser";
    const safe = sanitizer.bypassSecurityTrustHtml(html);`,
    `import { DomSanitizer } from "@angular/platform-browser";
    const safe = sanitizer.sanitize(1, html);`, "c.ts"],
  ["FW-213", `import { Component } from "@angular/core";
    const t = '<div [innerHTML]="userHtml"></div>';`,
    `import { Component } from "@angular/core";
    const t = '<div>{{ userHtml }}</div>';`, "c.ts"],
  ["FW-214", `import { Controller, Get } from "@nestjs/common";
    @Controller("users") class UsersController { @Get() list() { return []; } }`,
    `import { Controller, Get, UseGuards } from "@nestjs/common";
    @UseGuards(AuthGuard) @Controller("users")
    class UsersController { @Get() list() { return []; } }`, "users.controller.ts"],
  ["FW-215", `import Fastify from "fastify";
    const fastify = Fastify();
    fastify.get("/admin", async (req, reply) => { return admin(); });`,
    `import Fastify from "fastify";
    const fastify = Fastify();
    fastify.get("/admin", { preHandler: [requireAuth] }, async (req, reply) => { return admin(); });`],
];

for (const [ruleId, vuln, safe, filename] of FIXTURES) {
  const v = analyzeJs(vuln, filename ?? "input.js");
  check(`${ruleId}: positive fixture flagged`, ids(v).includes(ruleId));
  const s = analyzeJs(safe, filename ?? "input.js");
  check(`${ruleId}: safe fixture not flagged`, !ids(s).includes(ruleId));
}
check("registry: 66 JS/TS rules", JSTS_RULES.length === 66);
check("registry: every fixture rule exists",
  FIXTURES.every(([id]) => JSTS_RULES.some((r) => r.id === id)));

/* dependency fixtures */
const dep = (files, opts) => analyzeJsDependencySpecs(files, opts).specs
  .map((f) => f.ruleId);
const pkg = (obj) => [{ name: "package.json", text: JSON.stringify(obj) }];
check("JS-301: dynamic version flagged",
  dep(pkg({ dependencies: { lodash: "*" } })).includes("JS-301"));
check("JS-301: pinned version safe",
  !dep(pkg({ dependencies: { lodash: "4.17.21" } })).includes("JS-301"));
check("JS-302: postinstall flagged",
  dep(pkg({ scripts: { postinstall: "node setup.js" } })).includes("JS-302"));
check("JS-302: test script safe",
  !dep(pkg({ scripts: { test: "node test.js" } })).includes("JS-302"));
check("JS-303: lockfile inconsistency flagged",
  dep([...pkg({ dependencies: { express: "4.18.2" } }),
    { name: "package-lock.json", text: JSON.stringify({
      packages: { "": {}, "node_modules/lodash": { version: "4.17.21" } } }) }])
    .includes("JS-303"));
check("JS-303: consistent lockfile safe",
  !dep([...pkg({ dependencies: { express: "4.18.2" } }),
    { name: "package-lock.json", text: JSON.stringify({
      packages: { "": {}, "node_modules/express": { version: "4.18.2" } } }) }])
    .includes("JS-303"));
const intel = [{ name: "lodash", affected: "<4.17.21", id: "CVE-TEST-1",
  severity: "HIGH", source: "OSV (imported)" }];
check("JS-304: imported advisory matched",
  dep(pkg({ dependencies: { lodash: "4.17.20" } }),
    { intelEntries: intel, datasetFreshness: "2026-12-23" }).includes("JS-304"));
check("JS-304: fixed version safe / no invented CVE",
  !dep(pkg({ dependencies: { lodash: "4.17.21" } }),
    { intelEntries: intel }).includes("JS-304") &&
  !dep(pkg({ dependencies: { lodash: "4.17.20" } })).includes("JS-304"));
check("JS-305: typosquat indicator flagged",
  dep(pkg({ dependencies: { expres: "4.18.2" } })).includes("JS-305"));
check("JS-305: real package safe",
  !dep(pkg({ dependencies: { express: "4.18.2" } })).includes("JS-305"));
check("JS-306: git source flagged",
  dep(pkg({ dependencies: { evil: "git+https://example.com/x.git" } }))
    .includes("JS-306"));
check("JS-306: registry version safe",
  !dep(pkg({ dependencies: { express: "4.18.2" } })).includes("JS-306"));
check("JS-307: deprecated from imported intel flagged",
  dep(pkg({ dependencies: { request: "2.88.2" } }),
    { intelEntries: [{ name: "request", affected: "*", id: "DEP-TEST",
      deprecated: true, source: "imported" }] }).includes("JS-307"));
check("JS-307: no intel, no deprecated claim",
  !dep(pkg({ dependencies: { request: "2.88.2" } })).includes("JS-307"));
check("deps: yarn.lock + pnpm-lock parsed",
  dep([{ name: "yarn.lock", text: 'lodash@^4.17.20:\n  version "4.17.20"\n' }],
    { intelEntries: intel }).includes("JS-304") &&
  dep([{ name: "pnpm-lock.yaml", text: "packages:\n  /lodash@4.17.20:\n    resolution: {}\n" }],
    { intelEntries: intel }).includes("JS-304"));
check("deps: workspaces recorded",
  analyzeJsProject([
    { name: "package.json", text: JSON.stringify({
      workspaces: ["packages/*"], dependencies: { express: "4.18.2" } }) },
    { name: "index.js", text: "const x = 1;" },
  ]).details.dependencies === "1");

/* parser coverage */
const syntax = parseJs(`
import React, { useState } from "react";
import * as fs from "fs";
const { readFile } = require("fs");
export interface User<T> { id: T; name?: string }
type Pair = [string, number];
enum Color { Red, Green = 2 }
namespace Util { export const x = 1; }
declare const VERSION: string;
class Service<T extends object> extends Base implements Api {
  private cache = new Map<string, T>();
  constructor(private readonly repo: Repo) {}
  async load(id: string): Promise<T | null> {
    const data = await this.repo?.find(id) ?? null;
    const { name = "anon", ...rest } = data ?? {};
    return data as T;
  }
  get size() { return this.cache.size; }
}
const fn = async <T,>(items: T[]): Promise<T[]> => items.filter(Boolean);
const el = <div className="x" onClick={() => fn([1])}>{items?.map((i) => <span key={i}>{i}</span>)}</div>;
const frag = <><p>hi</p></>;
async function main() {
  const mod = await import("./lazy.js");
  for (const [k, v] of Object.entries(mod)) console.log(k, v);
  try { await fn([1, 2]); } catch (e) { console.error(e); } finally { done(); }
  switch (Color.Red) { case Color.Red: break; default: break; }
  const re = /a+b/gi; const q = 10 / 2 / 5;
  label: for (let i = 0; i < 3; i++) continue label;
}
export default main;
`, "syntax.tsx");
check("parser: modern JS/TS/TSX syntax, no recovery diagnostics",
  syntax.diagnostics.length === 0);
check("parser: imports recorded", syntax.imports.includes("react"));
const cjs = parseJs(`const x = require("./x"); module.exports = { x };`, "a.cjs");
check("parser: CommonJS", cjs.diagnostics.length === 0);
const malformed = analyzeJs(`const x = ;;; function broken( { eval(`, "bad.js");
check("parser: malformed input does not crash",
  Array.isArray(malformed.findings));
const dts = analyzeJs(
  `declare const password: string; export interface Config { secret: string }`,
  "types.d.ts");
check("parser: .d.ts produces no findings", dts.findings.length === 0);

/* taint: multi-file summary + sanitizer + stored XSS */
const multi = analyzeJsProject([
  { name: "util.js", text: `export function getName(req) { return req.query.name; }` },
  { name: "page.js", text: `import { getName } from "./util.js";
      app.get("/x", (req, res) => { res.send(getName(req)); });` },
]);
check("taint: cross-file summary source-to-sink",
  ids(multi).includes("SRC-021"));
const sanitized = analyzeJs(
  H(`const clean = DOMPurify.sanitize(req.query.html); el.innerHTML = clean;`));
check("taint: DOMPurify sanitizer respected",
  !ids(sanitized).includes("SRC-021"));
const stored = analyzeJs(`el.innerHTML = localStorage.getItem("comment");`);
check("taint: stored XSS source", ids(stored).includes("SRC-021"));
const cleanCode = analyzeJs(`
import express from "express";
import helmet from "helmet";
const app = express();
app.use(helmet());
app.use(express.json({ limit: "100kb" }));
app.get("/users/:id", requireAuth, async (req, res) => {
  const id = Number(req.params.id);
  const rows = await db.query("SELECT * FROM u WHERE id=?", [id]);
  res.json(rows);
});`, "server.js");
check("clean Express code: 0 findings", cleanCode.findings.length === 0);

/* suppression + custom rules + reports */
const suppressed = analyzeJs(`eval(userInput);`, "a.js", {
  suppressions: [{ key: "SRC-020|a.js|1", justification: "sandboxed REPL, reviewed" }],
});
check("suppression with justification works",
  !ids(suppressed).includes("SRC-020"));
const custom = analyzeJs(`dangerousSink(x);`, "a.js", {
  customRules: [{ id: "CUSTOM-1", sinkMethod: "dangerousSink",
    message: "do not use" }],
});
check("declarative custom rule works", ids(custom).includes("CUSTOM-1"));
const report = analyzeJs(H(`eval(req.body.code);`), "app.js");
const sarif = JSON.parse(jstsReportSarif(report));
check("SARIF 2.1.0 structure",
  sarif.version === "2.1.0" &&
  sarif.runs[0].tool.driver.name.includes("SafePhone") &&
  sarif.runs[0].results.length >= 1 &&
  sarif.runs[0].results[0].locations[0].physicalLocation.region.startLine >= 1);
check("CSV report", jstsReportCsv(report).includes("SRC-020"));
check("HTML report", jstsReportHtml(report).includes("SRC-020"));
check("secret evidence redacted",
  !JSON.stringify(analyzeJs(`const password = "supersecret123";`).findings)
    .includes("supersecret123"));

/* integration */
const viaSource = analyzeSource(`eval(req.body.x);`, "javascript", "a.js");
check("integration: analyzeSource JS AST route",
  ids(viaSource).includes("SRC-020") &&
  viaSource.details.jstsRules === "66");
const viaTs = analyzeSource(
  `interface U { id: number } const f = (u: U) => eval(String(u.id));`,
  "typescript", "a.ts");
check("integration: analyzeSource TS AST route",
  ids(viaTs).includes("SRC-020"));
const project = await analyzeProject([
  { name: "src/app.js", text: `app.get("/admin", (req, res) => { admin(res); });` },
  { name: "package.json", text: JSON.stringify({
    dependencies: { lodash: "*" }, scripts: { postinstall: "node x.js" } }) },
], { mode: "deep" });
check("integration: project scan JS + npm deps",
  ids(project).includes("JS-114") && ids(project).includes("JS-301") &&
  ids(project).includes("JS-302") && project.details.jstsRules === "66");
check("registry: JS/TS rule counts synced",
  ANALYZER_REGISTRY.find((r) => r.languageId === "javascript").ruleCount === 66 &&
  ANALYZER_REGISTRY.find((r) => r.languageId === "typescript").ruleCount === 66);
check("research catalog: JSTS family synced",
  builtinRuleCatalog().find((f) => f.family === "JSTS")?.count === 66);

/* benchmark + large project (measured, printed) */
const files50 = Array.from({ length: 50 }, (_, i) => ({
  name: `src/mod${i}.ts`,
  text: Array.from({ length: 48 }, (_, j) =>
    `export function f${i}_${j}(x: number): number { return x + ${j}; }`)
    .join("\n"),
}));
const bench = benchmarkJs(files50);
console.log(`BENCH 50 files/${bench.loc} LOC: ${bench.ms} ms, findings ${bench.findings}`);
check("benchmark: 50-file project analyzed", bench.files === 50 && bench.ms > 0);
const large = benchmarkJs([{
  name: "large.js",
  text: Array.from({ length: 3002 }, (_, i) =>
    `const v${i} = ${i}; function g${i}() { return v${i}; }`).join("\n"),
}]);
console.log(`BENCH large file/${large.loc} LOC: ${large.ms} ms`);
check("benchmark: large file analyzed", large.loc >= 3000);

console.log(`\nPhase 44: ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
