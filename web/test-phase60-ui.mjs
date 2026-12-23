/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 60 — headless click-through of reconstructed UI controls.
// Serves web/dist; verifies primary nav, analyzer table, findings
// search/sort/validation chips, bottom Scan, settings, language,
// export buttons, overflow and console errors. Screenshots to argv[3].
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { readFileSync, existsSync, writeFileSync, mkdirSync } from "node:fs";
import { extname, join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, "dist");
const shotDir = process.argv[3] || "/tmp";
const chrome = process.argv[2] ||
  `${process.env.HOME}/.cache/ms-playwright/chromium_headless_shell-1259/chrome-headless-shell-linux64/chrome-headless-shell`;
if (!existsSync(chrome)) { console.log("SKIP chromium not found"); process.exit(0); }
mkdirSync(shotDir, { recursive: true });
const MIME = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css",
  ".wasm": "application/wasm", ".png": "image/png",
  ".webmanifest": "application/manifest+json" };
const server = createServer((req, res) => {
  let path = decodeURIComponent(new URL(req.url, "http://x").pathname);
  if (path === "/") path = "/index.html";
  const file = join(dist, path);
  if (!file.startsWith(dist) || !existsSync(file)) { res.writeHead(404); res.end(); return; }
  res.writeHead(200, { "content-type": MIME[extname(file)] || "application/octet-stream" });
  res.end(readFileSync(file));
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const port = server.address().port;
const proc = spawn(chrome, ["--headless", "--disable-gpu", "--no-sandbox",
  "--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1",
  "about:blank"], { stdio: ["ignore", "pipe", "pipe"] });
const wsUrl = await new Promise((resolve, reject) => {
  let buf = "";
  proc.stderr.on("data", (d) => { buf += d;
    const m = /DevTools listening on (ws:\/\/\S+)/.exec(buf);
    if (m) resolve(m[1]); });
  proc.on("exit", () => reject(new Error("chromium exited")));
  setTimeout(() => reject(new Error("chromium timeout")), 20000);
});
const ws = new WebSocket(wsUrl);
await new Promise((r) => ws.addEventListener("open", r, { once: true }));
let msgId = 0; const pending = new Map(); const consoleErrors = [];
ws.addEventListener("message", (ev) => {
  const msg = JSON.parse(ev.data);
  if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
  if (msg.method === "Runtime.consoleAPICalled" && msg.params.type === "error")
    consoleErrors.push(JSON.stringify(msg.params.args).slice(0, 200));
  if (msg.method === "Runtime.exceptionThrown")
    consoleErrors.push("exception: " + JSON.stringify(msg.params.exceptionDetails).slice(0, 200));
});
const send = (method, params = {}, sessionId) => new Promise((resolve) => {
  const id = ++msgId; pending.set(id, resolve);
  ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
});
const { result: { targetId } } = await send("Target.createTarget", { url: "about:blank" });
const { result: { sessionId } } = await send("Target.attachToTarget", { targetId, flatten: true });
const S = (m, p) => send(m, p, sessionId);
await S("Page.enable"); await S("Runtime.enable");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function evaluate(expression) {
  const { result } = await S("Runtime.evaluate",
    { expression, awaitPromise: true, returnByValue: true });
  if (result.exceptionDetails) throw new Error("page error: " +
    JSON.stringify(result.exceptionDetails).slice(0, 300));
  return result.result.value;
}
let pass = 0, fail = 0, controls = 0;
const check = (name, cond, detail = "") => {
  console.log(`${cond ? "OK  " : "FAIL"} ${name}${detail ? " — " + detail : ""}`);
  cond ? pass++ : fail++;
};
const SEC = "fixture-secret-60zz";
await S("Emulation.setDeviceMetricsOverride",
  { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
const t0 = Date.now();
await S("Page.navigate", { url: `http://127.0.0.1:${port}/` });
let cards = 0;
for (let i = 0; i < 50 && cards !== 31; i++) { await sleep(200);
  cards = await evaluate("document.querySelectorAll('.tool-card').length").catch(() => 0); }
console.log(`startup to 31 tool cards: ${Date.now() - t0}ms (local headless)`);
check("31 tool cards + overview band, no hero photo", cards === 31 &&
  await evaluate("!!document.querySelector('.overview-band') && !document.querySelector('.hero-photo')"));
check("analyzer table 16 rows with rule counts", await evaluate(
  "document.querySelectorAll('#analyzerTable tbody tr').length === 16 && [...document.querySelectorAll('.analyzer-rules')].every(e => +e.textContent > 0)"));
let shot = await S("Page.captureScreenshot", { format: "png" });
writeFileSync(join(shotDir, "desktop-01-dashboard.png"), Buffer.from(shot.result.data, "base64"));
await evaluate("document.getElementById('analyzerOverview').scrollIntoView()");
await sleep(400);
shot = await S("Page.captureScreenshot", { format: "png" });
writeFileSync(join(shotDir, "desktop-03-analyzers.png"), Buffer.from(shot.result.data, "base64"));
// Primary nav: each opens its real panel.
for (const tool of ["cloud", "intel", "priority", "report", "source"]) {
  const ok = await evaluate(`(async () => {
    const sleep = (ms) => new Promise(r => setTimeout(r, ms));
    document.querySelector('[data-primary-tool="${tool}"]').click();
    await sleep(350);
    return !document.getElementById('panel-${tool}').hidden;
  })()`);
  controls++; check(`primary nav opens ${tool}`, ok);
}
// Universal scan + findings search/sort/validation.
const scan = await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  const input = document.getElementById('sourceInput');
  input.value = 'const apiKey: string="${SEC}"; eval(x);';
  input.dispatchEvent(new Event('input'));
  document.getElementById('universalBtn').click();
  await sleep(1600);
  const all = document.querySelectorAll('#universalResult .finding').length;
  const chips = document.querySelectorAll('.validation-chip').length;
  const search = document.getElementById('universalSearch');
  search.value = 'SRC-001'; search.dispatchEvent(new Event('input'));
  await sleep(200);
  const filtered = document.querySelectorAll('#universalResult .finding').length;
  search.value = ''; search.dispatchEvent(new Event('input'));
  const sort = document.getElementById('universalSort');
  sort.value = 'confidence'; sort.dispatchEvent(new Event('change'));
  await sleep(200);
  return { all, chips, filtered,
    leak: document.body.innerHTML.includes('${SEC}'),
    exports: ['universalJsonBtn','universalSarifBtn','universalCsvBtn','universalHtmlBtn','universalPdfBtn']
      .filter(id => document.getElementById(id)).length };
})()`);
controls += 4;
check("universal scan findings + validation chips", scan.all > 1 && scan.chips >= 1, JSON.stringify(scan));
check("finding search filters", scan.filtered >= 1 && scan.filtered < scan.all, `${scan.filtered}/${scan.all}`);
check("typed secret NOT in DOM", !scan.leak);
check("export buttons present (5)", scan.exports === 5);
await evaluate("document.getElementById('universalResult').scrollIntoView()");
await sleep(400);
shot = await S("Page.captureScreenshot", { format: "png" });
writeFileSync(join(shotDir, "desktop-02-universal-scan.png"), Buffer.from(shot.result.data, "base64"));
// Analyzer open sets language; settings; language toggle.
const misc = await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  document.getElementById('backBtn').click(); await sleep(250);
  document.querySelector('.analyzer-open').click(); await sleep(300);
  const langSet = document.getElementById('sourceLang').value;
  const panelOk = !document.getElementById('panel-source').hidden;
  document.getElementById('sideSettingsBtn').click(); await sleep(250);
  const settingsOk = !document.getElementById('view-settings').hidden;
  const before = document.body.innerText.slice(0, 160);
  document.getElementById('langToggle').click(); await sleep(350);
  const toggled = document.body.innerText.slice(0, 160) !== before;
  document.getElementById('langToggle').click(); await sleep(350);
  return { langSet, panelOk, settingsOk, toggled };
})()`);
controls += 4;
check("analyzer open -> source panel + language set", misc.panelOk && misc.langSet !== "auto", misc.langSet);
check("settings view wired", misc.settingsOk);
check("BN/EN toggle", misc.toggled);
// Mobile: bottom Scan + overflow + touch targets.
await S("Emulation.setDeviceMetricsOverride",
  { width: 360, height: 800, deviceScaleFactor: 2, mobile: true });
await S("Page.navigate", { url: `http://127.0.0.1:${port}/` });
await sleep(1200);
const mob = await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  const overflow = document.documentElement.scrollWidth > innerWidth + 1;
  const small = [...document.querySelectorAll('button,a,input,select')]
    .filter(e => e.offsetParent !== null && e.getBoundingClientRect().height > 0
      && e.getBoundingClientRect().height < 44).length;
  document.querySelector('[data-bottom-tool="source"]').click();
  await sleep(350);
  return { overflow, small,
    scanOpen: !document.getElementById('panel-source').hidden,
    bottom: document.querySelectorAll('.bottom-nav button').length };
})()`);
controls++;
check("mobile 360 overflow 0, targets >=44, bottom Scan opens scanner",
  !mob.overflow && mob.small === 0 && mob.scanOpen && mob.bottom === 5, JSON.stringify(mob));
await evaluate("window.scrollTo(0,0)");
await S("Page.navigate", { url: `http://127.0.0.1:${port}/` });
await sleep(1000);
shot = await S("Page.captureScreenshot", { format: "png" });
writeFileSync(join(shotDir, "mobile-01-dashboard.png"), Buffer.from(shot.result.data, "base64"));
check("console errors 0", consoleErrors.length === 0, consoleErrors.join(" | "));
console.log(`controls verified in click-through: ${controls}`);
console.log(`\nPhase 60 UI QA: ${pass} pass, ${fail} fail`);
proc.kill(); server.close();
process.exit(fail ? 1 : 0);
