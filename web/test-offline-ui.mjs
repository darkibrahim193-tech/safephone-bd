/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Offline-first E2E (Phase 60 completion) — headless CDP.
// Serves web/dist; SW install, CDP offline emulation, reload from
// cache, offline Universal Scan, gating, mobile layout, screenshots.
// Usage: node test-offline-ui.mjs [chrome] [shotDir]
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
  ".wasm": "application/wasm", ".png": "image/png", ".ico": "image/x-icon",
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
let pass = 0, fail = 0;
const check = (name, cond, detail = "") => {
  console.log(`${cond ? "OK  " : "FAIL"} ${name}${detail ? " — " + detail : ""}`);
  cond ? pass++ : fail++;
};
async function shot(name) {
  const s = await S("Page.captureScreenshot", { format: "png" });
  writeFileSync(join(shotDir, name), Buffer.from(s.result.data, "base64"));
}
// Offline-first E2E: SW install -> CDP offline -> reload from cache
// -> Universal Scan offline -> history persistence -> honest gating
// -> back online (retry enabled) -> mobile offline layout.
// Usage: node test-offline-ui.mjs [chrome] [shotDir]
await S("Emulation.setDeviceMetricsOverride",
  { width: 1440, height: 1100, deviceScaleFactor: 1, mobile: false });
await S("Page.navigate", { url: `http://127.0.0.1:${port}/` });
await sleep(2000);
const swReady = await evaluate(`(async () => {
  const reg = await navigator.serviceWorker?.ready;
  return { active: !!reg?.active, controller: !!navigator.serviceWorker.controller,
    caches: await caches.keys() };
})()`);
check("SW active + versioned cache present",
  swReady.active && swReady.caches.some((c) => c.startsWith("safephone-bd-")),
  JSON.stringify(swReady));
check("conn pill shows online + local analysis",
  await evaluate(`document.getElementById('connLabel').textContent.length > 3
    && document.getElementById('sideConnState').textContent === 'ON'`));
// seed v1 history + reload to prove migration in real browser
await evaluate(`localStorage.setItem('sp-history', JSON.stringify([
  {at:'2026-12-23T10:00:00Z', tool:'source', findings:2, evidence:'SECRET-X'}]))`);
await S("Page.reload", {}); await sleep(1600);
check("v1 history migrated to v2, secret field dropped",
  await evaluate(`(() => { const raw = localStorage.getItem('sp-history');
    const data = JSON.parse(raw);
    return data.version === 2 && data.entries.length === 1
      && !raw.includes('SECRET-X'); })()`));
// offline section online-state render
check("sidebar Offline opens section, matrix 41 rows, counts shown",
  await evaluate(`(async () => {
    const sleep = (ms) => new Promise(r => setTimeout(r, ms));
    document.getElementById('sideOfflineBtn').click(); await sleep(350);
    return !document.getElementById('view-offline').hidden
      && document.querySelectorAll('#offlineMatrix tbody tr').length === 41
      && document.getElementById('offlineCounts').textContent.includes('VERIFIED OFFLINE')
      && document.getElementById('offlineIntelBox').textContent.length > 20
      && document.getElementById('offlineStorageUsage').textContent.includes('keys');
  })()`));
await evaluate("window.scrollTo(0,0)"); await sleep(250);
await shot("desktop-01-offline-section.png");
await evaluate("document.getElementById('offlineMatrix').scrollIntoView()");
await sleep(300);
await shot("desktop-02-offline-matrix.png");
// go offline via CDP and reload: shell must come from SW cache
await S("Network.enable").catch(() => {});
await S("Network.emulateNetworkConditions", { offline: true,
  latency: 0, downloadThroughput: 0, uploadThroughput: 0 });
await sleep(400);
check("indicator flips offline (event-driven)",
  await evaluate(`navigator.onLine === false
    && document.getElementById('sideConnState').textContent === 'OFF'`));
const t0 = Date.now();
await S("Page.reload", {}); await sleep(1800);
const offlineShell = await evaluate(`({
  cards: document.querySelectorAll('.tool-card').length,
  onLine: navigator.onLine,
  conn: document.getElementById('connLabel').textContent,
  history: localStorage.getItem('sp-history') || '' })`);
check("offline reload: shell from SW cache, 31 cards, history persists",
  offlineShell.cards === 31 && offlineShell.onLine === false
  && offlineShell.history.includes('"version":2'),
  JSON.stringify(offlineShell).slice(0, 200));
console.log(`offline reload render wait: ${Date.now() - t0}ms (incl. fixed sleep)`);
// Universal Scan fully offline through real UI
const scan = await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  document.querySelector('[data-open-tool="source"]').click();
  await sleep(300);
  const input = document.getElementById('sourceInput');
  input.value = 'const apiKey: string="OFFLINE-SECRET-123"; eval(x);';
  input.dispatchEvent(new Event('input'));
  const start = performance.now();
  document.getElementById('universalBtn').click();
  await sleep(1600);
  const result = document.getElementById('universalResult');
  return {
    ms: Math.round(performance.now() - start),
    findings: result.querySelectorAll('.finding').length,
    leak: document.body.innerHTML.includes('OFFLINE-SECRET-123'),
    exports: ['universalJsonBtn','universalSarifBtn','universalCsvBtn',
      'universalHtmlBtn','universalPdfBtn']
      .filter(id => document.getElementById(id) && !document.getElementById(id).disabled).length,
    history: JSON.parse(localStorage.getItem('sp-history')).entries.length,
  };
})()`);
check("offline Universal Scan: findings, secret redacted, exports enabled",
  scan.findings > 0 && !scan.leak && scan.exports === 5,
  JSON.stringify(scan));
console.log(`offline scan UI duration (incl. 1600ms wait): ${scan.ms}ms`);
check("scan history recorded offline + persisted shape",
  scan.history >= 2, String(scan.history));
// online-only gating offline
const gating = await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  document.querySelector('[data-open-tool="dns"]')?.click();
  await sleep(300);
  const live = document.getElementById('liveDnsBtn');
  const sync = document.getElementById('offlineSyncKevBtn');
  return { liveDisabled: live.disabled, syncDisabled: sync.disabled,
    liveTitle: live.title, localDnsEnabled:
      !document.getElementById('dnsBtn').disabled };
})()`);
check("offline gating: live DNS + sync disabled NOT CHECKED, local DNS enabled",
  gating.liveDisabled && gating.syncDisabled
  && gating.liveTitle.includes("NOT CHECKED") && gating.localDnsEnabled,
  JSON.stringify(gating));
await evaluate(`document.getElementById('sideOfflineBtn').click()`);
await sleep(400);
await evaluate("window.scrollTo(0,0)"); await sleep(250);
await shot("desktop-03-offline-mode.png");
// back online: retry path re-enables
await S("Network.emulateNetworkConditions", { offline: false,
  latency: 0, downloadThroughput: -1, uploadThroughput: -1 });
await sleep(500);
check("back online: indicator + sync retry re-enabled",
  await evaluate(`navigator.onLine === true
    && document.getElementById('sideConnState').textContent === 'ON'
    && !document.getElementById('offlineSyncKevBtn').disabled
    && !document.getElementById('liveDnsBtn').disabled`));
// mobile offline layout
await S("Emulation.setDeviceMetricsOverride",
  { width: 360, height: 800, deviceScaleFactor: 2, mobile: true });
await S("Network.emulateNetworkConditions", { offline: true,
  latency: 0, downloadThroughput: 0, uploadThroughput: 0 });
await S("Page.reload", {}); await sleep(1700);
const mob = await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  document.getElementById('bottomMoreBtn').click(); await sleep(350);
  document.getElementById('sideOfflineBtn').click(); await sleep(400);
  return {
    overflow: document.documentElement.scrollWidth - window.innerWidth,
    viewVisible: !document.getElementById('view-offline').hidden,
    rows: document.querySelectorAll('#offlineMatrix tbody tr').length,
    connVisible: !!document.getElementById('connPill')
      && document.getElementById('connPill').offsetParent !== null,
    minAction: Math.min(...[...document.querySelectorAll(
      '#view-offline .offline-actions button')]
      .map(e => e.getBoundingClientRect().height)),
  };
})()`);
check("mobile 360 offline: section reachable, overflow 0, targets >=44",
  mob.overflow <= 1 && mob.viewVisible && mob.rows === 41
  && mob.minAction >= 44, JSON.stringify(mob));
await evaluate("window.scrollTo(0,0)"); await sleep(250);
await shot("mobile-01-offline-section.png");
await S("Network.emulateNetworkConditions", { offline: false,
  latency: 0, downloadThroughput: -1, uploadThroughput: -1 }).catch(() => {});
check("console errors 0", consoleErrors.length === 0,
  consoleErrors.join("; ").slice(0, 300));
console.log(`\noffline-ui: ${pass} pass, ${fail} fail`);
proc.kill(); server.close();
process.exit(fail ? 1 : 0);
