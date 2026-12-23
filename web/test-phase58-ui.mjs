/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 58 — Web/PWA headless QA via CDP (no dependencies).
// Serves web/dist locally; checks startup, console errors,
// overflow (360/1440), 31 tool cards, BN/EN toggle, Universal
// Scan through the real UI (typed-secret redaction in DOM),
// service worker, manifest, basic a11y DOM checks (labels,
// focusable controls, lang attr). Screenshots to argv[3] dir.
// Skips cleanly (exit 0, labelled SKIP) if Chromium is absent —
// that is NOT a pass claim for UI in such environments.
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
if (!existsSync(chrome)) {
  console.log("SKIP chromium binary not found:", chrome);
  process.exit(0);
}
mkdirSync(shotDir, { recursive: true });
const MIME = { ".html": "text/html", ".js": "text/javascript",
  ".css": "text/css", ".wasm": "application/wasm", ".png": "image/png",
  ".webmanifest": "application/manifest+json" };
const server = createServer((req, res) => {
  let path = decodeURIComponent(new URL(req.url, "http://x").pathname);
  if (path === "/") path = "/index.html";
  const file = join(dist, path);
  if (!file.startsWith(dist) || !existsSync(file)) {
    res.writeHead(404); res.end(); return;
  }
  res.writeHead(200, {
    "content-type": MIME[extname(file)] || "application/octet-stream" });
  res.end(readFileSync(file));
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const port = server.address().port;
const proc = spawn(chrome, ["--headless", "--disable-gpu", "--no-sandbox",
  "--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1",
  "about:blank"], { stdio: ["ignore", "pipe", "pipe"] });
const wsUrl = await new Promise((resolve, reject) => {
  let buf = "";
  proc.stderr.on("data", (d) => {
    buf += d;
    const m = /DevTools listening on (ws:\/\/\S+)/.exec(buf);
    if (m) resolve(m[1]);
  });
  proc.on("exit", () => reject(new Error("chromium exited")));
  setTimeout(() => reject(new Error("chromium timeout")), 20000);
});
const ws = new WebSocket(wsUrl);
await new Promise((r) => ws.addEventListener("open", r, { once: true }));
let msgId = 0;
const pending = new Map();
const consoleErrors = [];
ws.addEventListener("message", (ev) => {
  const msg = JSON.parse(ev.data);
  if (msg.id && pending.has(msg.id)) {
    pending.get(msg.id)(msg); pending.delete(msg.id);
  }
  if (msg.method === "Runtime.consoleAPICalled"
      && msg.params.type === "error") {
    consoleErrors.push(JSON.stringify(msg.params.args).slice(0, 200));
  }
  if (msg.method === "Runtime.exceptionThrown") {
    consoleErrors.push("exception: "
      + JSON.stringify(msg.params.exceptionDetails).slice(0, 200));
  }
});
const send = (method, params = {}, sessionId) => new Promise((resolve) => {
  const id = ++msgId; pending.set(id, resolve);
  ws.send(JSON.stringify({ id, method, params,
    ...(sessionId ? { sessionId } : {}) }));
});
const { result: { targetId } } =
  await send("Target.createTarget", { url: "about:blank" });
const { result: { sessionId } } =
  await send("Target.attachToTarget", { targetId, flatten: true });
const S = (m, p) => send(m, p, sessionId);
await S("Page.enable"); await S("Runtime.enable");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function evaluate(expression) {
  const { result } = await S("Runtime.evaluate", {
    expression, awaitPromise: true, returnByValue: true });
  if (result.exceptionDetails) throw new Error("page error: "
    + JSON.stringify(result.exceptionDetails).slice(0, 300));
  return result.result.value;
}
let pass = 0, fail = 0;
const check = (name, cond, detail = "") => {
  console.log(`${cond ? "OK  " : "FAIL"} ${name}${detail ? " — " + detail : ""}`);
  if (cond) pass++; else fail++;
};
const SEC = "fixture-secret-58zz";

/* desktop startup + layout */
await S("Emulation.setDeviceMetricsOverride",
  { width: 1440, height: 1000, deviceScaleFactor: 1, mobile: false });
const t0 = Date.now();
await S("Page.navigate", { url: `http://127.0.0.1:${port}/` });
let cards = 0;
for (let i = 0; i < 50 && cards !== 31; i++) {
  await sleep(200);
  cards = await evaluate(
    "document.querySelectorAll('.tool-card').length").catch(() => 0);
}
const startupMs = Date.now() - t0;
console.log(`startup to 31 tool cards: ${startupMs}ms (local headless)`);
check("31 tool cards", cards === 31, String(cards));
const desk = await evaluate(`({
  overflow: document.documentElement.scrollWidth > innerWidth + 1,
  lang: document.documentElement.lang,
  title: document.title,
  buttonsNoName: [...document.querySelectorAll('button')]
    .filter(b => !b.textContent.trim() && !b.getAttribute('aria-label')
      && b.offsetParent !== null).length,
  inputsNoLabel: [...document.querySelectorAll('input,textarea,select')]
    .filter(el => el.offsetParent !== null
      && !el.getAttribute('aria-label') && !el.id
      || (el.id && !document.querySelector('label[for="'+el.id+'"]')
        && !el.getAttribute('aria-label')
        && el.offsetParent !== null
        && !['hidden','file'].includes(el.type))).length,
  focusable: document.querySelectorAll(
    'button:not([disabled]),a[href],input,select,textarea').length,
})`);
check("desktop overflow 0", !desk.overflow);
check("html lang set", !!desk.lang, desk.lang);
check("visible buttons have accessible name",
  desk.buttonsNoName === 0, String(desk.buttonsNoName));
console.log(`a11y sample: inputs without label/aria (visible): `
  + `${desk.inputsNoLabel}; focusable controls: ${desk.focusable}`);
let shot = await S("Page.captureScreenshot", { format: "png" });
writeFileSync(join(shotDir, "desktop-01-dashboard.png"),
  Buffer.from(shot.result.data, "base64"));

/* BN/EN toggle */
const before = await evaluate("document.body.innerText.slice(0,200)");
await evaluate("document.getElementById('langToggle').click()");
await sleep(400);
const after = await evaluate("document.body.innerText.slice(0,200)");
check("BN/EN toggle changes rendered text", before !== after);
await evaluate("document.getElementById('langToggle').click()");
await sleep(400);

/* Universal Scan through real UI: source tool card (index 4) */
const ui = await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  document.querySelector('[data-open-tool="source"]').click();
  await sleep(300);
  const input = document.getElementById('sourceInput');
  input.value = 'const apiKey: string="${SEC}"; eval(x);';
  input.dispatchEvent(new Event('input'));
  document.getElementById('universalBtn').click();
  await sleep(1500);
  const result = document.getElementById('universalResult');
  return {
    panelVisible: !document.getElementById('panel-source').hidden,
    text: result ? result.textContent.slice(0, 600) : '',
    leak: document.body.innerHTML.includes('${SEC}'),
    progress: document.getElementById('universalProgress')
      ?.textContent || '',
    exportBtns: ['universalJsonBtn','universalSarifBtn',
      'universalCsvBtn','universalHtmlBtn','universalPdfBtn']
      .filter(id => document.getElementById(id)).length,
  };
})()`);
check("source panel actually opened via tool card", ui.panelVisible);
check("universal UI scan produced result text",
  ui.text.length > 20, ui.text.slice(0, 120));
check("universal UI: typed secret NOT in DOM", !ui.leak);
check("universal export buttons present (5)", ui.exportBtns === 5,
  String(ui.exportBtns));
await evaluate(
  "document.getElementById('universalResult').scrollIntoView()");
await sleep(500);
shot = await S("Page.captureScreenshot", { format: "png" });
writeFileSync(join(shotDir, "desktop-02-universal-scan.png"),
  Buffer.from(shot.result.data, "base64"));

/* service worker + manifest */
const sw = await evaluate(`(async () => {
  const reg = await navigator.serviceWorker?.getRegistration();
  const man = await fetch('manifest.webmanifest')
    .then(r => r.json()).catch(() => null);
  return { sw: !!reg, manName: man?.name, display: man?.display,
    icons: man?.icons?.length || 0 };
})()`);
check("service worker registered (localhost)", sw.sw);
check("manifest valid (name/display/icons)",
  sw.manName === "SafePhone BD" && sw.display === "standalone"
  && sw.icons >= 2, JSON.stringify(sw));

/* offline reload via SW cache */
await S("Network.enable").catch(() => {});
await S("Network.emulateNetworkConditions", { offline: true,
  latency: 0, downloadThroughput: 0, uploadThroughput: 0 }).catch(() => {});
await S("Page.reload", {}).catch(() => {});
await sleep(1500);
const offlineCards = await evaluate(
  "document.querySelectorAll('.tool-card').length").catch(() => 0);
check("offline reload serves shell from SW cache",
  offlineCards === 31, String(offlineCards));
await S("Network.emulateNetworkConditions", { offline: false,
  latency: 0, downloadThroughput: -1, uploadThroughput: -1 }).catch(() => {});

/* mobile layout */
await S("Emulation.setDeviceMetricsOverride",
  { width: 360, height: 800, deviceScaleFactor: 2, mobile: true });
await S("Page.navigate", { url: `http://127.0.0.1:${port}/` });
await sleep(1200);
const mob = await evaluate(`({
  overflow: document.documentElement.scrollWidth > innerWidth + 1,
  cards: document.querySelectorAll('.tool-card').length })`);
check("mobile 360 overflow 0 + 31 cards",
  !mob.overflow && mob.cards === 31, JSON.stringify(mob));
shot = await S("Page.captureScreenshot", { format: "png" });
writeFileSync(join(shotDir, "mobile-01-dashboard.png"),
  Buffer.from(shot.result.data, "base64"));

check("console errors 0", consoleErrors.length === 0,
  consoleErrors.join(" | ").slice(0, 300));
console.log(`\nPhase 58 UI QA: ${pass} pass, ${fail} fail`);
proc.kill(); server.close();
process.exit(fail ? 1 : 0);
