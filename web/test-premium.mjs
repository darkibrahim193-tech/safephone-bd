/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 38 premium shell test: responsive widths 320..1920, sidebar
// collapse, mobile drawer + bottom nav, global search, notifications /
// profile menus (honest empty states), dashboard chart from a real
// URL-checker run (test fixture only). Headless Chromium via CDP.
// Usage: node test-premium.mjs [chromium-binary]  (run after build.mjs)
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { readFileSync, existsSync } from "node:fs";
import { extname, join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, "dist");
const chrome = process.argv[2] ||
  `${process.env.HOME}/.cache/ms-playwright/chromium_headless_shell-1259/chrome-headless-shell-linux64/chrome-headless-shell`;
if (!existsSync(chrome)) { console.log("SKIP chromium not found"); process.exit(0); }
const MIME = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css",
  ".wasm": "application/wasm", ".png": "image/png", ".webmanifest": "application/manifest+json" };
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
  "--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1", "about:blank"],
  { stdio: ["ignore", "pipe", "pipe"] });
const wsUrl = await new Promise((resolve, reject) => {
  let buf = "";
  proc.stderr.on("data", (d) => { buf += d;
    const m = /DevTools listening on (ws:\/\/\S+)/.exec(buf);
    if (m) resolve(m[1]); });
  proc.on("exit", () => reject(new Error("chromium exited")));
  setTimeout(() => reject(new Error("timeout")), 20000);
});
const ws = new WebSocket(wsUrl);
await new Promise((r) => ws.addEventListener("open", r, { once: true }));
let msgId = 0; const pending = new Map();
ws.addEventListener("message", (ev) => { const msg = JSON.parse(ev.data);
  if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); } });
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
  if (result.exceptionDetails) {
    throw new Error("page error: " + JSON.stringify(result.exceptionDetails).slice(0, 300));
  }
  return result.result.value;
}
let passed = 0, failed = 0;
function check(name, ok) {
  if (ok) { passed++; console.log("OK  ", name); }
  else { failed++; console.log("FAIL", name); }
}
async function goto(width, height = 900) {
  await S("Emulation.setDeviceMetricsOverride",
    { width, height, deviceScaleFactor: 1, mobile: width < 768 });
  await S("Page.navigate", { url: `http://127.0.0.1:${port}/` });
  await sleep(1000);
}

// Responsive: every spec width, no overflow, 31 tools, shell present.
for (const width of [320, 360, 375, 390, 412, 430, 768, 1024, 1280, 1440, 1920]) {
  await goto(width);
  const m = await evaluate(`({
    overflow: document.documentElement.scrollWidth > innerWidth + 1,
    cards: document.querySelectorAll('.tool-card').length,
    sidebar: !!document.querySelector('.sidebar'),
    bottomVisible: getComputedStyle(document.querySelector('.bottom-nav')).display !== 'none',
    sidebarOnCanvas: (() => { const r = document.querySelector('.sidebar').getBoundingClientRect();
      return r.right > 0 && r.left < innerWidth; })(),
    small: [...document.querySelectorAll('button,a,input,select')]
      .filter(e => e.offsetParent !== null && e.getBoundingClientRect().height > 0
        && e.getBoundingClientRect().height < 44).length,
  })`);
  check(`width ${width}: no overflow, 31 cards, shell ok`,
    !m.overflow && m.cards === 31 && m.sidebar && m.small === 0);
  if (width < 1024) check(`width ${width}: bottom nav, sidebar off-canvas`,
    m.bottomVisible && !m.sidebarOnCanvas);
  else check(`width ${width}: sidebar on-canvas, no bottom nav`,
    !m.bottomVisible && m.sidebarOnCanvas);
}

// Desktop interactions: collapse, search, menus.
await goto(1440, 950);
await evaluate(`localStorage.clear(); location.reload();`); await sleep(1100);
check("desktop: sidebar expanded by default", await evaluate(
  `!document.getElementById('shell').classList.contains('sidebar-collapsed')`));
await evaluate(`document.getElementById('sidebarToggle').click()`);
await sleep(300);
check("desktop: sidebar collapses + persists", await evaluate(
  `document.getElementById('shell').classList.contains('sidebar-collapsed')
   && localStorage.getItem('sp-sidebar') === 'collapsed'`));
await evaluate(`document.getElementById('sidebarToggle').click()`);
check("search: tool hit opens tool", await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  const input = document.getElementById('globalSearch');
  input.value = 'dns'; input.dispatchEvent(new Event('input', { bubbles: true }));
  await sleep(200);
  const hit = document.querySelector('.search-hit');
  if (!hit) return false;
  hit.click(); await sleep(300);
  return !document.getElementById('panel-dns').hidden;
})()`));
await evaluate(`document.getElementById('backBtn').click()`);
check("notifications: honest empty state, badge hidden", await evaluate(`(() => {
  document.getElementById('notifBtn').click();
  const menu = document.getElementById('notifMenu');
  return !menu.hidden && menu.textContent.length > 10
    && document.getElementById('notifBadge').hidden;
})()`));
check("profile: signed-out state + real actions", await evaluate(`(() => {
  document.getElementById('profileBtn').click();
  const menu = document.getElementById('profileMenu');
  return !menu.hidden && menu.querySelectorAll('.menu-item').length === 5 /* +Developer Center */;
})()`));
check("org selector: honest empty (no orgs)", await evaluate(
  `document.getElementById('orgSelector').disabled === true`));
check("keyboard: Escape closes menus", await evaluate(`(() => {
  document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
  return document.getElementById('profileMenu').hidden;
})()`));

// Dashboard chart from a REAL url-checker run (fixture input only).
check("chart: real findings render donut + legend + summary", await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  document.querySelector('[data-open-tool="url"]').click(); await sleep(300);
  document.getElementById('urlInput').value = 'http://bkash-offer.xyz/login';
  document.getElementById('urlBtn').click(); await sleep(1800);
  document.getElementById('backBtn').click(); await sleep(300);
  const chart = document.getElementById('riskChart');
  return chart.querySelectorAll('.legend-row').length === 5 && !!chart.querySelector('.donut-svg')
    && /CRITICAL: [1-9]/.test(chart.textContent)
    && chart.getAttribute('aria-label').includes('CRITICAL');
})()`));
check("search: finding hit found", await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  const input = document.getElementById('globalSearch');
  input.value = 'URL-'; input.dispatchEvent(new Event('input', { bubbles: true }));
  await sleep(200);
  return document.querySelectorAll('.search-hit').length > 0;
})()`));

// Critical redesign: command-center composition from real session data.
check("redesign: posture ring score from real findings", await evaluate(`(() => {
  const ring = document.getElementById('postureRing');
  return !!ring.querySelector('.ring-svg')
    && /[0-9]+/.test(ring.textContent)
    && document.getElementById('postureVerdict').textContent.length > 2;
})()`));
check("redesign: findings register table + filter", await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  const rows = document.querySelectorAll('.findings-table tbody tr').length;
  document.querySelector('[data-sev-filter="crit"]').click(); await sleep(200);
  const critRows = document.querySelectorAll('.findings-table tbody tr').length;
  const pressed = document.querySelector('[data-sev-filter="crit"]')
    .getAttribute('aria-pressed') === 'true';
  document.querySelector('[data-sev-filter="all"]').click(); await sleep(200);
  return rows >= 1 && critRows >= 1 && critRows <= rows && pressed
    && !document.querySelector('.findings-table').textContent.includes('8500%');
})()`));
check("redesign: status board rows + tool list rows", await evaluate(`(() =>
  document.querySelectorAll('.status-row').length >= 18
  && document.querySelectorAll('.tool-row').length === 31
  && document.querySelectorAll('.quick-action').length === 6)()`));
// Mobile: drawer + bottom nav navigation.
await goto(390, 844);
check("mobile: drawer opens via menu button", await evaluate(`(() => {
  document.getElementById('menuBtn').click();
  return document.getElementById('shell').classList.contains('drawer-open')
    && !document.getElementById('drawerScrim').hidden;
})()`));
check("mobile: bottom nav opens report tool", await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  document.querySelector('[data-bottom-tool="report"]').click();
  await sleep(300);
  return !document.getElementById('panel-report').hidden;
})()`));
check("mobile: module header pattern present", await evaluate(
  `!!document.querySelector('#panel-report .module-head .badge')`));
check("phase60: overview band (no hero photo) + metrics + analyzer table + health pills", await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  document.getElementById('backBtn').click(); await sleep(300);
  return !!document.querySelector('.overview-band')
    && !document.querySelector('.hero-photo')
    && document.querySelectorAll('.metric-card').length === 4
    && document.querySelectorAll('#analyzerTable tbody tr').length === 16
    && document.querySelectorAll('[data-primary-tool]').length >= 5
    && document.querySelectorAll('.health-pill').length === 5
    && document.querySelectorAll('.bottom-nav button').length === 5
    && !document.body.textContent.includes('Backend Healthy');
})()`));
check("phase39: bottom More opens drawer", await evaluate(`(() => {
  document.getElementById('bottomMoreBtn').click();
  const open = document.getElementById('shell').classList.contains('drawer-open');
  document.getElementById('drawerScrim').click();
  return open;
})()`));

check("redesign: mobile search toggle opens search", await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  document.getElementById('backBtn').click(); await sleep(300);
  document.getElementById('searchToggle').click(); await sleep(200);
  return document.querySelector('.topbar').classList.contains('search-open')
    && getComputedStyle(document.querySelector('.global-search')).display !== 'none';
})()`));


// Phase 39B: settings/auth/intel-tabs/report card/tool badges/footer.
check("phase39b: tool icon badges + footer + ecg", await evaluate(`(() =>
  document.querySelectorAll('.tool-icon-badge').length >= 31
  && !!document.querySelector('.app-footer')
  && !!document.querySelector('.health-pulse .ecg-svg')
  && document.querySelectorAll('.metric-card.tone-purple').length === 0
  && document.querySelectorAll('.metric-card.tone-neutral').length >= 1)()`));
check("phase39b: settings + auth views wired", await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  document.getElementById('sideSettingsBtn').click(); await sleep(250);
  const settingsOk = !document.getElementById('view-settings').hidden
    && document.querySelectorAll('.settings-row').length === 6;
  document.getElementById('sideAuthBtn').click(); await sleep(250);
  const authOk = !document.getElementById('view-auth').hidden
    && !!document.getElementById('authLoginBtn')
    && !!document.getElementById('authRegisterBtn');
  document.getElementById('backBtn').click(); await sleep(200);
  return settingsOk && authOk;
})()`));
check("phase39b: intel tabs honest empty + report card", await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  document.querySelector('[data-open-tool="url"]').click(); await sleep(300);
  document.getElementById('urlInput').value = 'http://bkash-offer.xyz/login';
  document.getElementById('urlBtn').click(); await sleep(1800);
  document.getElementById('backBtn').click(); await sleep(300);
  document.querySelector('[data-open-tool="intel"]').click(); await sleep(350);
  const tabs = document.querySelectorAll('.intel-tab').length;
  const empty = !!document.querySelector('.intel-empty');
  document.getElementById('backBtn').click(); await sleep(250);
  document.querySelector('[data-open-tool="report"]').click(); await sleep(350);
  const card = !!document.querySelector('.report-done .report-ring');
  document.getElementById('backBtn').click(); await sleep(200);
  return tabs === 3 && empty && card;
})()`));

console.log(`\n${passed} passed, ${failed} failed`);
proc.kill(); server.close();
process.exit(failed ? 1 : 0);
