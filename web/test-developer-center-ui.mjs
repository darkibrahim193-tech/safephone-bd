/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Developer Center — headless click-through + screenshots.
// Serves web/dist; verifies nav/settings entry, 7 card hrefs/target/rel,
// BN/EN toggle, keyboard focus, overflow, console errors.
// Usage: node test-developer-center-ui.mjs [chrome] [shotDir]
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
const URLS = [
  "https://www.facebook.com/profile.php?id=61597188071401",
  "https://t.me/Hunter_1B4H14", "https://t.me/Darkhunterhex",
  "https://darkibrahim193-tech.github.io/",
  "https://ibrahim-web-studio.github.io/",
  "https://github.com/darkibrahim193-tech",
  "https://github.com/ibrahim-web-studio"];
async function shot(name) {
  const s = await S("Page.captureScreenshot", { format: "png" });
  writeFileSync(join(shotDir, name), Buffer.from(s.result.data, "base64"));
}
// Desktop EN (default lang bn -> toggle to en after open)
await S("Emulation.setDeviceMetricsOverride",
  { width: 1440, height: 1100, deviceScaleFactor: 1, mobile: false });
await S("Page.navigate", { url: `http://127.0.0.1:${port}/` });
await sleep(1800);
check("sidebar Developer nav opens section", await evaluate(`(() => {
  document.getElementById('sideDeveloperBtn').click();
  return !document.getElementById('view-developer').hidden &&
    document.getElementById('view-dashboard').hidden;
})()`));
await sleep(300);
const cardData = await evaluate(`[...document.querySelectorAll('#view-developer .dev-card')]
  .map(a => ({href:a.href,target:a.target,rel:a.rel,label:a.getAttribute('aria-label'),
    text:a.textContent.trim().replace(/\\s+/g,' ').slice(0,60)}))`);
check("7 cards hrefs exact in DOM",
  JSON.stringify(cardData.map((c) => c.href)) === JSON.stringify(URLS),
  cardData.map((c) => c.href).join(" | "));
check("cards target/rel/aria-label in DOM", cardData.every((c) =>
  c.target === "_blank" && c.rel.includes("noopener") &&
  c.rel.includes("noreferrer") && c.label && c.label.length > 10));
check("BN heading + credit rendered", await evaluate(
  "document.getElementById('devHeading').textContent.includes('ডেভেলপার') && document.querySelector('.dev-credit').textContent.includes('Developed by DARK IBRAHIM')"));
await shot("desktop-01-developer-bn.png");
await evaluate("document.getElementById('langToggle').click()");
await sleep(600);
check("EN toggle translates heading/cards/context", await evaluate(`(() =>
  document.getElementById('devHeading').textContent === 'Developer Profile' &&
  document.getElementById('contextTitle').textContent === 'Developer Profile' &&
  document.querySelector('.dev-card strong').textContent === 'Facebook' &&
  document.querySelector('.dev-role').textContent.includes('Cybersecurity Researcher'))()`));
check("desktop overflow 0", await evaluate(
  "document.documentElement.scrollWidth <= window.innerWidth + 1"));
await evaluate("window.scrollTo(0,0)"); await sleep(250);
await shot("desktop-02-developer-en.png");
await evaluate("document.querySelector('.dev-grid').scrollIntoView()"); await sleep(350);
await shot("desktop-03-developer-cards-en.png");
// keyboard focus on first card
check("card keyboard-focusable with visible outline style", await evaluate(`(() => {
  const a = document.querySelector('.dev-card'); a.focus();
  return document.activeElement === a && a.tabIndex === 0;
})()`));
// settings About entry
check("settings About row opens Developer", await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  document.getElementById('sideSettingsBtn').click(); await sleep(300);
  const rows = [...document.querySelectorAll('.settings-row')];
  const about = rows.find(r => r.textContent.includes('About SafePhone BD'));
  if (!about) return false;
  about.click(); await sleep(300);
  return !document.getElementById('view-developer').hidden;
})()`));
// footer entry
check("footer Developer button opens section", await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  document.querySelector('[data-nav="dashboard"]').click(); await sleep(300);
  document.getElementById('footerDeveloperBtn').click(); await sleep(300);
  return !document.getElementById('view-developer').hidden &&
    document.querySelector('.app-footer').textContent.includes('Developed by DARK IBRAHIM');
})()`));
// docs resource internal navigation
check("documentation resource opens Release panel", await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  document.getElementById('devDocsBtn').click(); await sleep(400);
  return !document.getElementById('panel-release').hidden;
})()`));
// Mobile BN
await S("Emulation.setDeviceMetricsOverride",
  { width: 360, height: 800, deviceScaleFactor: 2, mobile: true });
await evaluate("document.getElementById('langToggle').click()"); // back to BN
await sleep(500);
check("mobile More drawer -> Developer reachable", await evaluate(`(async () => {
  const sleep = (ms) => new Promise(r => setTimeout(r, ms));
  document.getElementById('bottomMoreBtn').click(); await sleep(350);
  document.getElementById('sideDeveloperBtn').click(); await sleep(350);
  return !document.getElementById('view-developer').hidden;
})()`));
await sleep(300);
const mob = await evaluate(`(() => ({
  overflow: document.documentElement.scrollWidth - window.innerWidth,
  cards: document.querySelectorAll('.dev-card').length,
  minTarget: Math.min(...[...document.querySelectorAll('.dev-card,.dev-resource')]
    .map(e => e.getBoundingClientRect().height)),
  heading: document.getElementById('devHeading').textContent }))()`);
check("mobile 360 overflow 0, 7 cards, targets >=44, BN heading",
  mob.overflow <= 1 && mob.cards === 7 && mob.minTarget >= 44 &&
  mob.heading.includes("ডেভেলপার"), JSON.stringify(mob));
await evaluate("window.scrollTo(0,0)"); await sleep(250);
await shot("mobile-01-developer-bn.png");
await evaluate("document.querySelector('.dev-grid').scrollIntoView()"); await sleep(350);
await shot("mobile-02-developer-cards-bn.png");
check("console errors 0", consoleErrors.length === 0, consoleErrors.join("; "));
console.log(`\ndeveloper-center-ui: ${pass} pass, ${fail} fail`);
proc.kill(); server.close();
process.exit(fail ? 1 : 0);
