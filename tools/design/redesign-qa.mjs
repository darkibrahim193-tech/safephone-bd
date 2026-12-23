/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Critical redesign visual QA: headless-Chromium screenshots + DOM
// measurements (overflow, touch targets, unlabeled controls, clipping)
// against a built web/dist. No dependencies (CDP over WebSocket).
// Usage: node tools/design/audit-screenshots.mjs <distDir> <outDir> <prefix>
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { readFileSync, existsSync, writeFileSync, mkdirSync } from "node:fs";
import { extname, join } from "node:path";

const dist = process.argv[2];
const outdir = process.argv[3];
const prefix = process.argv[4] || "shot";
if (!dist || !outdir) {
  console.error("usage: audit-screenshots.mjs <distDir> <outDir> <prefix>");
  process.exit(2);
}
mkdirSync(outdir, { recursive: true });
const chrome = process.env.CHROME_BIN ||
  `${process.env.HOME}/.cache/ms-playwright/chromium_headless_shell-1259/chrome-headless-shell-linux64/chrome-headless-shell`;
if (!existsSync(chrome)) { console.log("SKIP chromium not found:", chrome); process.exit(0); }
const MIME = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css",
  ".wasm": "application/wasm", ".png": "image/png",
  ".webmanifest": "application/manifest+json" };
const server = createServer((req, res) => {
  let p = decodeURIComponent(new URL(req.url, "http://x").pathname);
  if (p === "/") p = "/index.html";
  const f = join(dist, p);
  if (!f.startsWith(dist) || !existsSync(f)) { res.writeHead(404); res.end(); return; }
  res.writeHead(200, { "content-type": MIME[extname(f)] || "application/octet-stream" });
  res.end(readFileSync(f));
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const port = server.address().port;
const proc = spawn(chrome, ["--headless", "--disable-gpu", "--no-sandbox",
  "--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1",
  "about:blank"], { stdio: ["ignore", "pipe", "pipe"] });
const wsUrl = await new Promise((resolve, reject) => {
  let b = "";
  proc.stderr.on("data", (d) => {
    b += d;
    const m = /DevTools listening on (ws:\/\/\S+)/.exec(b);
    if (m) resolve(m[1]);
  });
  setTimeout(() => reject(new Error("chromium timeout " + b.slice(-300))), 20000);
});
const ws = new WebSocket(wsUrl);
await new Promise((r) => ws.addEventListener("open", r, { once: true }));
let id = 0;
const pending = new Map();
ws.addEventListener("message", (ev) => {
  const m = JSON.parse(ev.data);
  if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); }
});
const send = (method, params = {}, sessionId) => new Promise((res) => {
  const i = ++id;
  pending.set(i, res);
  ws.send(JSON.stringify({ id: i, method, params, ...(sessionId ? { sessionId } : {}) }));
});
const { result: { targetId } } = await send("Target.createTarget", { url: "about:blank" });
const { result: { sessionId } } = await send("Target.attachToTarget",
  { targetId, flatten: true });
const S = (m, p) => send(m, p, sessionId);
await S("Page.enable");
await S("Runtime.enable");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function ev(expr) {
  const { result } = await S("Runtime.evaluate",
    { expression: expr, awaitPromise: true, returnByValue: true });
  if (result.exceptionDetails) {
    throw new Error(JSON.stringify(result.exceptionDetails).slice(0, 400));
  }
  return result.result.value;
}
async function shot(name, w, h) {
  await S("Emulation.setDeviceMetricsOverride",
    { width: w, height: h, deviceScaleFactor: 1, mobile: w < 600 });
  await sleep(350);
  const { result } = await S("Page.captureScreenshot", { format: "png" });
  writeFileSync(join(outdir, `${prefix}-${name}.png`),
    Buffer.from(result.data, "base64"));
  console.log("shot", name, `${w}x${h}`);
}
const measure = `(() => {
  const vw = document.documentElement.clientWidth;
  const small = [], unlabeled = [], clipped = [];
  for (const e of document.querySelectorAll('button,a,input,select,textarea,[role=button]')) {
    const r = e.getBoundingClientRect(); const cs = getComputedStyle(e);
    if (r.width === 0 || r.height === 0 || cs.visibility === 'hidden' ||
        cs.display === 'none') continue;
    if (r.height < 44 || r.width < 24)
      small.push((e.id || e.textContent.trim().slice(0, 24) || e.tagName) +
        ' ' + Math.round(r.width) + 'x' + Math.round(r.height));
    const name = (e.getAttribute('aria-label') || e.textContent || e.value || '').trim();
    if (!name && e.tagName !== 'INPUT') unlabeled.push(e.id || e.tagName);
  }
  for (const e of document.querySelectorAll('h1,h2,h3,p,button,span,td,th,li,label')) {
    if (e.scrollWidth > e.clientWidth + 2 &&
        getComputedStyle(e).overflowX === 'visible' && e.clientWidth > 0)
      clipped.push((e.id || e.textContent.trim().slice(0, 30)) +
        ' sw=' + e.scrollWidth + ' cw=' + e.clientWidth);
  }
  return { vw, overflow: document.documentElement.scrollWidth - vw,
    smallTargets: small.slice(0, 25), smallCount: small.length,
    unlabeled: unlabeled.slice(0, 15), clipped: clipped.slice(0, 15),
    toolCards: document.querySelectorAll('.tool-card').length,
    lang: document.documentElement.lang };
})()`;


async function go(w,h){await S("Emulation.setDeviceMetricsOverride",{width:w,height:h,deviceScaleFactor:1,mobile:w<600});await sleep(350);}
await go(1440,900);
await S("Page.navigate",{url:`http://127.0.0.1:${port}/`}); await sleep(1800);
// populate real session data via URL tool
await ev(`document.querySelector('[data-quick="url"]').click()`); await sleep(400);
await ev(`(()=>{const i=document.getElementById('urlInput');i.value='http://bkash-secure-login.example.com/verify';document.getElementById('urlBtn').click();})()`);
await sleep(1500);
await ev(`document.getElementById('backBtn').click()`); await sleep(500);
await ev(`window.scrollTo(0,0)`); await sleep(300);
console.log("MEASURE desktop",JSON.stringify(await ev(measure)));
await shot("desktop-dashboard",1440,900);
await ev(`document.querySelector('.panel-findings').scrollIntoView()`); await sleep(400);
await shot("desktop-findings",1440,900);
await ev(`document.querySelector('.status-board').scrollIntoView()`); await sleep(400);
await shot("desktop-status-board",1440,900);
await ev(`document.querySelector('#toolsIndex').scrollIntoView()`); await sleep(400);
await shot("desktop-tools",1440,900);
for (const tool of ["source","soc","enterprise","fleet","identity","report"]) {
  await ev(`document.querySelector('[data-open-tool="${tool}"]').click()`); await sleep(600);
  await ev(`window.scrollTo(0,0)`); await sleep(250);
  await shot(`desktop-module-${tool}`,1440,900);
  await ev(`document.getElementById('backBtn').click()`); await sleep(400);
}
// mobile BN
await go(390,844); await ev(`window.scrollTo(0,0)`); await sleep(400);
console.log("MEASURE phone",JSON.stringify(await ev(measure)));
await shot("phone-dashboard",390,844);
await ev(`document.querySelector('.panel-findings').scrollIntoView()`); await sleep(400);
await shot("phone-findings",390,844);
await ev(`document.querySelector('#toolsIndex').scrollIntoView()`); await sleep(400);
await shot("phone-tools",390,844);
await ev(`document.querySelector('[data-open-tool="soc"]').click()`); await sleep(600);
await shot("phone-module-soc",390,844);
await ev(`document.getElementById('backBtn').click()`); await sleep(400);
// EN desktop + phone
await ev(`document.getElementById('langToggle').click()`); await sleep(600);
await go(1440,900); await ev(`window.scrollTo(0,0)`); await sleep(400);
await shot("desktop-dashboard-en",1440,900);
await go(390,844); await shot("phone-dashboard-en",390,844);
// widths overflow sweep
for (const w of [320,360,375,390,412,430,768,1024,1280,1440,1920]) {
  await go(w,900);
  console.log("width",w,JSON.stringify(await ev(`({overflow:document.documentElement.scrollWidth-document.documentElement.clientWidth,small:[...document.querySelectorAll('button,a,input,select')].filter(e=>{const r=e.getBoundingClientRect();return r.height>0&&r.height<44&&getComputedStyle(e).display!=='none'}).length})`)));
}
await go(320,700); await ev(`window.scrollTo(0,0)`); await sleep(300);
await shot("phone-320",320,700);
proc.kill(); server.close(); process.exit(0);
