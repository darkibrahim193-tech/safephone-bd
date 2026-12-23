/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Accessibility + PWA automated checks (Phase 22 roadmap item).
// Honest scope: static DOM/CSS/manifest/service-worker assertions —
// labels, roles, focus style, contrast of the shipped palette,
// manifest validity, SW asset completeness. This is NOT a full
// WCAG audit and does not verify installability on real HTTPS
// (hosting decision pending). Run after `node build.mjs`.
import { readFileSync, existsSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, "dist");
let passed = 0, failed = 0;
function check(name, ok) {
  if (ok) { passed++; console.log("OK  ", name); }
  else { failed++; console.log("FAIL", name); }
}

const html = readFileSync(join(dist, "index.html"), "utf8");
const css = readFileSync(join(dist, "styles.css"), "utf8");

// --- document basics ---
check("a11y: html lang set", /<html lang="[a-z]{2}"/.test(html));
check("a11y: viewport meta", html.includes('name="viewport"'));
check("a11y: exactly one h1", (html.match(/<h1[\s>]/g) || []).length === 1);
check("a11y: skip link to #main",
  html.includes('class="skip-link"') && html.includes('href="#main"') &&
  html.includes('<main id="main"'));
check("a11y: nav has aria-label", /<nav[^>]*aria-label=/.test(html));
check("a11y: images have alt",
  [...html.matchAll(/<img[^>]*>/g)].every((m) => /alt="[^"]*"/.test(m[0])));
check("a11y: live regions for async results",
  (html.match(/aria-live="polite"/g) || []).length >= 10);
check("a11y: focus-visible style shipped", css.includes(":focus-visible") ||
  css.includes(":focus"));
check("privacy: referrer no-referrer", html.includes('name="referrer" content="no-referrer"'));
check("security: CSP meta present", html.includes("Content-Security-Policy") &&
  html.includes("object-src 'none'") && html.includes("base-uri 'none'"));

// --- every form control labelled ---
const controlIds = [...html.matchAll(/<(?:input|select|textarea)[^>]*\bid="([^"]+)"/g)]
  .map((m) => m[1]);
const labelFors = new Set([...html.matchAll(/<label[^>]*\bfor="([^"]+)"/g)]
  .map((m) => m[1]));
const wrapped = new Set();
for (const m of html.matchAll(/<label[^>]*>([\s\S]*?)<\/label>/g))
  for (const id of m[1].matchAll(/\bid="([^"]+)"/g)) wrapped.add(id[1]);
const unlabelled = controlIds.filter((id) => !labelFors.has(id) && !wrapped.has(id));
check(`a11y: all ${controlIds.length} form controls labelled`, unlabelled.length === 0);
if (unlabelled.length) console.log("   unlabelled:", unlabelled.join(", "));

// --- buttons get accessible names (text or i18n key filled at runtime) ---
const buttons = [...html.matchAll(/<button([^>]*)>([\s\S]*?)<\/button>/g)];
const unnamed = buttons.filter(([, attrs, body]) =>
  !body.replace(/<[^>]+>/g, "").trim() &&
  !/data-i18n2?=/.test(attrs) && !/aria-label=/.test(attrs));
check(`a11y: all ${buttons.length} buttons have accessible names`, unnamed.length === 0);

// --- contrast of shipped palette (WCAG relative luminance) ---
function lum(hex) {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((x) => x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4);
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
}
function ratio(a, b) {
  const [l1, l2] = [lum(a), lum(b)].sort((x, y) => y - x);
  return (l1 + 0.05) / (l2 + 0.05);
}
const vars = Object.fromEntries([...css.matchAll(/--([\w-]+):\s*(#[0-9a-f]{6})/gi)]
  .map((m) => [m[1], m[2]]));
for (const [fg, bg] of [["text", "bg"], ["muted", "bg"], ["muted", "surface"],
  ["accent-text", "surface"], ["text", "surface-2"]]) {
  check(`a11y: contrast ${fg} on ${bg} >= 4.5 (${ratio(vars[fg], vars[bg]).toFixed(2)})`,
    ratio(vars[fg], vars[bg]) >= 4.5);
}
check("a11y: white on accent >= 4.5", ratio("#ffffff", vars["accent"]) >= 4.5);

// --- PWA manifest ---
const manifest = JSON.parse(readFileSync(join(dist, "manifest.webmanifest"), "utf8"));
check("pwa: manifest name/short_name", !!manifest.name && !!manifest.short_name);
check("pwa: display standalone", manifest.display === "standalone");
check("pwa: start_url + scope", !!manifest.start_url && !!manifest.scope);
check("pwa: theme/background colors", !!manifest.theme_color && !!manifest.background_color);
const iconSizes = (manifest.icons || []).map((i) => i.sizes);
check("pwa: 192 + 512 icons declared",
  iconSizes.includes("192x192") && iconSizes.includes("512x512"));
check("pwa: maskable icon declared",
  (manifest.icons || []).some((i) => (i.purpose || "").includes("maskable")));
for (const icon of manifest.icons || []) {
  const p = join(dist, icon.src);
  check(`pwa: icon file exists ${icon.src}`, existsSync(p) && statSync(p).size > 0);
  if (existsSync(p)) {
    const buf = readFileSync(p);
    const w = buf.readUInt32BE(16), h = buf.readUInt32BE(20);
    check(`pwa: icon PNG dimensions ${icon.src} = ${icon.sizes}`,
      `${w}x${h}` === icon.sizes);
  }
}

// --- service worker ---
const sw = readFileSync(join(dist, "sw.js"), "utf8");
check("pwa: SW cache name content-hashed by build",
  /const CACHE = "safephone-bd-[0-9a-f]{12}"/.test(sw));
check("pwa: SW deletes old caches on activate", sw.includes("caches.delete"));
check("pwa: SW same-origin GET only",
  sw.includes("url.origin !== self.location.origin") &&
  sw.includes('event.request.method !== "GET"'));
const assets = [...sw.matchAll(/"([\w./-]+\.(?:js|css|html|wasm|webmanifest|png))"/g)]
  .map((m) => m[1]);
const missing = assets.filter((a) => !existsSync(join(dist, a)));
check(`pwa: all ${assets.length} SW precache assets exist in dist`, missing.length === 0);
if (missing.length) console.log("   missing:", missing.join(", "));
check("pwa: SW precaches shell (index/main/wasm)",
  assets.includes("index.html") && assets.includes("main.js") &&
  assets.includes("safephone_engine.wasm"));

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
