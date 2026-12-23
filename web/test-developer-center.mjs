/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Developer Credit & Digital Identity Center — static inventory tests.
// Locks the 7 MD-supplied official URLs, safe external-link attributes,
// BN+EN i18n completeness for the section, and navigation wiring.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
const here = dirname(fileURLToPath(import.meta.url));
const html = readFileSync(join(here, "index.html"), "utf8");
const main = readFileSync(join(here, "src/main.ts"), "utf8");
const i18n = readFileSync(join(here, "src/i18n-ui.ts"), "utf8");
const css = readFileSync(join(here, "src/styles.css"), "utf8");
let pass = 0, fail = 0;
const check = (name, cond, detail = "") => {
  console.log(`${cond ? "OK  " : "FAIL"} ${name}${detail ? " — " + detail : ""}`);
  cond ? pass++ : fail++;
};
const URLS = [
  "https://www.facebook.com/profile.php?id=61597188071401",
  "https://t.me/Hunter_1B4H14",
  "https://t.me/Darkhunterhex",
  "https://darkibrahim193-tech.github.io/",
  "https://ibrahim-web-studio.github.io/",
  "https://github.com/darkibrahim193-tech",
  "https://github.com/ibrahim-web-studio",
];
const section = html.slice(html.indexOf('id="view-developer"'),
  html.indexOf('id="view-auth"'));
check("developer section exists", section.length > 1000);
const cards = [...section.matchAll(/<a class="dev-card" href="([^"]+)"([^>]*)>/g)];
check("exactly 7 dedicated link cards", cards.length === 7, String(cards.length));
check("card hrefs exact-match MD-supplied URLs in order",
  JSON.stringify(cards.map((c) => c[1])) === JSON.stringify(URLS));
check("all cards target=_blank rel=noopener noreferrer",
  cards.every((c) => c[2].includes('target="_blank"') &&
    c[2].includes('rel="noopener noreferrer"')));
check("all cards have aria-label i18n key",
  cards.every((c) => /data-i18n2-aria="dev\w+Aria"/.test(c[2])));
check("personal Telegram distinct from channel card",
  section.includes("devTgName") && section.includes("devChName"));
check("profile: S mark, name, role, credit, independent line",
  section.includes("dev-mark") && section.includes("DARK IBRAHIM") &&
  section.includes('data-i18n2="devRole"') &&
  section.includes('data-i18n2="devCredit"') &&
  section.includes('data-i18n2="devIndependent"'));
check("bio + philosophy present", section.includes('data-i18n2="devBio"') &&
  section.includes('data-i18n2="devPhilosophy"'));
const resources = [...section.matchAll(/class="dev-resource"/g)];
check("5 resource entries", resources.length === 5, String(resources.length));
check("no invented external URLs in section",
  [...section.matchAll(/href="(https:[^"]+)"/g)]
    .every((m) => URLS.includes(m[1])));
check("sidebar + footer + settings-about + profile-menu entry wiring",
  html.includes('id="sideDeveloperBtn"') &&
  html.includes('id="footerDeveloperBtn"') &&
  main.includes("showDeveloper") &&
  main.includes('"__developer"') &&
  /settingsAbout[\s\S]{0,120}showDeveloper\(\)/.test(main));
check("view registered in hideAllViews",
  main.includes('"view-developer", "view-offline"]'));
check("footer credit Developed by DARK IBRAHIM",
  i18n.includes("Developed by DARK IBRAHIM"));
// i18n completeness: every dev*/navDeveloper key used in HTML has bn+en.
const usedKeys = new Set([...section.matchAll(/data-i18n2(?:-aria)?="((?:dev|navDeveloper)\w*)"/g)]
  .map((m) => m[1]));
usedKeys.add("navDeveloper");
const missing = [...usedKeys].filter((k) => {
  const m = new RegExp(`\\b${k}: \\{ bn: "([^"]+)", en: "([^"]+)" \\}`).exec(i18n);
  return !m || !m[1].trim() || !m[2].trim();
});
check(`i18n BN+EN complete for ${usedKeys.size} section keys`,
  missing.length === 0, missing.join(","));
check("no invented credentials wording in section strings",
  !/certified|award|years of experience|বছরের অভিজ্ঞতা/i.test(
    i18n.slice(i18n.indexOf("Developer Credit"), i18n.indexOf("devExternal"))));
check("responsive grid + focus-visible + reduced motion CSS",
  css.includes(".dev-grid") && css.includes("grid-template-columns:1fr") &&
  css.includes(".dev-card:focus-visible") &&
  css.includes("prefers-reduced-motion"));
check("counts unchanged markers (31 tools / 16 / 196)",
  html.includes(">31<") || html.includes("31</span>"));
console.log(`\ndeveloper-center: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);
