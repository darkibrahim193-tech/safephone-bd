/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 40 tests: Tools Center logic (real unit tests) + module
// workspace structure/i18n/CSS presence. Run after `node build.mjs`.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  pushRecent, sanitizeToolIds, toggleFavorite, toolMatchesView,
} from "./dist/toolcenter.js";
import { UI2 } from "./dist/i18n-ui.js";

const here = dirname(fileURLToPath(import.meta.url));
let passed = 0, failed = 0;
function check(name, ok) {
  if (ok) { passed++; console.log("OK  ", name); }
  else { failed++; console.log("FAIL", name); }
}

// --- pure logic ---
const valid = new Set(["url", "dns", "soc"]);
check("sanitize: drops unknown/dup/non-string",
  JSON.stringify(sanitizeToolIds(["url", "x", "url", 3, "dns"], valid)) ===
  JSON.stringify(["url", "dns"]));
check("sanitize: non-array -> empty",
  sanitizeToolIds("url", valid).length === 0);
check("sanitize: cap respected",
  sanitizeToolIds(["url", "dns", "soc"], valid, 2).length === 2);
check("favorite: add then remove",
  toggleFavorite(toggleFavorite([], "url"), "url").length === 0);
check("favorite: keeps others",
  JSON.stringify(toggleFavorite(["dns"], "url")) ===
  JSON.stringify(["dns", "url"]));
check("recent: most-recent-first unique capped",
  JSON.stringify(pushRecent(["dns", "url"], "url", 8)) ===
  JSON.stringify(["url", "dns"]) &&
  pushRecent(["a", "b", "c"], "d", 3).length === 3);
const partial = new Set(["soc"]);
check("view filter: favorites/recent/ready/partial/all",
  toolMatchesView("url", "favorites", ["url"], [], partial) &&
  !toolMatchesView("dns", "favorites", ["url"], [], partial) &&
  toolMatchesView("dns", "recent", [], ["dns"], partial) &&
  toolMatchesView("url", "ready", [], [], partial) &&
  !toolMatchesView("soc", "ready", [], [], partial) &&
  toolMatchesView("soc", "partial", [], [], partial) &&
  toolMatchesView("soc", "all", [], [], partial));

// --- structure ---
const html = readFileSync(join(here, "dist", "index.html"), "utf8");
const main = readFileSync(join(here, "dist", "main.js"), "utf8");
const css = readFileSync(join(here, "dist", "styles.css"), "utf8");
for (const id of ["toolCenterStats", "toolViewChips", "toolAreaChips",
  "toolPinned", "toolSearch", "toolGrid"]) {
  check(`tools center element #${id}`, html.includes(`id="${id}"`));
}
check("star icon symbol", html.includes('id="i-star"'));
check("31 module panels in HTML",
  (html.match(/id="panel-[a-z]+"/g) || []).length === 31);
for (const key of ["sp-favorites", "sp-recent-tools", "TOOL_GROUPS",
  "GROUP_FLOW", "GROUP_NOTE", "renderToolCenterControls",
  "renderToolPinned", "toolMatchesView"]) {
  check(`main wiring: ${key}`, main.includes(key));
}
const toolIds = ["url", "headers", "cert", "dns", "source", "hash", "file",
  "password", "priority", "intel", "api", "forensics", "supply", "plugins",
  "risk", "research", "soc", "identity", "crypto", "network", "malware",
  "cloud", "automation", "secintel", "lab", "devws", "release",
  "enterprise", "fleet", "dr", "report"];
check("all 31 tools assigned a workspace group",
  toolIds.every((id) => new RegExp(`${id}: "(web|source|file|intel|` +
    `forensics|soc|enterprise|identity|generic)"`).test(main)));
for (const group of ["web", "source", "file", "intel", "forensics", "soc",
  "enterprise", "identity"]) {
  check(`css group motif: ${group}`,
    css.includes(`.module-head.group-${group}`) ||
    css.includes(`.motif-${group}`) || css.includes(`group-${group}`));
}
for (const cls of [".tool-chip", ".pinned-tool", ".tool-fav", ".module-flow",
  ".flow-step", ".module-honesty", ".center-stat"]) {
  check(`css component ${cls}`, css.includes(cls));
}
check("css: 44px chip/fav targets",
  css.includes(".tool-chip {") && css.includes("min-height: 44px") &&
  css.includes(".tool-fav {") && css.includes("width: 44px"));
check("css: narrow mobile module rules",
  css.includes("@media (max-width: 640px)") &&
  css.includes("@media (max-width: 380px)"));

// --- i18n BN+EN parity for Phase 40 keys ---
const keys = ["filterAll", "filterFavorites", "filterRecent", "filterReady",
  "filterPartial", "favoriteAdd", "favoriteRemove", "favoritesTitle",
  "recentToolsTitle", "noFavorites", "noRecentTools", "toolsShowing",
  "categoryLabel", "flowTarget", "flowSelect", "flowImport",
  "flowInventory", "flowEvents", "flowOrg", "flowAuth", "flowInput",
  "flowConfigure", "flowRun", "flowFindings", "flowEvidence", "flowHash",
  "flowStatic", "flowSearch", "flowCorrelate", "flowCustody", "flowReport",
  "flowAlerts", "flowIncident", "flowPlaybook", "flowRoles", "flowPolicy",
  "flowAudit", "flowSession", "flowReview", "noteWeb", "noteSource",
  "noteFile", "noteIntel", "noteForensics", "noteSoc", "noteEnterprise",
  "noteIdentity", "noteGeneric"];
check("i18n: all Phase 40 keys have bn+en",
  keys.every((k) => UI2[k] && UI2[k].bn.trim() && UI2[k].en.trim()));
check("i18n: honesty notes state limits (intel/soc/enterprise)",
  /fabricated/.test(UI2.noteIntel.en) &&
  /fabricated/.test(UI2.noteSoc.en) &&
  /not server enforcement/.test(UI2.noteEnterprise.en));

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
