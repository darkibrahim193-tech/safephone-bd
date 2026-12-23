/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 60 — design reconstruction + release-readiness static checks.
import { readFileSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const read = (p) => readFileSync(join(root, p), "utf8");
const html = read("web/index.html"), css = read("web/src/styles.css");
const main = read("web/src/main.ts"), i18n = read("web/src/i18n-ui.ts");
let pass = 0, fail = 0;
const check = (name, cond) => {
  console.log(`${cond ? "OK  " : "FAIL"} ${name}`);
  cond ? pass++ : fail++;
};
// Reconstruction: no decorative hero imagery, flat overview band.
check("no hero photo in dashboard markup", !html.includes("hero-photo")
  && !html.includes("hero-analyst"));
check("overview band with workflow + real facts", html.includes("overview-band")
  && html.includes("workflowSteps") && html.includes("overview-facts"));
check("grouped primary navigation (scanner/infra/intel/findings/reports)",
  ["source", "cloud", "intel", "priority", "report"].every((t) =>
    html.includes(`data-primary-tool="${t}"`)));
check("scroll nav targets exist (analyzers/history/system)",
  ["analyzerOverview", "historyPanel", "systemStatus"].every((id) =>
    html.includes(`id="${id}"`) && html.includes(`data-scroll-target="${id}"`)));
check("primary + scroll handlers wired", main.includes("data-primary-tool")
  && main.includes("data-scroll-target"));
check("analyzer table from live registry", main.includes("ANALYZER_REGISTRY")
  && main.includes("renderAnalyzerTable") && html.includes('id="analyzerTable"'));
check("analyzer status honest partially supported",
  main.includes("partiallySupported"));
check("bottom nav Scan opens source tool",
  html.includes('data-bottom-tool="source"') && html.includes("bottomScan"));
check("findings search + sort controls wired",
  html.includes('id="universalSearch"') && html.includes('id="universalSort"')
  && main.includes("universalSearch") && main.includes("sortBy"));
check("validation chips distinguish confirmed/potential/observation",
  ["validation-confirmed", "validation-potential", "validation-observation"]
    .every((c) => css.includes(c)) && main.includes("validationChip")
    || main.includes("validation-chip"));
check("design tokens p60 present", css.includes("--p60-bg:")
  && css.includes("--p60-accent:") && css.includes("P60-TOKENS:START"));
check("no neon glow / glassmorphism in p60 layer", (() => {
  const layer = css.split("PHASE 60")[1] ?? "";
  return !layer.includes("backdrop-filter:blur")
    && !/box-shadow:[^;]*0 0 \d+px/.test(layer);
})());
check("reduced motion respected", css.includes("prefers-reduced-motion"));
check("focus visible", css.includes(":focus-visible"));
check("mobile bottom nav + stacked analyzer table",
  css.includes(".bottom-nav button[aria-current") && css.includes(".analyzer-table tr{"));
// Contrast ratios for p60 token pairs (WCAG relative luminance).
function lum(hex) {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((x) => x <= 0.04045 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
}
const ratio = (a, b) => {
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};
for (const [name, fg, bg, min] of [
  ["text on bg", "#eceeed", "#0b0c0d", 7],
  ["muted on surface", "#a7abae", "#151617", 4.5],
  ["faint on surface", "#8b9094", "#151617", 4.5],
  ["accent-text on surface", "#ff7a8f", "#151617", 4.5],
  ["white on accent button", "#ffffff", "#b30d28", 4.5],
  ["warn on surface", "#d9a94a", "#151617", 4.5],
  ["ok on surface", "#7fb98a", "#151617", 4.5],
]) {
  const r = ratio(fg, bg);
  check(`contrast ${name} ${r.toFixed(2)} >= ${min}`, r >= min);
}
// i18n parity for Phase 60 keys.
for (const key of ["navScanner", "navAnalyzers", "navInfra", "navFindings",
  "navReports", "navHistory", "navSystem", "overviewTitle", "overviewSub",
  "startUniversal", "analyzerTitle", "analyzerNote", "partiallySupported",
  "validationConfirmed", "validationPotential", "validationObservation",
  "findingSearch", "findingSort", "bottomScan"]) {
  const m = new RegExp(`${key}: \\{ bn: "([^"]+)", en: "([^"]+)" \\}`).exec(i18n);
  check(`i18n BN+EN ${key}`, !!m && m[1].length > 0 && m[2].length > 0);
}
// Release preparation documents.
for (const f of ["README.md", "SECURITY.md", "CONTRIBUTING.md",
  "CODE_OF_CONDUCT.md", "CHANGELOG.md", "docs/DESIGN-SYSTEM.md",
  "docs/RELEASE-NOTES-v2.0.0.md"]) {
  check(`release doc ${f}`, existsSync(join(root, f)));
}
const readme = existsSync(join(root, "README.md")) ? read("README.md") : "";
check("README real counts 31/16/196", readme.includes("31")
  && readme.includes("16") && readme.includes("196"));
check("README honest Android/license status",
  /Android/.test(readme) && /licen[cs]e/i.test(readme));
// Owner selected the custom proprietary license on 2026-12-24
// (Phase 60 ownership completion): LICENSE must exist and carry it.
check("owner proprietary LICENSE present (CUSTOM-PROPRIETARY)",
  existsSync(join(root, "LICENSE")) &&
  readFileSync(join(root, "LICENSE"), "utf8")
    .includes("CUSTOM-PROPRIETARY"));
// CI least privilege.
import { readdirSync } from "node:fs";
const wfDir = join(root, ".github/workflows");
for (const f of readdirSync(wfDir).filter((x) => x.endsWith(".yml"))) {
  const y = readFileSync(join(wfDir, f), "utf8");
  check(`workflow ${f} declares permissions`, /^permissions:/m.test(y));
  check(`workflow ${f} no write-all`, !y.includes("write-all"));
}
console.log(`\nPhase 60 static: ${pass} pass, ${fail} fail`);
process.exit(fail ? 1 : 0);
