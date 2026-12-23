/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 38 design-system tests: token single-source sync (web CSS +
// Android Kotlin), WCAG contrast of every shipped text pair, component
// classes/states present, grouped navigation + search + honest status
// badges, severity never color-alone, reduced-motion support.
// Run after `node build.mjs`. Static assertions; rendered layout is
// verified by test-responsive.mjs + screenshot audit (PHASE38-REPORT).
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
let passed = 0, failed = 0;
function check(name, ok) {
  if (ok) { passed++; console.log("OK  ", name); }
  else { failed++; console.log("FAIL", name); }
}

const tokens = JSON.parse(readFileSync(join(root, "design", "tokens.json"), "utf8"));
const css = readFileSync(join(here, "dist", "styles.css"), "utf8");
const html = readFileSync(join(here, "dist", "index.html"), "utf8");
const main = readFileSync(join(here, "dist", "main.js"), "utf8");
const kt = readFileSync(join(root, "app", "src", "main", "java", "com",
  "darkibrahim", "safephone", "DesignTokens.kt"), "utf8");
const designKt = readFileSync(join(root, "app", "src", "main", "java", "com",
  "darkibrahim", "safephone", "Design.kt"), "utf8");

// --- single source of truth ---
let syncOk = true;
try {
  execFileSync("node", [join(root, "tools", "design", "generate-tokens.mjs"),
    "--check"], { stdio: "pipe" });
} catch { syncOk = false; }
check("design: generated web/Android tokens in sync with tokens.json", syncOk);
for (const [name, value] of Object.entries(tokens.color)) {
  const cssVar = "--sp-color-" +
    name.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase()) + ": " + value;
  if (!css.includes(cssVar)) check(`design: css token ${name}`, false);
  const ktVal = "Color(0xFF" + value.slice(1).toUpperCase() + ")";
  if (!kt.includes(ktVal)) check(`design: android token ${name}`, false);
}
check("design: all color tokens present in CSS + Kotlin", true);
check("design: Android theme consumes DesignTokens",
  designKt.includes("DesignTokens.Background") &&
  designKt.includes("DesignTokens.AccentStrong"));
const afterTokens = (css.split("DESIGN-TOKENS:END */")[1] ?? "")
  .replace(/\/\* P60-TOKENS:START \*\/[\s\S]*?P60-TOKENS:END \*\//, "");
check("design: no scattered hex colors outside token blocks in styles.css",
  !/#[0-9a-fA-F]{3,8}\b/.test(afterTokens));

// --- WCAG contrast (computed, AA = 4.5 normal text) ---
function lum(hex) {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map((x) => (x <= 0.04045 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4)));
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
}
const ratio = (a, b) => {
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};
const C = tokens.color;
const pairs = [
  ["textPrimary/background", C.textPrimary, C.background],
  ["textPrimary/surface", C.textPrimary, C.surface],
  ["textPrimary/elevated", C.textPrimary, C.surfaceElevated],
  ["textSecondary/background", C.textSecondary, C.background],
  ["textSecondary/surface", C.textSecondary, C.surface],
  ["textSecondary/elevated", C.textSecondary, C.surfaceElevated],
  ["onAccent/accentStrong (primary button)", C.onAccent, C.accentStrong],
  ["onAccent/accentHover (primary hover)", C.onAccent, C.accentHover],
  ["textPrimary/backgroundSecondary", C.textPrimary, C.backgroundSecondary],
  ["textSecondary/backgroundSecondary", C.textSecondary, C.backgroundSecondary],
  ["textMutedAccessible/surface (small muted)", C.textMutedAccessible, C.surface],
  ["textMutedAccessible/elevated", C.textMutedAccessible, C.surfaceElevated],
  ["accentText/elevated", C.accentText, C.surfaceElevated],
  ["accentText/background (links)", C.accentText, C.background],
  ["accentText/surface", C.accentText, C.surface],
  ["success/surface", C.success, C.surface],
  ["warning/surface", C.warning, C.surface],
  ["info/surface", C.info, C.surface],
  ["onAccent/severityCritical", C.onAccent, C.severityCritical],
  ["onAccent/severityHigh", C.onAccent, C.severityHigh],
  ["onAccent/severityMedium", C.onAccent, C.severityMedium],
  ["onAccent/severityLow", C.onAccent, C.severityLow],
  ["onAccent/severityInfo", C.onAccent, C.severityInfo],
  ["onAccent/severityUnknown", C.onAccent, C.severityUnknown],
  ["onAccent/successStrong (ready badge)", C.onAccent, C.successStrong],
  ["onAccent/warningStrong (partial badge)", C.onAccent, C.warningStrong],
  ["codeKeyword/surface", C.codeKeyword, C.surface],
  ["codeString/surface", C.codeString, C.surface],
  ["codeNumber/surface", C.codeNumber, C.surface],
  ["lightTextPrimary/lightBackground", C.lightTextPrimary, C.lightBackground],
  ["lightTextSecondary/lightBackground", C.lightTextSecondary, C.lightBackground],
];
for (const [name, fg, bg] of pairs) {
  const r = ratio(fg, bg);
  check(`contrast AA ${name} = ${r.toFixed(2)}:1`, r >= 4.5);
}
// Accent is a large/border color: white text on it is NOT used for
// normal text (primary buttons use accentStrong). Guard that rule.
check("contrast: primary button does not use accent for text bg",
  css.includes("background: var(--sp-color-accent-strong)"));

// --- components & states ---
for (const cls of [".btn-primary", ".btn-secondary", ".btn-destructive",
  ".btn-icon", ".badge-ready", ".badge-partial", ".toast", "dialog.dialog",
  ".skeleton", ".empty-state", ".error-state", ".success-state", ".tabs",
  ".breadcrumbs", ".table-wrap", ".switch", ".validation-msg",
  ".quick-actions", ".area-heading"]) {
  check(`component class ${cls}`, css.includes(cls));
}
check("states: focus-visible ring", css.includes(":focus-visible"));
check("states: disabled", css.includes(":disabled"));
check("states: aria-busy loading", css.includes('aria-busy="true"'));
check("states: aria-invalid error", css.includes('aria-invalid="true"'));
check("a11y: reduced-motion media query",
  css.includes("prefers-reduced-motion: reduce"));
check("a11y: safe-area insets", css.includes("safe-area-inset"));
check("a11y: touch target token >= 44px",
  parseFloat(tokens.layout.touchTarget) >= 44);
check("typography: Bengali font stack in tokens",
  tokens.typography.fontSans.includes("Noto Sans Bengali"));
check("typography: line-height >= 1.6 for Bengali marks",
  tokens.typography.lineHeightBody >= 1.6);
check("typography: monospace token", tokens.typography.fontMono.includes("monospace"));

// --- navigation / IA / honest status ---
check("nav: tool search input labelled",
  html.includes('id="toolSearch"') && html.includes('for="toolSearch"'));
check("nav: grouped areas rendered", main.includes("AREA_ORDER") &&
  main.includes("area-heading"));
check("nav: honest partial badges", main.includes("PARTIAL_TOOLS") &&
  main.includes("badge-partial"));
check("nav: breadcrumbs in tool view", html.includes('class="breadcrumbs"') &&
  main.includes("breadcrumbTool"));
check("nav: quick actions wired", html.includes("data-quick") &&
  main.includes("data-quick"));
check("nav: aria-current managed", main.includes("aria-current"));
check("feedback: toast live region", html.includes('id="toast"') &&
  html.includes('aria-live="polite"'));
check("feedback: destructive action confirm dialog",
  html.includes('id="confirmDialog"') && main.includes("showModal"));
check("severity: shape icon + label, not color alone",
  main.includes("SEV_SHAPES") && main.includes("severityBadge"));
check("icons: svg stroke system class", css.includes(".icon") &&
  css.includes("stroke-width: 1.8"));

// --- Phase 38 premium shell ---
check("premium: blood-red accent token", C.accent === "#C8102E" && C.accentHover === "#E31B3D");
check("premium: matte palette tokens", C.background === "#0A0A0B" &&
  C.backgroundSecondary === "#111214" && C.surface === "#18191C" &&
  C.surfaceElevated === "#202226" && C.border === "#2A2B30");
check("premium: muted small-text uses accessible variant",
  ratio(C.textMuted, C.surface) < 4.5 && ratio(C.textMutedAccessible, C.surface) >= 4.5);
check("premium: z-index + easing tokens", tokens.zIndex.dropdown > tokens.zIndex.topbar &&
  String(tokens.motion.easingEmphasized).includes("cubic-bezier"));
for (const cls of [".sidebar", ".topbar", ".bottom-nav", ".dropdown",
  ".metric-list", ".donut-wrap", ".donut-seg", ".pagination",
  ".module-head", ".side-item", ".global-search", ".notif-badge"]) {
  check(`premium component ${cls}`, css.includes(cls));
}
check("premium: sidebar collapse + drawer states",
  css.includes("sidebar-collapsed") && css.includes("drawer-open"));
check("premium: shell ids in html", ["sidebar", "globalSearch", "notifBtn",
  "profileBtn", "orgSelector", "metricStrip", "riskChart"]
  .every((id) => html.includes(`id="${id}"`)));
check("premium: icon sprite symbols", html.includes('id="i-dashboard"') &&
  html.includes('id="i-bell"') && html.includes("<use href="));
check("premium: global search over tools+findings",
  main.includes("globalSearchHits") && main.includes("sessionResults"));
check("premium: notifications from SOC records",
  main.includes("notificationItems") && main.includes("unreadNotifications"));
check("premium: profile from Phase 25 session",
  main.includes("renderProfileMenu") && main.includes("validateSession"));
check("premium: org selector from Phase 35 orgs",
  main.includes("renderOrgSelector") && main.includes("organizationsFor"));
check("premium: chart has accessible summary",
  main.includes("chart-summary") && main.includes('setAttribute("aria-label"'));
check("premium: module header pattern on panels",
  main.includes("renderModuleHeaders") && main.includes("module-purpose"));
check("premium: history pagination component",
  main.includes("historyPage") && css.includes(".pagination"));
check("premium: hidden attribute always wins", css.includes("[hidden] { display: none !important; }"));

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
