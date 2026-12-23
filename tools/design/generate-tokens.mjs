/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

// Phase 38: generate platform design values from design/tokens.json
// (single source of truth). Writes:
//   - a generated CSS-variable block inside web/src/styles.css
//     (between DESIGN-TOKENS markers)
//   - app/src/main/java/com/darkibrahim/safephone/DesignTokens.kt
// Usage: node tools/design/generate-tokens.mjs [--check]
// --check exits 1 if generated output is out of sync (CI/test use).
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const tokens = JSON.parse(readFileSync(join(root, "design", "tokens.json"), "utf8"));
const checkOnly = process.argv.includes("--check");

const kebab = (s) => s.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase());
const cssLines = [];
for (const [group, values] of Object.entries(tokens)) {
  if (group.startsWith("$") || group === "version") continue;
  for (const [name, value] of Object.entries(values)) {
    cssLines.push(`  --sp-${kebab(group)}-${kebab(name)}: ${value};`);
  }
}
// Legacy aliases used across the existing 31 tools (kept working).
const c = tokens.color;
cssLines.push(
  `  --bg: ${c.background};`,
  `  --bg-2: ${c.backgroundSecondary};`,
  `  --surface: ${c.surface};`,
  `  --surface-2: ${c.surfaceElevated};`,
  `  --text: ${c.textPrimary};`,
  `  --muted: ${c.textSecondary};`,
  `  --accent: ${c.accentStrong};`,
  `  --accent-bright: ${c.accent};`,
  `  --accent-hover: ${c.accentHover};`,
  `  --muted-accessible: ${c.textMutedAccessible};`,
  `  --accent-text: ${c.accentText};`,
  `  --border: ${c.border};`,
);
const cssBlock = [
  "/* DESIGN-TOKENS:START — generated from design/tokens.json by",
  "   tools/design/generate-tokens.mjs. Do not edit by hand. */",
  ":root {",
  ...cssLines,
  "}",
  "/* DESIGN-TOKENS:END */",
].join("\n");

const cssPath = join(root, "web", "src", "styles.css");
let css = readFileSync(cssPath, "utf8");
const markerRe = /\/\* DESIGN-TOKENS:START[\s\S]*?DESIGN-TOKENS:END \*\//;
const nextCss = markerRe.test(css)
  ? css.replace(markerRe, cssBlock)
  : cssBlock + "\n" + css;

// Android Compose constants (colors as ARGB, sizes as dp/sp numbers).
const argb = (hex) => "0xFF" + hex.slice(1).toUpperCase();
const pascal = (s) => s[0].toUpperCase() + s.slice(1);
const ktColors = Object.entries(tokens.color)
  .map(([n, v]) => `    val ${pascal(n)} = Color(${argb(v)})`).join("\n");
const dp = (v) => parseFloat(v);
const kt = `/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

package com.darkibrahim.safephone

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * GENERATED from design/tokens.json by tools/design/generate-tokens.mjs.
 * Do not edit by hand — edit the JSON and regenerate (Phase 38).
 * Token version: ${tokens.version}
 */
object DesignTokens {
${ktColors}

    val SpaceXs = ${dp(tokens.spacing.xs)}.dp
    val SpaceSm = ${dp(tokens.spacing.sm)}.dp
    val SpaceMd = ${dp(tokens.spacing.md)}.dp
    val SpaceLg = ${dp(tokens.spacing.lg)}.dp
    val SpaceXl = ${dp(tokens.spacing.xl)}.dp
    val RadiusSm = ${dp(tokens.radius.sm)}.dp
    val RadiusMd = ${dp(tokens.radius.md)}.dp
    val RadiusLg = ${dp(tokens.radius.lg)}.dp
    val TouchTarget = ${dp(tokens.layout.touchTarget)}.dp
    val ControlHeight = ${dp(tokens.layout.controlHeight)}.dp
    val IconSm = ${dp(tokens.icon.sm)}.dp
    val IconMd = ${dp(tokens.icon.md)}.dp
    val IconLg = ${dp(tokens.icon.lg)}.dp
    val TextCaption = ${parseFloat(tokens.typography.sizeCaption) * 16}.sp
    val TextSmall = ${parseFloat(tokens.typography.sizeSmall) * 16}.sp
    val TextBody = ${parseFloat(tokens.typography.sizeBody) * 16}.sp
    val TextLarge = ${parseFloat(tokens.typography.sizeLarge) * 16}.sp
    val TextTitle = ${parseFloat(tokens.typography.sizeTitle) * 16}.sp
    val TextDisplay = ${parseFloat(tokens.typography.sizeDisplay) * 16}.sp
}
`;
const ktPath = join(root, "app", "src", "main", "java", "com",
  "darkibrahim", "safephone", "DesignTokens.kt");
const currentKt = existsSync(ktPath) ? readFileSync(ktPath, "utf8") : "";

if (checkOnly) {
  let ok = true;
  if (nextCss !== css) { console.log("OUT OF SYNC: web/src/styles.css token block"); ok = false; }
  if (currentKt !== kt) { console.log("OUT OF SYNC: DesignTokens.kt"); ok = false; }
  console.log(ok ? "design tokens in sync" : "run: node tools/design/generate-tokens.mjs");
  process.exit(ok ? 0 : 1);
}
writeFileSync(cssPath, nextCss);
writeFileSync(ktPath, kt);
console.log("generated token block in web/src/styles.css and DesignTokens.kt");
