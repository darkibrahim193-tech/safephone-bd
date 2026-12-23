# Design Tokens

`design/tokens.json` (version 1.0.0) defines color, typography,
spacing, radius, border widths, elevation, opacity, icon sizes, motion
durations, breakpoints, layout dimensions and component states.

Web consumes `--sp-*` CSS variables (plus legacy aliases `--bg`,
`--surface`, `--surface-2`, `--text`, `--muted`, `--accent`,
`--accent-text`, `--border` so existing tools keep working).
Android consumes generated `DesignTokens.kt` constants; `Design.kt`
Brand/Space values reference them.

Contrast adjustments vs the raw spec palette (documented, minimal):
- accentText #EF5350 added for red text/links (spec accent #E53935 on
  background is 4.68:1, on surface 4.35:1 — fails AA for normal text
  on surface).
- Primary-button background is accentStrong #B71C1C, not accent.
All 25 shipped text pairs are computed in `web/test-design.mjs` and
pass WCAG AA (>= 4.5:1); see PHASE38-REPORT.md for the table.
Legacy scattered hex values in styles.css: 0 outside the token block
(test-enforced). Android: 15 literal Color(0x..) remain (light theme
and risk-on-dark shades in Design.kt/AppIcon.kt/MainActivity.kt).

## Premium palette (tokens v2.0.0)

`textMuted` #71717A measures 3.64:1 on surface — large text and
decorative use only. Small muted text uses `textMutedAccessible`
#8E8E96 (5.41:1 on surface, 4.90:1 on elevated). White on accent
#C8102E is 5.88:1; white on accentHover #E31B3D is 4.68:1 — both AA
for button text. `accentText` #F2607A is the red for text on dark
(5.63:1 on surface). New token groups: zIndex, motion
easingEmphasized/slow, layout sidebar/topbar/bottom-nav dimensions,
extra breakpoints (360/430/1280/1920). All pairs are computed in
`web/test-design.mjs` (31 contrast checks).
