# SafePhone BD Design System (Phase 60)

A serious cybersecurity platform identity: matte black and deep
charcoal foundations, one restrained blood-red accent, professional
neutral text, flat surfaces with subtle borders, precise spacing,
consistent inline-SVG iconography, controlled motion. Dark theme
only — no half-implemented light theme.

Explicitly avoided: excessive red glow, neon, cartoon hacker imagery,
skull graphics, oversized silhouettes, generic AI-dashboard
gradients, glassmorphism, decorative stock imagery. The Phase 39
neon hero photograph and gradient metric cards were removed in
Phase 60; the dashboard opens with a flat overview band (what the
product does, the scan workflow, real counts 31 tools / 16
analyzers / 196 infrastructure rules) and a flat metric strip.

## Tokens

Two token layers exist and must not gain scattered hex values
outside them (enforced by `web/test-design.mjs`):

1. Generated `--sp-*` tokens from `design/tokens.json`
   (`DESIGN-TOKENS:START/END` block in `web/src/styles.css`), shared
   with the Android `DesignTokens` theme.
2. Phase 60 `--p60-*` tokens (`P60-TOKENS:START/END` in the Phase 60
   layer at the end of `styles.css`):

| Token | Value | Use |
|---|---|---|
| `--p60-bg` | `#0b0c0d` | page background |
| `--p60-bg2` | `#101112` | sidebar / inset background |
| `--p60-surface` | `#151617` | panel surface |
| `--p60-surface2` | `#1b1c1e` | raised / hover surface |
| `--p60-border` | `#26282a` | hairline borders |
| `--p60-border-strong` | `#33363a` | emphasized borders |
| `--p60-text` | `#eceeed` | primary text |
| `--p60-muted` | `#a7abae` | secondary text |
| `--p60-faint` | `#8b9094` | captions/labels (AA on surface) |
| `--p60-accent` | `#b30d28` | blood-red accent / primary buttons |
| `--p60-accent-hover` | `#c8102e` | accent hover |
| `--p60-accent-text` | `#ff7a8f` | accent-colored text on dark |
| `--p60-ok` / `--p60-warn` / `--p60-info` | `#7fb98a` / `#d9a94a` / `#93a7ba` | status only |
| `--p60-radius` / `--p60-radius-sm` | `8px` / `6px` | corners (no giant rounding) |
| `--p60-font` | system-ui, Segoe UI, Roboto, Noto Sans Bengali, Hind Siliguri | offline-safe, Bengali rendering |
| `--p60-mono` | ui-monospace, Cascadia Mono, Consolas, Noto Sans Mono | evidence, IDs, code |

Contrast (computed, asserted in `web/test-phase60.mjs`): text on bg
≥ 7:1; muted, faint, accent-text, warn, ok on surface ≥ 4.5:1;
white on accent button ≥ 4.5:1.

## Layout

- **Desktop (≥1024px):** fixed sidebar with grouped navigation —
  Dashboard, Tools (31), then Workspace: Universal Scanner, Language
  Analyzers (16), Infrastructure (196), Threat Intelligence,
  Findings & Priority, Reports, Scan History, System Status — plus
  Settings and Local Account, organization context and version.
  Compact sticky top bar: context title, global search (Ctrl K),
  Local Mode indicator, notifications, profile, language toggle.
  Content max-width 1280px. Tables and structured lists are
  preferred over card walls; charts appear only with real session
  data, otherwise honest empty states.
- **Mobile (<1024px, tested at 360px class):** dedicated
  composition, not a shrunk desktop — compact header, single-column
  overview and metrics (2×2), stacked panels, analyzer table becomes
  list rows, findings are full-width list items, bottom navigation
  (Dashboard / Tools / Reports / Scan / More) with ≥56px targets;
  "More" opens the sidebar drawer. No horizontal overflow.
- **Scanner journey:** select files/ZIP or paste code → detected
  project type → supported analyzers → mode options → start →
  genuine progress (files/analyzers completed, never a fabricated
  percentage) → analyzer status list → findings with search,
  severity filter and sorting → evidence (secrets redacted) →
  remediation → export JSON/SARIF/CSV/HTML/PDF.
- **Findings:** severity badge (shape + label, not color alone),
  validation chip distinguishing CONFIRMED / POTENTIAL /
  OBSERVATION with confidence, rule ID, file:line:column, analyzer,
  category, CWE/OWASP, affected resource, advisory ID when present,
  evidence in mono inset, description, remediation, references,
  duplicate-merge explanation. Uncertainty is never presented as
  confirmed exploitation.

## Components

Buttons (primary blood-red, ghost bordered, icon buttons ≥44px),
inputs/selects/textareas (inset charcoal, hairline border), nav
items (44px, 2px accent inset when current), tables (hairline row
borders, uppercase micro-headers, tabular numerals), dialogs,
toasts, dropdown menus, status pills/badges (outlined, not filled
neon), severity/validation chips, empty/loading/error states with
real actions, focus-visible 2px accent-text outline, skip link,
aria labels on icon controls, `prefers-reduced-motion` support.
All visible text is Bengali/English via `web/src/i18n-ui.ts`
(parity-tested); no placeholder strings.

## Android

The Android app shares the matte-black/blood-red identity through
`DesignTokens`. Phase 60 did **not** rewrite Compose UI code: the
build environment has no Java/Gradle/Android SDK, so Android visual
changes could not be compile- or device-verified. The tokens above
are the reference for the Android theme; device visual QA on a
Redmi 14C-class phone remains pending and is not claimed.

## App Icon — S-Monogram

Official icon: original geometric angular S (diagonal spine), silver
`#ECEEED` body with one blood-red `#B30D28` terminal segment separated by
a diagonal cut, on matte black `#0B0C0D`. No shield, skull, face, photo,
neon or text. Master source: `assets/branding/safephone-icon-master.svg`;
every platform asset (Android adaptive + monochrome + legacy mipmaps,
PWA any/maskable, apple-touch, favicon PNG/ICO, Play 512) is generated
from the single geometry in `assets/branding/generate_icons.py` — edit
there and regenerate, never hand-edit generated paths. Adaptive
foreground glyph height is 56dp on the 108dp canvas (inside the 72dp
visible mask area, clear of the 66dp safe-zone circle at every glyph
corner); maskable glyph fits the 80% safe circle; favicon uses a
bolder, larger variant of the same geometry for 16px legibility.
In-app brand mark (`.brand-mark`) uses the same paths inline.

## Developer Center

The Developer Credit & Digital Identity Center (`#view-developer`)
uses the `--p60-*` tokens: profile band with S-monogram mark,
`.dev-grid` official-link cards (3/2/1 columns desktop/tablet/
mobile), `.dev-resources` verified-resource rows. Cards are real
anchors with hover lift, blood-red focus-visible outline, pressed
state and reduced-motion support. All strings are BN+EN in
`web/src/i18n-ui.ts` (`dev*` keys); the seven official URLs are
locked by `web/test-developer-center.mjs`.
