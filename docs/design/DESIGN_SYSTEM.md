# SafePhone BD Design System (Phase 38)

One visual language for Android (Compose/Material 3), Web and PWA:
premium matte black, deep charcoal surfaces, controlled red accents,
neutral gray, clear white/muted text, subtle borders. No neon, no glow,
no hacker clichés, no decorative gradients.

Single source of truth: `design/tokens.json`. Platform values are
generated, never hand-copied:

    node tools/design/generate-tokens.mjs          # regenerate
    node tools/design/generate-tokens.mjs --check  # CI/test gate

Generated outputs: the token block in `web/src/styles.css` and
`app/src/main/java/com/darkibrahim/safephone/DesignTokens.kt`.
Tests: `web/test-design.mjs` (token sync, contrast, components, nav).
Audit evidence: `docs/design/UI_UX_AUDIT.md`; screenshots in the
deliverables `phase38-screenshots/` folder.

Principles: real data only, honest empty states, severity never shown
by color alone, every rendered control works, Bengali and English are
first-class, touch targets at least 44px, reduced motion respected.

## Phase 38 premium refinement (brand DARK IBRAHIM)

Blood-red premium palette via tokens v2.0.0: background #0A0A0B,
secondary #111214, surface #18191C, elevated #202226, accent #C8102E,
accent hover #E31B3D, text #F5F5F5 / #A1A1AA, border #2A2B30.
Red is reserved for primary actions, active navigation, critical
findings and brand emphasis. Enterprise shell: collapsible sidebar
(desktop), drawer + bottom navigation (mobile), topbar with global
search, notifications, profile and organization context. Dashboard is
a command center over real session/history/SOC/intel records only.
