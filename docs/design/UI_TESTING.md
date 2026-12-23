# UI Testing Guide

Automated:
- node web/build.mjs
- node web/test-design.mjs — token sync, contrast table, components,
  nav/search/badges/dialog/toast, reduced motion, touch token.
- node web/test-a11y-pwa.mjs — labels, roles, focus, manifest, SW.
- node web/test-responsive.mjs — overflow at 360/390/768/1024/1440,
  in-page tool smoke, service worker.
- Full regression: test-tools, test-analyzers, test-wasm, server,
  CLI/LSP, release, plugin CLI, Python SDK (see PHASE38-REPORT).

Visual: headless Chromium screenshots at 390x844 (phone, BN + EN),
1440x900 (desktop), findings view, landscape — saved to deliverables
phase38-screenshots/ and inspected by eye for clipping/overflow/
contrast before reporting. Android screenshots require a device or
emulator; none was available, so Android visual QA is pending the
phone test — never claim it from a successful build alone.

## Premium verification

`web/test-premium.mjs` (34 checks): all widths 320/360/375/390/412/
430/768/1024/1280/1440/1920 for overflow, 31 tool cards, shell mode
(sidebar vs bottom nav), sub-44px targets; desktop collapse/search/
menus/Escape; chart rendered from a real URL-checker run (fixture
input, not shipped data); mobile drawer and bottom-nav navigation.
Screenshot QA: deliverables `phase38-premium-screenshots/` (before/
after, phone BN/EN, 320px, desktop, collapsed).
