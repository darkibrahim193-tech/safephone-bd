# Web / PWA UI Architecture

Zero-dependency static app (GitHub Pages compatible, no backend needed
for rendering, CSP self-only). styles.css = generated token block +
legacy component styles aligned to tokens + Phase 38 component layer.
main.ts renders grouped tool areas with search, breadcrumbs, quick
actions, severity badges with shape icons, toast and confirm dialog.

Offline: service worker with content-hashed cache name; the offline
single-file preview embeds CSS/JS/WASM and was headless-verified.
Performance: no UI libraries, no decorative assets; dist and preview
sizes are measured in PHASE38-REPORT.md. Loading/error/empty states:
aria-busy on running tools, .note/.empty-state honest messages,
error-state styling, update note when a new SW version waits.

## Premium shell + command center

The dashboard leads with a metric strip (session checks, findings,
critical+high, recorded checks), a severity risk-distribution chart
(bars + legend badges + plain-text summary, `role=img` label), recent
scan activity from stored history, recent SOC events and system
health (local-first note, ready/partial tool counts, intel dataset
state). Empty states are explicit; no number is invented. Module
summary cards form a two-column grid on wide screens; the command
center, tools, history and platform cards span full width.
