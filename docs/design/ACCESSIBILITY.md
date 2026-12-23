# Accessibility Guidelines (WCAG 2.2 AA target)

Implemented and tested:
- Contrast: all 25 shipped text pairs computed >= 4.5:1
  (web/test-design.mjs prints each ratio).
- Keyboard: skip link, visible :focus-visible ring (2px accentText),
  all controls are native buttons/inputs/selects.
- Screen readers: aria-label on nav/search/tool-open buttons,
  aria-current on nav/breadcrumb, aria-live polite regions for async
  results and toast, severity badges carry text labels + shape icons
  (never color alone), images have alt text, one h1.
- Touch: >= 44px targets (measured in audit), footer link fixed.
- Motion: prefers-reduced-motion disables animation/transitions and
  smooth scrolling; skeleton shimmer stops.
- Forms: every control labelled (test-a11y-pwa enforces), validation
  messages + aria-invalid styling, destructive actions confirm first.
- Text scaling: rem-based type, no fixed-height text containers.

Not claimed: full WCAG audit, screen-reader walkthrough on a real
device, Android TalkBack verification — pending phone test.

## Premium shell accessibility

Exactly one h1 (sidebar brand), every button has an accessible name
(static label + localized aria-label at runtime), search is a
combobox/listbox, menus expose aria-expanded and close on Escape or
outside click, chart carries a text summary and aria-label, severity
is shape + label + color, focus-visible ring and reduced-motion
rules from Phase 38 remain, bottom-nav/sidebar targets are >=44px
(measured in test-premium at every width).
