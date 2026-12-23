# Component Library

Web components live in `web/src/styles.css` (Phase 38 section) and are
applied across all 31 tools; legacy classes (button.primary/.ghost,
.tool-card, .finding) are aligned to the same tokens — one system, no
duplicates.

- Actions: .btn, .btn-primary, .btn-secondary, .btn-destructive,
  .btn-icon. States: hover, focus-visible, active/aria-pressed,
  disabled, aria-busy (loading).
- Data: .card, .tool-card, .table-wrap + table, .badge
  (ready/partial/planned), .sev severity badges (shape icon + label),
  .details-list, .finding (data-severity border).
- Forms: text/search/password/date/number/url inputs, select, textarea,
  checkbox/radio (accent-color), .switch, .field, .validation-msg,
  [aria-invalid] error state.
- Feedback: .toast (live region, used on language change), dialog.dialog
  confirmation (used before deleting all local data), progress,
  .skeleton, .empty-state, .error-state, .success-state.
- Navigation: .mainnav (aria-current), .breadcrumbs, .tabs,
  .quick-actions, grouped tool areas with .area-heading, tool search.

Android: BrandCard, PrimaryAction, SecondaryAction, ScoreRing,
SeverityChip, StateMessage in Design.kt, themed from DesignTokens.
No dead controls: every component above is wired to a real action or
state in the shipped UI.

## Premium additions

Sidebar item (active/collapsed tooltip), topbar, global search
combobox with listbox results, dropdown menu (notifications/profile),
mobile drawer with scrim, bottom navigation, metric card, severity
bar chart with text summary, module header (purpose + honest status),
pagination. Every component is wired to real data or a real action;
there are no decorative controls.
