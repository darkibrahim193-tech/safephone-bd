# Intelligence Data Governance (Phase 31)

- Local-first: records live in browser localStorage on the user's
  device. Nothing is uploaded automatically; there are no network
  calls in the module (asserted by test).
- Data minimization: bounded fields, evidence references capped,
  attributes capped; imported strings pass through the existing
  secret redaction.
- Access control: local roles (administrator/analyst/auditor/
  viewer) enforced in the application layer. Viewer/auditor are
  read-only; export requires analyst+; retention requires
  administrator. This is not server-enforced authorization and is
  not claimed to be.
- Retention: administrator-set window (default 365 days). Only
  resolved/accepted-risk records older than the window are removed;
  open records are never deleted by retention. Removals are counted
  and audit-logged.
- Audit log: imports, correlations, recalculations, weight changes,
  exports, retention, cases and alerts are logged locally (capped).
- Export controls: JSON export is role-gated and redacted by
  default (evidence references replaced); unredacted export is an
  explicit choice and is audit-logged.
- Provenance: every record keeps its source module and provenance
  string through correlation, scoring, prioritization and reports.
