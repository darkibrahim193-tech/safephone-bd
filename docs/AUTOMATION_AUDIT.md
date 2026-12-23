# Automation Audit & Evidence

Every workflow registration, queueing, start, step completion/failure,
approval request/decision, event ingestion, cancellation, dead-letter
and finish appends a hash-chained audit entry:
`{seq, at, actor, action, detail, prevHash, hash}` where
`hash = SHA-256(prevHash + canonical entry)`.

- `verifyAudit()` recomputes the chain; any tampering with a stored
  entry breaks verification at that sequence number.
- Policy decisions (allow/deny with reasons) are logged separately.
- Run records carry workflow ID/version, actor and role, trigger,
  correlation ID, timestamps, per-step attempts/outputs/errors and
  evidence references (for example file SHA-256 from Playbook A).
- Secrets are redacted from audit details, step outputs, events and
  notifications before persistence.
- Reports export as Markdown/JSON from persisted records only,
  including the audit-valid flag and stated limitations.
