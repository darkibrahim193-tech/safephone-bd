# Security Event Bus

Standardized local events: `{id, type, source, assetId, severity,
timestamp, evidenceRef, correlationId, context, status, fingerprint,
occurrences}`.

- Ingestion validates type/severity, redacts text fields, caps
  context size, and deduplicates by fingerprint (type + source +
  asset + evidence reference + severity), counting occurrences.
- Workflow steps emit events (`event.emit`); every finished run emits
  a real `workflow.<status>` event with the run correlation ID, so
  workflows can chain. No events are fabricated.
- Events are capped (5,000) and persisted locally with the automation
  store. The shape is compatible with the Phase 24 SOC event model;
  `soc.emit` ingests findings into the SOC store directly.
- Event-triggered workflows enqueue when a new (non-duplicate) event
  of the configured type is ingested, while the app is open.
