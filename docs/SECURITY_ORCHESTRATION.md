# Security Orchestration (Phase 30)

Developer: DARK IBRAHIM. Version 2.0.0, local only.

`web/src/automation.ts` is a deterministic, local-first orchestration
core that coordinates the existing offline engines (malware, network,
threat intelligence, supply chain/SBOM, cloud, API, source analysis,
risk register, SOC, identity policy, plugins). It is the web/PWA
24th tool (Security Automation Center).

Safety model:

- Built-in actions are read-only analysis or local record-keeping
  (SOC/risk/event/notification records inside this app). No built-in
  action contacts a remote target, modifies external resources,
  deletes data, or sends anything anywhere.
- Approval gates are policy records: a workflow pauses until an
  authorized role records a decision. They never perform an external
  action themselves.
- Notifications are in-app records only; "delivery" means the record
  exists in this app.
- Workflow inputs (which may contain file contents) are memory-only
  and never persisted. Persisted runs carry redacted step outputs.
- A failed workflow is never marked successful: run status is
  completed / partial / failed / cancelled / waiting-approval /
  interrupted, derived from real step outcomes.
- Dashboard numbers derive only from persisted records.

See WORKFLOW_ENGINE.md, SECURITY_EVENT_BUS.md,
PLAYBOOK_DEVELOPMENT.md, POLICY_ENGINE.md, AUTOMATION_API.md,
EXECUTION_RECOVERY.md and AUTOMATION_AUDIT.md.
