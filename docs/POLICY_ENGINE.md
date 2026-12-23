# Policy Engine & Approval Gateway

- Roles are the Phase 25 local identity profiles (administrator,
  analyst, investigator, developer, auditor, readonly), enforced in
  the application layer on every action. This is not server-enforced
  authorization; there is no backend.
- Each action declares a Phase 25 identity permission and, where the
  identity action set is too coarse, an explicit allowed-roles list.
  Denied steps fail with `permission-denied` and are recorded in the
  policy decision log (allow/deny with reason).
- Approval gates (`approval.gate` step or `requiresApproval`) pause
  the run in `waiting-approval`. Only the step's approver roles
  (default: administrator) may decide; unauthorized decisions are
  denied and logged. Rejection fails the run honestly.
- Default behavior is read-only: the only state-changing actions
  write local records (risk register, SOC, event bus, in-app
  notifications, incident records). Nothing external is modified,
  deleted, or notified.
- Workflow registration requires a builder role (administrator,
  developer, analyst, investigator); built-in playbooks are
  immutable.
