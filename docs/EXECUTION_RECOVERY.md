# Execution Recovery & Reliability

- Run state is persisted after every run (steps, statuses, redacted
  outputs, approvals, queue outcomes, audit chain). Workflow inputs
  are memory-only for privacy.
- On load, any run that was queued/running/waiting-approval when the
  app closed is marked `interrupted` with an explicit reason, its
  unfinished steps cancelled, and pending approvals rejected as
  interrupted. It is never reported successful and cannot resume
  after reload because its input was not persisted.
- Within a session, an approval decision resumes the paused run from
  the gated step; completed step outputs are reused.
- Idempotency keys prevent duplicate execution; queue retries apply
  only to workflows whose steps are all idempotent, with bounded
  attempts and a dead-letter list for exhausted items.
- Cancellation is cooperative: checked before steps and inside
  pacing waits; a cancelled run is reported `cancelled`.
- Partial failures are reported as `partial` with the failed step
  IDs; dependency failures skip dependents unless the step sets
  `continueOnError`.
