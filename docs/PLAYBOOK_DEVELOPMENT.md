# Playbook Development

Built-in playbooks (all steps execute real engines):

- A `playbook-suspicious-file`: file.hash -> malware.analyze +
  intel.hash-lookup -> conditional event.emit -> report.generate.
  The file is never executed; unknown hash is never "clean".
- B `playbook-network-assessment`: network.target-check
  (SSRF safety + authorized asset/allowlist record) gates offline
  DNS/TLS configuration analysis. No target is contacted.
- C `playbook-dependency-risk`: dependency.assess (manifest
  inventory, SBOM summary, imported-intel matching) -> conditional
  event -> report.
- D `playbook-cloud-audit`: cloud.audit -> report.
- E `playbook-incident-investigation`: soc.incident-create ->
  event.emit -> notify.inapp -> report.

Custom playbooks: use the step builder in the Security Automation
Center, or import workflow JSON (see WORKFLOW_ENGINE.md). Every
action declares its input/output schema, permission requirement,
read-only flag and idempotency in `ACTION_CATALOG` (23 actions).
Plugin actions run only through the Phase 20 sandbox contract
supplied by the host, with declared-permission and signature checks;
without a host executor they fail closed.
