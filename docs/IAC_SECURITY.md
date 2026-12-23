# Infrastructure as Code Security (Phase 29)

Terraform/OpenTofu: bounded HCL subset — resource blocks and literal
attributes. Variables, expressions, functions and modules are NOT
evaluated; checks cover public storage, 0.0.0.0/0 ingress (sensitive
ports escalated), publicly accessible databases, disabled storage
encryption, IMDSv2, explicitly disabled logging, public cluster
endpoints and privileged workloads.

CloudFormation JSON: S3 public ACL, security-group ingress, RDS
public/encryption, EC2 IMDSv2, password parameters with plaintext
defaults, embedded IAM policies. (CloudFormation YAML is detected by
template marker; full YAML template analysis is limited to the YAML
subset path.)

Helm: values and template indicators only — charts are NOT rendered,
so final manifests may differ. Ansible: download-piped-to-shell,
dangerous shell patterns, disabled certificate validation, password
handling without no_log. Hardcoded secrets are scanned everywhere
with values redacted.

This is structured parsing where practical, not regex-only scanning,
but it is not a complete IaC analyzer (no graph resolution, no
variable interpolation, no module expansion).
