# Cloud Security (Phase 29)

Offline static analysis of supplied cloud configuration only. No cloud
credentials are requested or stored, no live account is contacted, and
no resource is ever changed. Data absent from the supplied export is
labelled NOT_ASSESSED, never treated as a failed check.

Supported inputs: generic cloud configuration JSON exports
(AWS/Azure/GCP-shaped), IAM policy JSON, CloudFormation JSON,
Terraform/OpenTofu (HCL subset), Kubernetes YAML, Helm values,
Ansible, Dockerfile, Docker Compose, GitHub Actions / GitLab CI /
Jenkinsfile, CycloneDX/SPDX SBOMs and `docker save` image archives.

Findings use CLD-* rule IDs with evidence (secrets redacted),
remediation and framework mapping (CIS Benchmarks, NIST SP 800-190,
OWASP Kubernetes Top 10, MITRE ATT&CK Cloud). Mapping is orientation
only — it is not certification or compliance validation.

Not implemented: live cloud API integrations (by design — they would
need credentials and an explicit authorization decision), Azure/GCP
native policy languages beyond generic JSON indicators, drift
detection against deployed state.

## Phase 56 — Advanced Configuration & Infrastructure Security

Extension of the Phase 29 engine, not a rebuild: the 85 CLD-*
rules are preserved untouched and 111 INFRA-* gap rules are added
(DKR 20, K8S 18, IAC 48, CICD 17, IAM 8, IMG 3; 196 total in the
Cloud workspace, plus the Phase 19 CICD-001…008 GitHub Actions
rules reused on that path). Database-specific compose/Kubernetes
findings stay with Phase 54 DBCFG rules.

Parser upgrades: YAML anchors/aliases/merge keys/tags with a
bounded alias-expansion cap (anti billion-laughs) and duplicate
key reporting; HCL expression subset evaluation (variable
defaults + supplied tfvars, locals, interpolation, literal
conditionals, jsonencode/tostring/format — unknown expressions
are NOT_ASSESSED, never guessed); CloudFormation YAML with
intrinsic functions (!Ref/!Sub/!GetAtt) as opaque references;
Helm values + template literal indicators (charts are not
rendered); Bicep resource/property subset; AWS CDK/Pulumi
construct-pattern checks in program text (programs are never
executed, no full AST claim); .dockerignore, tfvars, OCI image
manifest metadata and SBOM provenance/signature-metadata
presence (signatures are not cryptographically verified).

Reports: JSON, SARIF 2.1.0, CSV, HTML and PDF from the existing
Cloud workspace, with severity filtering and BN+EN remediation.
Static local analysis only: nothing is executed, deployed,
pulled or connected to; absent data stays NOT_ASSESSED/POTENTIAL.

Still not implemented: full YAML 1.2, full HCL/Terraform
evaluation (modules, remote state, live drift), Helm rendering,
full Bicep compiler semantics, CDK/Pulumi program execution or
full AST, live cloud/cluster inspection, OCI signature
cryptographic verification, Azure/GCP native policy languages
beyond the implemented static JSON shapes.
