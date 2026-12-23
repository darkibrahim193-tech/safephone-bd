# Cloud Security Testing (Phase 29)

Synthetic secure/insecure fixtures in `web/test-tools.mjs` cover:
YAML subset parsing (multi-document, flow collections, k8s-style
sequences; anchors/merge keys/tabs explicitly rejected), Dockerfile,
Compose, Kubernetes + RBAC, Terraform, CloudFormation, IAM policies,
generic cloud JSON, Helm values, Ansible, GitHub/GitLab/Jenkins CI,
secret redaction (full values never in output), docker-save tar
manifest/config parsing with digest and layer diff_id verification
and mismatch detection, path-traversal entries, SBOM + imported-intel
correlation (confirmed vs NOT_ASSESSED without intel), malformed and
oversized inputs, store/report/SOC shapes, and zero network calls /
no execution APIs in the module (source-asserted). A headless-Chromium
smoke in `web/test-responsive.mjs` drives the panel end to end.

Run: `cd web && node build.mjs && node test-tools.mjs`
