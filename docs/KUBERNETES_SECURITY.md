# Kubernetes Security (Phase 29)

Static audit of supplied manifests (multi-document YAML subset):
workload pod specs (privileged, runAsRoot/runAsNonRoot,
allowPrivilegeEscalation, hostNetwork/hostPID/hostIPC, hostPath
volumes, dangerous capabilities, resource limits, readOnlyRootFilesystem,
seccomp profile, automountServiceAccountToken, plaintext env secrets,
unpinned images), Services (LoadBalancer/NodePort), Ingress TLS,
NetworkPolicy presence per namespace in the supplied files, Secret
stringData, and RBAC (wildcards, cluster-admin bindings, Secrets
access, escalate/bind/impersonate verbs, pods/exec, wildcard
non-resource URLs, anonymous/masters group bindings).

Absence of a NetworkPolicy or RBAC object in supplied files is
reported as POTENTIAL/NOT_ASSESSED — it may exist in the cluster.
No live cluster is contacted and nothing is modified.
