# Container Security (Phase 29)

Dockerfile analysis (stages, base image pinning by tag/digest, USER,
secrets in ENV/ARG, download-piped-to-shell, remote ADD, chmod 777,
sudo, sensitive EXPOSE ports, HEALTHCHECK), Docker Compose analysis
(privileged, host namespaces, dangerous capabilities, docker.sock and
sensitive host mounts, plaintext env secrets, unpinned images,
sensitive ports on all interfaces, devices, unconfined profiles) and
`docker save` image archive analysis (manifest/config/layer
inventory, config digest and layer diff_id verification, config User,
ExposedPorts, Env secrets, history secret indicators, path-traversal
entries). Images and containers are NEVER executed or launched;
archives are read as data with size/entry limits.

Not implemented: OCI image layout directories, registry API access,
runtime container inspection, image signature (cosign/Notation)
verification.
