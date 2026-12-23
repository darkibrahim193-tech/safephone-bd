# Infrastructure Security Checklist (Phase 36)

- [ ] API bound to localhost; only the TLS reverse proxy is public
- [ ] Firewall: SSH from admin IPs only, 80/443 public, 8787 never public
- [ ] SSH key-only auth, no password login, fail2ban or equivalent
- [ ] `.env` / secrets file mode 600, never committed, bootstrap
      token removed/rotated after first admin creation
- [ ] Backup encryption key set and stored separately from backups
- [ ] Container: non-root, read-only rootfs, cap_drop ALL,
      no-new-privileges (compose defaults) or systemd hardening unit
- [ ] Database file and backups readable only by the service user
- [ ] TLS certificates auto-renewed; HSTS at the proxy
- [ ] OS and Node.js security updates applied on a schedule
- [ ] Backups copied off-server; restore tested monthly
- [ ] Audit log reviewed (`GET /api/orgs/{id}/audit`,
      chain check `GET /api/admin/audit/verify`)
- [ ] Enrollment tokens short-lived, delivered out-of-band, revoked when unused
- [ ] Device revocation tested; member suspension revokes sessions
- [ ] Logs contain no passwords/tokens (server redacts by design;
      still protect log files)
- [ ] Network segmentation: DB/backups not reachable from other
      tenants or the public internet
