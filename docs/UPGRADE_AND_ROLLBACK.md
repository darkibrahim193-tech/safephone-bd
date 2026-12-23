# Upgrade and Rollback (Phase 36)

1. Back up and verify: `node server/bin/safephone-server.mjs backup`
   then `verify-backup` the result.
2. Verify the release before trusting it (Phase 34): check the
   signed update manifest and artifact checksums. The server
   exposes `POST /api/admin/update/verify` (platform admin,
   Ed25519 signature + downgrade protection) using
   `SAFEPHONE_UPDATE_PUBLIC_KEY_PEM`. No production update key
   exists yet, so treat updates as operator-verified until the
   developer publishes one.
3. Deploy the new version (manual approval; nothing auto-updates
   production), start it, and check `/health` + `/ready` +
   `node deploy/validate-deployment.mjs`.
4. Rollback: stop, restore the pre-upgrade backup if the schema
   changed, start the previous version, re-check `/ready`.
   Never overwrite production data or credentials during upgrade.
