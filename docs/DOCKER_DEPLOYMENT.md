# Docker Deployment (Phase 36)

Files: `Dockerfile`, `docker-compose.yml`, `.env.example`.

- Multi-stage build, `node:24-alpine`, zero npm dependencies.
- Runs as non-root `10001:10001`, read-only root filesystem,
  `cap_drop: ALL`, `no-new-privileges`, tmpfs `/tmp`.
- Persistent volume `safephone-data` mounted at `/data`
  (SQLite DB + backups). The database is never published on a
  network port; the API binds `127.0.0.1:8787` on the host.
- Healthcheck hits `/health`.
- Optional separate worker: `docker compose --profile worker up -d`
  (same image, job loop only; the main server also runs an
  in-process worker unless `SAFEPHONE_WORKER=off`).

```bash
cp .env.example .env   # fill in real secrets, never commit .env
docker compose up -d --build
docker compose logs -f safephone
docker compose exec safephone node server/bin/safephone-server.mjs backup
```

Podman: the same Dockerfile/compose work with `podman build` and
`podman compose` in principle; this was not tested in the
development environment (no Docker/Podman there — the files are
statically validated by `server/test-server.mjs` and
`deploy/validate-deployment.mjs`). Report issues with your
Podman version if you hit any.

Container image scanning: run your own scanner (e.g. Trivy) on
the built image before production use; no scan result is claimed
here because the image was not built in the dev VM.
