# Self-Hosted Installation (Phase 36)

SafePhone BD 2.0.0 can run a real self-hosted backend
(`server/`, Node.js built-ins only, SQLite storage). Nothing is
hosted for you; there is no SafePhone cloud.

## Deployment profiles — honest status

| Profile | Status |
|---|---|
| A — Local (offline app/PWA, no server) | Supported, tested |
| B — Single server (this guide) | Implemented and integration-tested locally on localhost; not deployed anywhere by us |
| C — Enterprise (multi-tenant backend) | Partial: server-side multi-tenancy, RBAC, fleet, policies and jobs are tested on one node; no distributed worker fleet or monitoring stack |
| D — Distributed multi-node | Not supported. Design notes only; SQLite single-writer is the limit |

## Quick start (Docker)

```bash
cp .env.example .env
# edit .env: set SAFEPHONE_BOOTSTRAP_TOKEN (openssl rand -hex 32)
docker compose up -d --build
curl http://127.0.0.1:8787/health
```

Create the first platform admin (one-time, token from `.env`):

```bash
curl -X POST http://127.0.0.1:8787/api/bootstrap \
  -H 'content-type: application/json' \
  -d '{"token":"<bootstrap token>","username":"admin","password":"<10+ chars>"}'
```

Then remove/rotate `SAFEPHONE_BOOTSTRAP_TOKEN` and put a TLS
reverse proxy in front (see TLS_CONFIGURATION.md). The API port
is bound to localhost in compose on purpose.

## Quick start (no Docker)

Requires Node.js >= 22.5 (tested on Node 24; `node:sqlite`).

```bash
SAFEPHONE_BOOTSTRAP_TOKEN=$(openssl rand -hex 32) \
SAFEPHONE_DB_PATH=./data/safephone.db \
SAFEPHONE_BACKUP_DIR=./data/backups \
node server/bin/safephone-server.mjs serve
```

Validate a deployment (static checks + optional live probe):

```bash
node deploy/validate-deployment.mjs
SAFEPHONE_URL=http://127.0.0.1:8787 node deploy/validate-deployment.mjs
```

## Resource needs (measured locally)

Idle server RSS was ~115 MiB in the integration test on the
development VM (Node runtime included). 1 vCPU / 512 MiB RAM /
a few GB of disk is a sensible small-server floor; the compose
file caps the container at 1 CPU / 512 MiB.
