# High Availability (Phase 37) — honest status

**Multi-node high availability is NOT supported.** The server is a
single Node process with a single SQLite database. Running multiple
containers against one SQLite file is not HA and is not claimed.

What is real:
- Health (`/health`) and readiness (`/ready`, real store check).
- Restart policies: compose `restart: unless-stopped` + healthcheck,
  systemd `Restart=on-failure`.
- Worker heartbeat, stale-job recovery with bounded exponential
  backoff, retry limits (no infinite loops).
- Circuit breaker around offsite-copy dependency calls.
- Graceful shutdown: SIGTERM/SIGINT drains, WAL checkpoint, close.
- Controlled recovery: restore latest verified backup into a new
  instance (drill-tested, measured), then repoint the reverse
  proxy. This is recovery, not failover clustering.
- Graceful degradation: local tools and offline queue keep working
  without the server; expired policies fall back to safe defaults.

What would be required for real HA (future, not implemented):
replicated database (e.g. PostgreSQL with streaming replication),
multiple stateless API instances behind a load balancer, shared
object storage, distributed job queue with fencing, and tested
failover. Kubernetes is deliberately not introduced.
