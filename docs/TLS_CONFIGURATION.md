# TLS Configuration (Phase 36)

Recommended: terminate TLS at a reverse proxy and keep the API
on localhost. `deploy/Caddyfile.example` gives automatic
certificates with Caddy:

```bash
# point DNS at your server, edit the domain in the Caddyfile, then
caddy run --config deploy/Caddyfile.example
```

Any proxy works (nginx, Apache, Traefik) if it forwards to
`127.0.0.1:8787`, sets HSTS, and caps request bodies.

Direct TLS in the server itself is also supported:

```bash
SAFEPHONE_TLS_CERT=/etc/safephone-bd/cert.pem \
SAFEPHONE_TLS_KEY=/etc/safephone-bd/key.pem \
node server/bin/safephone-server.mjs serve
```

Device and browser clients must validate certificates normally;
the fleet web client refuses plain http to non-localhost servers.
Integration tests use HTTP on localhost only and say so — TLS
itself was not exercised in the dev VM.
