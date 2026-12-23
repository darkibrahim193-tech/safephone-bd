# SafePhone BD self-hosted server (Phase 36).
# Multi-stage, non-root, zero npm dependencies (Node built-ins only).
# NOTE: this image was NOT built in the development VM (no Docker/
# Podman there); the Dockerfile is statically validated by tests.
# Build on your server: docker build -t safephone-bd:2.0.0 .
FROM node:24-alpine AS build
WORKDIR /app
COPY server ./server
COPY web/src/enterprise.ts ./web/src/enterprise.ts
COPY tools/release/release-lib.mjs ./tools/release/release-lib.mjs
RUN node --check server/bin/safephone-server.mjs \
 && node --check server/src/app.mjs \
 && node --check server/src/store.mjs

FROM node:24-alpine AS runtime
ENV NODE_ENV=production \
    SAFEPHONE_HOST=0.0.0.0 \
    SAFEPHONE_PORT=8787 \
    SAFEPHONE_DB_PATH=/data/safephone.db \
    SAFEPHONE_BACKUP_DIR=/data/backups
RUN addgroup -S -g 10001 safephone \
 && adduser -S -u 10001 -G safephone safephone \
 && mkdir -p /data/backups \
 && chown -R safephone:safephone /data
WORKDIR /app
COPY --from=build --chown=safephone:safephone /app /app
USER safephone
VOLUME ["/data"]
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:8787/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
ENTRYPOINT ["node", "server/bin/safephone-server.mjs", "serve"]
