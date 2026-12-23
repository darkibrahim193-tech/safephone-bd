# Web / PWA Release Guide

Production build: `node web/build.mjs` (zero dependencies,
deterministic output, service-worker cache name stamped with a
content hash so stale shells are invalidated). PWA manifest and
service worker are validated in tests; offline shell is verified
headlessly. Asset integrity hashes ship in the release manifest.

GitHub Pages deployment is prepared in
`.github/workflows/pages.yml` but NOT deployed: manual dispatch
plus protected-environment approval by the developer, after his
separate explicit hosting decision. Pages is a hosting location,
never a signing authority. Rollback: redeploy the previous
known-good `web/dist` artifact; the content-hashed cache name
forces clients onto the rolled-back shell.
