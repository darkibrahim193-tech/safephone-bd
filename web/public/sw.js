/*
 * Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
 * Project: SafePhone BD.
 * License: Proprietary - See LICENSE.
 * Unauthorized redistribution and commercial use are prohibited.
 */

/* SafePhone BD service worker — offline cache for the static web app.
   Only same-origin static assets are cached; checked links are never
   sent anywhere, so there is nothing user-specific to store. */
const CACHE = "safephone-bd-v12"; // SafePhone BD 2.0.0
const ASSETS = [
  ".",
  "index.html",
  "styles.css",
  "main.js",
  "engine.js",
  "worker.js",
  "i18n.js",
  "i18n-ui.js",
  "tools.js",
  "cert.js",
  "password.js",
  "priority.js",
  "java.js",
  "kotlin.js",
  "jsts.js",
  "python.js",
  "php.js",
  "go.js",
  "cxx.js",
  "rust.js",
  "csharp.js",
  "swift.js",
  "source.js",
  "intel.js",
  "sbom.js",
  "api.js",
  "forensics.js",
  "supply.js",
  "plugins.js",
  "risk.js",
  "research.js",
  "soc.js",
  "identity.js",
  "crypto.js",
  "network.js",
  "malware.js",
  "cloud.js",
  "automation.js",
  "secintel.js",
  "zip.js",
  "lab.js",
  "devws.js",
  "release.js",
  "enterprise.js",
  "fleet.js",
  "dr.js",
  "toolcenter.js",
  "types.js",
  "bash.js",
  "dart.js",
  "infra.js",
  "ruby.js",
  "sql.js",
  "universal.js",
  "universal-report.js",
  "offline.js",
  "ownership.js",
  "safephone_engine.wasm",
  "manifest.webmanifest",
  "icons/icon-192.png",
  "icons/icon-512.png",
  "icons/icon-maskable-512.png",
  "icons/apple-touch-icon.png",
  "icons/favicon-32.png",
  "icons/favicon-16.png",
  "icons/favicon.ico",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(ASSETS))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== "GET" || url.origin !== self.location.origin) {
    return;
  }
  // Runtime policy: only same-origin GET static assets are served
  // from cache. Cross-origin requests (DoH, intel sync, active
  // tests) and non-GET requests always go to the network and are
  // never cached, so no auth secret, sensitive API response or
  // intelligence payload can be replayed as current data.
  event.respondWith(
    caches.match(event.request).then((cached) => {
      if (cached) return cached;
      return fetch(event.request).catch(() => {
        // Offline navigation fallback: the cached app shell.
        if (event.request.mode === "navigate") {
          return caches.match("index.html");
        }
        return new Response("Offline: resource not cached", {
          status: 503, headers: { "content-type": "text/plain" },
        });
      });
    }),
  );
});
