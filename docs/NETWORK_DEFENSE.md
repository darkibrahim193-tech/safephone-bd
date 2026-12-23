# Network Defense (Phase 27)

Web/PWA 21st tool (`web/src/network.ts`), version 2.0.0, local only.
All analysis is offline, from data the user supplies: manual/imported
authorized asset inventory (JSON/CSV, capped, malformed rows counted),
DNS record sets, PEM certificates, router/Wi-Fi/firewall/TLS config
text, and resolver configuration. Findings use the unified result
schema (`NET-DNS-*`, `NET-TLS-*`, `NET-CFG-*`) with CONFIRMED vs
POTENTIAL verification labels and can be shaped into Phase 24 SOC
events. Asset risk scores derive only from linked real findings,
exposure and declared services. Segmentation output is
recommendation-only.

Not implemented, by platform limit and by design: LAN device
discovery, MAC/hostname enumeration, packet capture, raw TLS
handshake inspection, active scanning/probing, VPN. A browser cannot
do the first four; SafePhone BD does not fake them. Active checks
remain only the pre-existing user-tapped live DNS/TLS/HTTP flows and
the Phase 17 allowlisted API tests. No new Android permissions.
Android network workspace remains roadmap (phone test pending).
