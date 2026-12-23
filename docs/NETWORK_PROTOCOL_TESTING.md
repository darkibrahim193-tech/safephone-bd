# Network Protocol Test Lab (Phase 32)

Passive, import-based inspection: DNS behavior from supplied zone
records (SPF/DMARC/DKIM/CAA/DNSSEC-presence checks, Phase 27), TLS
configuration text and PEM certificate analysis (hostname,
wildcard, chain shape; no trust/CT/revocation claims), HTTP header
behavior from supplied responses, secure-transport configuration,
and network-policy/segmentation configuration text checks.

Active protocol tests require the same explicit authorization and
exact-origin allowlist as the web lab and are limited to one safe
HTTP GET/HEAD. There is no packet interception of other
applications or users, no LAN discovery, no raw TLS handshake
inspection and no DNSSEC validation in the browser; these limits
are documented rather than simulated.
