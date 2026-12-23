# Network Privacy

No packet capture, no covert monitoring, no LAN discovery, no
automatic upload of network data, no new permissions. The network
module performs no network calls at all (test-asserted); analysis
runs on supplied data in the browser. Evidence is redacted (passwords,
passphrases, PSKs and community strings never appear in findings,
reports or SOC events). Assessment targets require an unexpired
authorization record and must pass SSRF guards: localhost/internal
names, private/loopback/link-local/reserved/multicast addresses,
cloud metadata endpoints (169.254.169.254, 100.100.100.200,
fd00:ec2::254), encoded-IP forms, embedded credentials and
non-http(s) schemes are blocked by default; redirect chains are
validated hop by hop against the guard and allowlist. A public name
can still resolve privately (DNS rebinding) — that check belongs to
connection time in the platform and is stated, not faked.
