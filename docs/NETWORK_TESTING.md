# Network Testing

Web tool tests (`web/test-tools.mjs`, Phase 27 section) cover: SSRF
guards (metadata/private/loopback/link-local/encoded-IP/credentials/
schemes), redirect-chain validation, wildcard hostname rules, asset
import (JSON/CSV, malformed counting, size caps), asset risk,
segmentation, authorization expiry and metadata-block precedence,
DNS parsing and rules, DNSSEC presence labelling, resolver config,
TLS analysis on real OpenSSL-generated fixtures (wildcard, leaf,
leaf+CA chain, RSA-1024/2048) including hostname mismatch, expiry via
injected clock, missing intermediate and private-key refusal, TLS
config rules, network config audit with line references and secret
redaction, Zero Trust policy simulation decisions, SOC event shape,
report limitations, and a source check that the module makes no
network calls. Responsive/headless-Chromium smoke adds the asset,
DNS and SSRF-block flows in the real UI.
