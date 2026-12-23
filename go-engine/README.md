# SafePhone BD — Go network engine (Phase 06.5)

Go module providing network-artifact analysis for SafePhone BD:

- **Live check** (user-triggered only): DNS (A/AAAA/MX/TXT, SPF, DMARC),
  TLS handshake + certificate inspection, HTTP/HTTPS security headers.
  Uses the app's INTERNET permission, which exists only for this check.
  No background/polling/auto network use, no tracking.
- **Offline paste analysis**: X.509 certificate (PEM/base64 DER),
  HTTP response headers, SPF/DMARC/DKIM record text. Nothing is sent.
- **Batch analysis** with a bounded goroutine worker pool (4 workers,
  max 64 items).

Safety: http/https only, credentials in URL rejected, private/loopback
IPs refused at dial time (SSRF/rebinding mitigation), per-step
timeouts, 64 KiB body cap, max 5 redirects, 256 KiB input cap,
panic recovery at the JNI boundary.

Build: `./build-go.sh` (Go 1.23+, Android NDK). Tests: `go test ./...`.
Real-internet test (opt-in, example.com):
`SAFEPHONE_LIVE_TEST=1 go test -run TestRealLive -v ./...`
