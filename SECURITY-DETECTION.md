# SafePhone BD — Security Detection

How findings, points and classification work. Everything is computed
on-device; there is no external threat-intelligence feed.

## Principles

- **Explainable:** every point comes from a named finding with a reason the
  user can read, in Bengali or English.
- **No duplicate penalty:** the same finding is counted once; location and
  storage capabilities are counted once at their strongest level.
- **Detected vs suspected:** a *detected* finding is a verifiable fact in the
  data itself (for example a brand name on a domain that is not the brand's).
  A *suspected / unverified* finding is a warning sign needing judgement
  (for example a shortened link whose destination cannot be resolved
  offline). The UI labels them separately.
- **Keywords alone never mean "malicious":** keyword findings can raise the
  score but can never produce the *confirmed* classification.

## App permission audit

Permissions are weighted (for example read-SMS 25, microphone 20, camera 15,
notifications 3) and dangerous combinations add points (SMS + contacts,
camera + microphone, microphone + location, …). Special access verified
through Android APIs weighs heavily: accessibility 40, device admin 35,
notification listener 25, overlay 20, install-unknown-apps 20, usage
access 10. Sideloading (installer unknown or the system package installer),
debuggable builds and very old target SDKs add suspected/detected points.

Well-known package names are labelled as such and contribute less to the
device score to reduce false alarms, but they are never declared safe: this
app cannot verify an APK's signing certificate against a publisher.

Per-app risk: score ≥ 40 high, ≥ 20 medium, otherwise low.

## Device score

Overall = 100 − settings deductions (capped at 60) − app deductions
(capped at 40). The Dashboard also shows the two parts separately:
settings score = 100 − settings deductions; app-risk score =
100 − app deductions.

Settings checks (only what Android exposes to a normal app): screen lock,
lock timeout, developer options, USB debugging, app-verification
(Play Protect) setting, legacy unknown-sources setting, security patch age,
old Android version, and counts of accessibility services, device admins
and notification listeners.

## Scam link / message checker

URL handling: extraction from free text, trailing-punctuation trimming,
scheme/host normalization, lower-casing, `www.` stripping, IDN conversion,
registrable-domain computation including Bangladeshi two-level suffixes
(`com.bd`, `gov.bd`, …).

Checks include: brand impersonation for Bangladeshi mobile banking
(bKash, Nagad, Rocket/DBBL, Upay), major banks and services
(Facebook, WhatsApp, Daraz, Google, Telegram, …); brand-in-subdomain;
typosquatting by edit distance with leetspeak normalization
(`bk4sh`, `rn`→`m`, …); punycode in any label; non-ASCII (homograph-risk)
hosts; credentials-in-URL (`@` trick); IP hosts; shorteners; risky TLDs;
many subdomains; messy/long labels; unusual ports; executable downloads
(`.apk`, `.exe`, …); dangerous schemes (`javascript:`, `data:`, `file:`,
`vbscript:`, `intent:`, `content:`, `blob:`, `about:`, `view-source:`);
and keyword patterns (secret codes, prize bait, urgency, unrealistic
profit, easy-income jobs) in Bengali and English.

### Allowlist / blocklist

Both lists are local, in `ScamChecker.kt`, maintained by the developer.

- **Allowlist:** official brand domains plus `gov.bd`. It only suppresses
  weak domain-shape warnings; keyword and scheme warnings still apply, and
  the UI still tells the user to verify.
- **Blocklist:** exact registrable-domain matches. This build ships only
  reserved example entries (`*.example`) used by unit tests, because there
  is no verified external feed to populate it honestly. Before relying on
  it in a release, the developer must add entries from a verified source
  and note that source here.

### Classification

| Class | Meaning |
| --- | --- |
| Confirmed risk signs | Blocklist exact match, dangerous scheme, or verifiable brand impersonation |
| Probably dangerous | Score ≥ 40 from combined warning signs |
| Suspicious | Score ≥ 20 |
| Few known signs | Score < 20 |

"No signs found" is never presented as "safe".

## Known limits of detection

- Offline by design: short-link destinations, live domain reputation and
  page content cannot be checked.
- Pure built-in system apps are excluded from the audit (updated system
  apps are included) to keep results meaningful.
- Android sandbox limits apply: protected data of other apps and some
  device settings are not readable and are not guessed at.
- This is a risk-sign assistant, not an antivirus; it does not scan files
  or signatures.

## Phase 3 — Rust engine parity and the assistant

Link/message analysis now runs in the Rust native engine
(`rust-engine/`), which mirrors the Kotlin `ScamChecker` tables and
point values: the same brands, shorteners, risky TLDs, dangerous schemes,
allowlist/blocklist and certainty tiers. Two deliberate differences:

- Bare two-label domains in free text (e.g. `bkash-offer.xyz/login`) are
  recognised by the Rust extractor; the old Kotlin regex missed those.
  This only adds findings, never removes them.
- A zero-point `homograph_mixed_script` finding explains when one domain
  label mixes scripts (e.g. Latin + Cyrillic), on top of the existing
  non-ASCII/punycode findings. The score is unchanged.

If the native library cannot load or its result cannot be parsed, the
Kotlin engine produces the verdict instead, and the UI says which engine
ran. Parity for representative cases is covered by tests on both sides
(Rust: `rust-engine/tests/engine_tests.rs`; Kotlin:
`NativeAssistantTest`).

The security assistant explanations are deterministic templates filled
from these findings. They are **not** produced by an LLM or AI model,
they add no new detection claim, and untrusted text is sanitised before
it is shown inside an explanation.

## Phase 4 additions

- **Canonical URL** is shown with every verdict so the user sees where
  a link really points after normalisation.
- **Encoded IP hosts** (`http://2130706433/`, `0x7f000001`,
  `0177.0.0.1`, `127.1`) are decoded and reported with the real
  dotted-quad address.
- **Redirect indicators**: redirect-style query parameters
  (`next`, `url`, `return`, ...) whose decoded value is an absolute URL
  on another host. Same-host and path-only redirects are not flagged.
- **Double encoding** (`%252f` style) is flagged as suspected.
- **List policy**: user block > user allow > imported/built-in block >
  built-in allow. List matches are labelled threat-intel/user-list;
  everything else is labelled heuristic. Heuristics alone never reach
  the confirmed classification.
- **File hashes**: an unknown SHA-256 produces no finding. Only an
  exact match in the user's imported hash list, or a mismatch against
  an expected hash the user supplied, is reported.
- **Signing metadata** is displayed as information. A debug
  certificate on a distributed app adds risk points; multiple signers
  are noted at 0 points. The app never declares an app genuine or fake
  from signing data alone.
- **Threat-data format** (schema 1) is documented in
  `threat-data.example.json`; the example uses reserved example
  domains and the empty-file hash, and is not a real threat list.

## Phase 05.5 additions — binary structure inspection (C++)

- **Signature identification** (`cpp-engine/`, C++17): ELF, PE, ZIP/APK/JAR,
  DEX, PDF, PNG/JPEG/GIF/BMP/WebP, MP4, MP3, WAV, OGG, gzip/xz/7z/rar,
  shebang scripts, Java class, WebAssembly, SQLite and plain text are
  recognised by magic bytes in a bounded 256 KiB head window.
- **ELF metadata**: class (32/64), endianness, OS ABI, type, machine,
  entry point, program/section header counts, PT_INTERP interpreter and
  stripped state. Header tables are validated against the true file size
  with overflow-safe arithmetic; malformed or truncated files produce
  `BIN-003`/`BIN-004` findings, never a crash.
- **PE/DEX/ZIP**: PE signature, machine, section count and DLL flag; DEX
  declared-size check; ZIP end-of-central-directory entry count from a
  bounded 64 KiB tail window (no unzipping, so no zip-bomb surface),
  with APK/JAR structure hints from the head window.
- **Type mismatch** (`BIN-001` executable hidden behind a harmless
  extension, `BIN-002` other mismatch, `BIN-010` deceptive double
  extension such as `photo.jpg.apk`): a mismatch alone never proves
  malware and the finding text says so.
- The C++ engine does no URL analysis, scoring or hashing — those stay
  in Rust. If the C++ library cannot load, structure inspection is
  shown as unavailable and the hash check still runs.

## Phase 6 additions — privacy, storage & native safety

- **Encrypted local storage**: history numbers, user domain lists and
  imported threat data are AES-256-GCM encrypted with an Android
  Keystore key, fresh IV per value, slot name bound as AAD. Tampered or
  undecryptable values are discarded with an in-app notice, never
  trusted and never silently replaced with plaintext storage.
- **Bounded import**: a picked threat-data file is read with a hard cap
  (2 MiB + 1 byte) before validation, so an oversized file cannot
  exhaust memory.
- **Native safety**: Rust exports are wrapped in `catch_unwind`, C++
  JNI catches all exceptions, both validate input sizes at the
  boundary, and load/handshake failure falls back (Kotlin link engine /
  inspection-unavailable) instead of crashing. A native crash can never
  be ruled out with absolute certainty; the layers above are what
  contain failures. Concurrent-call tests cover Rust hashing and C++
  inspection.

## Phase 06.5 — Go network analysis

- **Live check (user-triggered, INTERNET permission):** DNS resolution,
  MX/SPF/DMARC records, TLS handshake (version, cipher, certificate
  expiry/issuer/SAN/weakness, hostname match, verification failure),
  HTTP status/redirects/security headers/cookie flags. Findings use
  `NET-`, `CERT-`, `HDR-` and `DNS-` IDs with severity, evidence and
  Bengali/English explanation + action.
- **Offline paste analysis:** X.509 certificate (PEM/base64 DER),
  HTTP response headers, SPF/DMARC/DKIM record text; batch mode with a
  bounded goroutine worker pool. No network use in these modes.
- **Safety limits:** http/https only; credentials in URL rejected;
  private/loopback/link-local IPs refused at dial time (SSRF and
  DNS-rebinding mitigation — a resolver that changes answers between
  lookup and dial is still caught by the dial-time check); per-step
  timeouts (DNS 5s, TLS 7s, HTTP 12s); 64 KiB response-body cap;
  max 5 redirects, each re-validated; 256 KiB input cap.
- **Honest limits:** certificate chain trust in paste mode is not
  verified offline; live TLS verification uses the system root store.
  A clean result is not a guarantee a site is safe.
