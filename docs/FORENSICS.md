# Digital Forensics & Evidence Management (Phase 18)

Developer: DARK IBRAHIM · SafePhone BD v2.0.0 · Web/PWA workspace
(13th tool), Android workspace is roadmap.

> This is a software-generated record — not legally certified
> evidence; no claim of court admissibility is made.
> এটি software-তৈরি record — আইনগতভাবে প্রত্যয়িত প্রমাণ নয়।

## Principles

- Read-only handling: originals are never modified, suspicious
  files are never executed, nothing is uploaded anywhere.
- Evidence bytes are **not persisted**. Only hashes, metadata,
  findings and custody records are kept locally (localStorage when
  it fits; session-only otherwise). Re-verification requires
  re-selecting the file.
- Suspicious indicators are labelled as indicators, never as
  confirmed malware. Findings carry CONFIRMED vs POTENTIAL
  verification status.

## Capabilities

- Multiple isolated cases; evidence acquisition for user-selected
  files (generic, APK, ZIP, image, document, log/text, captures)
  with evidence ID, size, detected type, method, handler,
  description, status, UTC timestamps (local display in timeline).
  Limits: 64 MiB per file, 50 cases, 200 evidence per case.
  Unknown types are honestly marked (FOR-020).
- Integrity: SHA-256 + SHA-512 (pure TypeScript, FIPS-vector
  tested), re-verification with mismatch flagged FOR-017
  CRITICAL, batch verification, hash manifest (JSON + text).
  BLAKE3 is NOT IMPLEMENTED (no dependency; tree-hash complexity
  not justified yet).
- Chain of custody: append-only events (acquired, accessed,
  transferred, verified, verification-failed, note,
  status-changed), each hash-chained to the previous event
  (SHA-256 over seq/evidence/type/time/actor/detail/prevHash).
  Tampering with any recorded event breaks verification.
- File forensics (static, bounded): signature/type mismatch,
  double extension, Shannon entropy, appended-data detection
  (JPEG/PNG/ZIP), archive structure listing without extraction
  (traversal, ratio, nested, encrypted entries), EXIF
  make/model/software/datetime with GPS **presence only**
  (coordinates never read or shown), ELF/PE header metadata,
  PDF info-dict metadata + active-content markers, timestamp
  inconsistency indicators.
- APK forensics: entry inventory, dex count, native ABIs,
  v1 signature files, v2/v3 signing-block presence, and a real
  bounded Android binary XML (AXML) manifest parser: package,
  version, SDK levels, permissions, explicit debuggable /
  allowBackup / exported attributes. Implicit exported state
  (intent-filter defaults) is not inferred.
- Timeline: file/EXIF times (flagged unreliable) merged with
  acquisition/verification/custody/note events, UTC stored,
  local time displayed, stable ordering.
- Reports: Markdown + JSON with evidence IDs, hashes, custody,
  timeline, limitations and the disclaimer. PDF report is NOT
  IMPLEMENTED (existing report engine is JSON/HTML/Markdown).

## Findings (FOR-001…020)

Type mismatch, double extension, high entropy, appended data,
archive traversal/ratio/nested/encrypted, EXIF GPS, timestamp
inconsistency, PDF active content, APK debuggable / allowBackup /
exported / unsigned / v1-only, integrity mismatch, unknown type.
Findings use the shared result schema (reference kind `evidence`)
and feed the Risk Prioritization Queue.

## Privacy & storage

No cloud, no transmission, secrets redacted from notes/reports.
Case data lives in the browser profile (localStorage); anyone with
the unlocked device/profile can read it — it is not encrypted at
rest on web. Android Keystore-backed storage already exists for
the Android app's own data; an Android forensics workspace reusing
it is roadmap, not implemented or claimed.

## Limitations

- Static analysis only; no execution, disassembly or unpacking.
- EXIF/PDF/AXML parsers are bounded subsets; exotic files may
  parse partially and are reported as such.
- Timestamps from files/EXIF are unreliable by nature.
- Hash-chaining makes custody tamper-evident, not tamper-proof,
  and does not make the record legally certified.
