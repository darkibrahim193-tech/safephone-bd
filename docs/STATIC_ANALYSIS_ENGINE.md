# Static Analysis Engine (Phase 28)

Format detection uses magic bytes, never the file extension
(extension mismatch is itself a finding, MAL-002). Supported:
APK, DEX, ELF, PE, Mach-O (incl. fat inventory), ZIP, JAR,
OOXML/OLE documents, PDF, gzip (inventory), JavaScript, Python,
shell and PowerShell scripts, and plain text. 7z/RAR are
recognized but their structure is not parsed in the browser
build, so they classify UNKNOWN rather than CLEAN.

Parsers are bounded and malformed-safe: every offset/length is
checked, counts are capped, and malformed input degrades to
UNKNOWN with observations instead of crashing. Limits: 64 MiB
files, 8 MiB string scan, 4000 strings, archive depth 3,
16 MiB nested/DEX inflation, 500 findings, cancellation via an
options signal. Archives are listed and selectively inflated in
memory only — nothing is extracted to disk, path-traversal
entries are flagged, and compression-ratio/ZIP-bomb indicators
are reported from declared sizes without decompressing bombs.

Strings extraction covers ASCII and UTF-16LE runs with
categorization (URL, IP, command, path, base64 blob, sensitive
API) and secret redaction. Embedded executable magic (ELF/PE/
DEX) is scanned with offsets in non-container files.
