#!/usr/bin/env python3
# Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
# Project: SafePhone BD.
# License: Proprietary - See LICENSE.
# Unauthorized redistribution and commercial use are prohibited.

"""SafePhone BD secret scan (Phase 22).

Scans git-tracked text files for credential-shaped strings. Test
fixtures that intentionally contain fake key material are allowlisted
by path + pattern name. Exit 1 on any non-allowlisted hit.
Stdlib only, English output. Usage: python3 tools/secret-scan.py [root]
"""
import re
import subprocess
import sys
from pathlib import Path

PATTERNS = {
    "aws-access-key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "github-token": re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    "private-key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "slack-token": re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    "google-api-key": re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    "generic-secret-assignment": re.compile(
        r"(?i)(?:api[_-]?key|secret|password|passwd)\s*[:=]\s*['\"][A-Za-z0-9+/=_-]{16,}['\"]"),
}

# Intentional fake fixtures (redaction tests, example keystore props).
ALLOWLIST = {
    ("web/test-tools.mjs", "private-key"),
    ("web/test-tools.mjs", "aws-access-key"),
    ("web/test-tools.mjs", "generic-secret-assignment"),
    # Phase 36/37 server integration fixtures (throwaway test users)
    ("server/test-server.mjs", "generic-secret-assignment"),
    # Phase 58 audit: allowlist had gone stale since Phase 42; every
    # hit below was verified as an intentional fake fixture value
    # (redaction/detection tests), plus the PBKDF2 benchmark dummy
    # password literal in crypto.ts. No real credential material.
    ("web/src/crypto.ts", "generic-secret-assignment"),
    ("web/test-phase42.mjs", "private-key"),
    ("web/test-phase43.mjs", "private-key"),
    ("web/test-phase44.mjs", "private-key"),
    ("web/test-phase45.mjs", "private-key"),
    ("web/test-phase46.mjs", "private-key"),
    ("web/test-phase47.mjs", "private-key"),
    ("web/test-phase48.mjs", "private-key"),
    ("web/test-phase49.mjs", "private-key"),
    ("web/test-phase50.mjs", "generic-secret-assignment"),
    ("web/test-phase50.mjs", "private-key"),
    ("web/test-phase51.mjs", "generic-secret-assignment"),
    ("web/test-phase51.mjs", "private-key"),
    ("web/test-phase52.mjs", "generic-secret-assignment"),
    ("web/test-phase52.mjs", "private-key"),
    ("web/test-phase53.mjs", "generic-secret-assignment"),
    ("web/test-phase53.mjs", "private-key"),
    ("web/test-phase54.mjs", "aws-access-key"),
    ("web/test-phase54.mjs", "generic-secret-assignment"),
    ("web/test-phase55.mjs", "private-key"),
    ("web/test-phase56.mjs", "generic-secret-assignment"),
    ("web/test-phase57.mjs", "generic-secret-assignment"),
    ("web/test-phase58.mjs", "generic-secret-assignment"),
    ("web/test-phase58-ui.mjs", "generic-secret-assignment"),
    # Phase 60 audit: Phase 59 bench/test fixtures (fixture-secret-59
    # literals + a synthetic private-key block) were missing from the
    # allowlist; verified fake, no real credential material.
    ("web/bench-phase59.mjs", "generic-secret-assignment"),
    ("web/test-phase59.mjs", "generic-secret-assignment"),
    ("web/test-phase59.mjs", "private-key"),
}

SKIP_SUFFIXES = {".png", ".jpg", ".wasm", ".so", ".apk", ".zip", ".jar",
                 ".keystore", ".jks", ".ico"}


def tracked_files(root: Path):
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "ls-files"],
            capture_output=True, text=True, timeout=30, check=True)
        return [root / line for line in out.stdout.splitlines() if line]
    except Exception:
        return [p for p in root.rglob("*") if p.is_file()
                and ".git" not in p.parts]


def main() -> int:
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
    hits = []
    scanned = 0
    for path in tracked_files(root):
        if path.suffix.lower() in SKIP_SUFFIXES or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="strict")
        except (UnicodeDecodeError, OSError):
            continue
        scanned += 1
        rel = str(path.relative_to(root))
        for name, pattern in PATTERNS.items():
            if (rel, name) in ALLOWLIST:
                continue
            for match in pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                hits.append(f"{rel}:{line}: {name} (value redacted)")
    print(f"secret-scan: {scanned} text files scanned, {len(hits)} hits")
    for hit in hits:
        print("HIT", hit)
    return 1 if hits else 0


if __name__ == "__main__":
    raise SystemExit(main())
