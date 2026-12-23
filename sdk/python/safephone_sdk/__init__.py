# Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
# Project: SafePhone BD.
# License: Proprietary - See LICENSE.
# Unauthorized redistribution and commercial use are prohibited.

"""SafePhone BD Python SDK (Phase 33).

A genuine, tested wrapper around the SafePhone BD CLI
(tools/safephone-cli/safephone.mjs): it invokes the CLI as a
subprocess with an argument list (never a shell), parses the
JSON report, and returns typed dataclasses. All analysis happens
locally in the same engines the Web/PWA uses. Requires Node.js
>= 22.13 and a built web/dist (node web/build.mjs).

SDK version 1.0.0; breaking changes bump the major version.
"""
from __future__ import annotations

import json
import os
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SDK_VERSION = "1.0.0"
__author__ = "DARK IBRAHIM"
__copyright__ = "Copyright (c) 2026 DARK IBRAHIM. All rights reserved."
__license__ = "CUSTOM-PROPRIETARY"
__all__ = ["SDK_VERSION", "SafePhoneClient", "Finding", "ScanResult",
           "SafePhoneError"]


class SafePhoneError(RuntimeError):
    """CLI invocation or validation failure."""


@dataclass
class Finding:
    rule_id: str
    severity: str
    confidence: int
    file: str
    line: int | None
    category: str
    evidence: str
    remediation: str

    @classmethod
    def from_json(cls, raw: dict[str, Any]) -> "Finding":
        ref = raw.get("reference") or {}
        return cls(
            rule_id=raw.get("ruleId") or raw.get("findingId") or "",
            severity=raw.get("severity") or "INFO",
            confidence=int(raw.get("confidence") or 0),
            file=ref.get("value") or "",
            line=ref.get("line"),
            category=raw.get("category") or "",
            evidence=raw.get("evidence") or "",
            remediation=(raw.get("remediation") or {}).get("en") or "",
        )


@dataclass
class ScanResult:
    project: str
    findings: list[Finding]
    summary: dict[str, Any]
    gate_passed: bool
    exit_code: int
    raw: dict[str, Any] = field(default_factory=dict)


def _default_cli() -> Path:
    env = os.environ.get("SAFEPHONE_CLI")
    if env:
        return Path(env)
    # sdk/python/safephone_sdk/__init__.py -> project root
    return (Path(__file__).resolve().parents[3]
            / "tools" / "safephone-cli" / "safephone.mjs")


class SafePhoneClient:
    """Typed client for local SafePhone BD analysis."""

    def __init__(self, cli_path: str | Path | None = None,
                 node: str = "node", timeout: float = 120.0):
        self.cli_path = Path(cli_path) if cli_path else _default_cli()
        self.node = node
        self.timeout = timeout

    def _run(self, args: list[str]) -> tuple[int, str, str]:
        if not self.cli_path.exists():
            raise SafePhoneError(f"CLI not found: {self.cli_path}")
        proc = subprocess.run(
            [self.node, str(self.cli_path), *args],
            capture_output=True, text=True, timeout=self.timeout,
            check=False)
        return proc.returncode, proc.stdout, proc.stderr

    def version(self) -> dict[str, Any]:
        code, out, err = self._run(["version", "--format", "json"])
        if code != 0:
            raise SafePhoneError(err.strip() or "version failed")
        return json.loads(out)

    def scan(self, path: str | Path, fail_on: str | None = None,
             rules: str | Path | None = None) -> ScanResult:
        """Scan a file or project directory; gate failure (exit 1)
        still returns the parsed result with gate_passed=False."""
        args = ["scan", "project" if Path(path).is_dir() else "file",
                str(path), "--format", "json", "--quiet"]
        if fail_on:
            args += ["--fail-on", fail_on]
        if rules:
            args += ["--rules", str(rules)]
        code, out, err = self._run(args)
        if code not in (0, 1):
            raise SafePhoneError(err.strip() or f"scan failed ({code})")
        report = json.loads(out)
        findings = [Finding.from_json(f) for f in report["findings"]]
        threshold = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3,
                     "CRITICAL": 4}[(fail_on or "HIGH").upper()]
        order = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3,
                 "CRITICAL": 4}
        return ScanResult(
            project=report["project"], findings=findings,
            summary=report["summary"],
            gate_passed=not any(order[f.severity] >= threshold
                                for f in findings),
            exit_code=code, raw=report)

    def validate_rule(self, rule_file: str | Path) -> bool:
        code, _out, _err = self._run(["rules", "validate", str(rule_file)])
        return code == 0

    def enterprise(self, actor: str, subcommand: str,
                   *args: str, state: str | Path | None = None,
                   ) -> tuple[int, str]:
        """Local enterprise administration (Phase 35) via the CLI.
        Application-layer enforcement only — no backend, not
        secure cloud multi-tenancy. Returns (exit_code, stdout);
        authorization denials return exit code 1, not an exception."""
        cli_args = ["enterprise", subcommand, *args,
                    "--actor", actor]
        if state is not None:
            cli_args += ["--state", str(state)]
        code, out, err = self._run(cli_args)
        if code not in (0, 1):
            raise SafePhoneError(err.strip()
                                 or f"enterprise failed ({code})")
        return code, out

    def validate_config(self, config_file: str | Path) -> bool:
        code, _out, _err = self._run(
            ["config", "validate", str(config_file)])
        return code == 0
