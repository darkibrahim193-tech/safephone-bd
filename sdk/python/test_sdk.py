# Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
# Project: SafePhone BD.
# License: Proprietary - See LICENSE.
# Unauthorized redistribution and commercial use are prohibited.

"""Tests for the Python SDK against the real CLI (synthetic fixtures)."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from safephone_sdk import SafePhoneClient, SDK_VERSION  # noqa: E402


class TestPythonSdk(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = SafePhoneClient()
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        (root / "app.js").write_text("eval(userInput);\n")
        cls.root = root

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_version(self):
        info = self.client.version()
        self.assertEqual(info["version"], "2.0.0")
        self.assertEqual(info["sdkVersion"], SDK_VERSION)

    def test_scan_detects_eval_and_gate_fails(self):
        result = self.client.scan(self.root)
        self.assertTrue(any(f.rule_id == "SRC-020"
                            for f in result.findings))
        self.assertFalse(result.gate_passed)
        self.assertEqual(result.exit_code, 1)

    def test_validate_rule(self):
        rule = {
            "id": "CUSTOM-001", "name": "Debug flag",
            "description": "debug enabled", "severity": "MEDIUM",
            "confidence": 80, "languages": ["all"],
            "match": {"kind": "regex", "pattern": "DEBUG\\s*=\\s*true"},
            "evidence": "debug", "remediation": "disable",
            "version": "1.0.0",
        }
        path = self.root / "rule.json"
        path.write_text(json.dumps(rule))
        self.assertTrue(self.client.validate_rule(path))
        rule["code"] = "evil()"
        path.write_text(json.dumps(rule))
        self.assertFalse(self.client.validate_rule(path))


if __name__ == "__main__":
    unittest.main()
