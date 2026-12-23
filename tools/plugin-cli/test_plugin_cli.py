#!/usr/bin/env python3
# Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
# Project: SafePhone BD.
# License: Proprietary - See LICENSE.
# Unauthorized redistribution and commercial use are prohibited.

"""Tests for safephone_plugin.py — run: python3 -m unittest -v
English only, per SafePhone BD tool rules."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import safephone_plugin as cli  # noqa: E402

CLI = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                   "safephone_plugin.py")


def run_cli(*argv):
    return subprocess.run([sys.executable, CLI, *argv],
                          capture_output=True, text=True)


class ManifestValidation(unittest.TestCase):
    def base(self):
        return {
            "id": "com.example.test", "name": "Test",
            "description": "d", "author": "a", "version": "1.0.0",
            "category": "security-scanner", "platforms": ["web"],
            "minSafePhoneVersion": "1.0.0", "sdkVersion": "1.0.0",
            "permissions": ["report-findings"], "entry": "plugin.js",
            "integrity": "sha256:" + "0" * 64, "license": "MIT",
        }

    def test_valid_manifest(self):
        self.assertEqual(cli.validate_manifest(self.base()), [])

    def test_bad_id_and_unknown_permission(self):
        m = self.base()
        m["id"] = "NoDots"
        m["permissions"] = ["report-findings", "network"]
        errors = cli.validate_manifest(m)
        self.assertIn("bad-id", errors)
        self.assertTrue(any(e.startswith("unknown-permission")
                            for e in errors))

    def test_incompatible_platform_and_sdk(self):
        m = self.base()
        m["platforms"] = ["android"]
        m["sdkVersion"] = "2.0.0"
        errors = cli.validate_manifest(m)
        self.assertIn("platform-incompatible", errors)
        self.assertIn("sdk-incompatible", errors)

    def test_entry_traversal_rejected(self):
        m = self.base()
        m["entry"] = "../evil.js"
        self.assertIn("bad-entry", cli.validate_manifest(m))

    def test_semver_compare(self):
        self.assertEqual(cli.compare_semver("1.2.0", "1.10.0"), -1)
        self.assertEqual(cli.compare_semver("2.0.0", "2.0.0"), 0)
        self.assertIsNone(cli.compare_semver("x", "1.0.0"))


class CliEndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.project = os.path.join(self.tmp, "plug")
        proc = run_cli("init", self.project, "--id", "com.example.http",
                       "--name", "HTTP Checker", "--author", "Tester")
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_validate_and_test(self):
        self.assertEqual(run_cli("validate", self.project).returncode, 0)
        proc = run_cli("test", self.project)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        if shutil.which("node"):
            self.assertIn("1 finding(s)", proc.stdout)

    def test_build_package_inspect_unsigned(self):
        out = os.path.join(self.tmp, "pkg.spplugin.json")
        proc = run_cli("package", self.project, "-o", out)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        proc = run_cli("inspect", out)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("signature:   unsigned", proc.stdout)
        self.assertIn("valid:       yes", proc.stdout)

    def test_tampered_package_rejected(self):
        out = os.path.join(self.tmp, "pkg.spplugin.json")
        run_cli("build", self.project, "-o", out)
        with open(out, encoding="utf-8") as fh:
            package = json.load(fh)
        package["code"] += "\n// tampered\n"
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(package, fh)
        proc = run_cli("validate", out)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("integrity-mismatch", proc.stdout)

    @unittest.skipUnless(shutil.which("openssl"), "openssl required")
    def test_keygen_sign_verify_and_tamper(self):
        out = os.path.join(self.tmp, "pkg.spplugin.json")
        key = os.path.join(self.tmp, "key.pem")
        run_cli("build", self.project, "-o", out)
        self.assertEqual(run_cli("keygen", "--out", key).returncode, 0)
        # Refuses to overwrite an existing key.
        self.assertEqual(run_cli("keygen", "--out", key).returncode, 1)
        proc = run_cli("sign", out, "--key", key)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        proc = run_cli("inspect", out)
        self.assertIn("signature:   verified", proc.stdout)
        # Tampering with the signed version breaks verification.
        with open(out, encoding="utf-8") as fh:
            package = json.load(fh)
        package["manifest"]["version"] = "9.9.9"
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(package, fh)
        proc = run_cli("inspect", out)
        self.assertIn("signature:   invalid", proc.stdout)


if __name__ == "__main__":
    unittest.main()
