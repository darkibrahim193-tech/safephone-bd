#!/usr/bin/env python3
# Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
# Project: SafePhone BD.
# License: Proprietary - See LICENSE.
# Unauthorized redistribution and commercial use are prohibited.

"""SafePhone BD plugin CLI (Phase 20).

Portable Python 3 standard library only; runs on Termux, Kali
NetHunter, Kali Linux, Arch Linux and any terminal with python3.

Commands (all perform real operations):
  init     scaffold a new plugin project from the template
  validate check a manifest or package against the SDK contract
  test     contract-check a plugin; when Node.js is available the
           plugin runs in an isolated Node vm context (no require,
           process, fs or network) with a timeout. This is a
           development harness, not the browser Worker sandbox.
  build    build a distributable package JSON with integrity hash
  package  build + round-trip verify the produced package
  keygen   generate an Ed25519 signing key with OpenSSL
  sign     sign a package with an Ed25519 key via OpenSSL
           (Python stdlib has no Ed25519; keys are never stored
           in the repository or copied by this tool)
  inspect  print manifest, permissions and signature status

English only, per SafePhone BD tool rules.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

SDK_VERSION = "1.0.0"
HOST_VERSION = "2.0.0"
PERMISSIONS = {
    "read-input-text", "read-input-file", "report-findings",
    "storage-own", "log",
}
CATEGORIES = {
    "security-scanner", "source-analyzer", "network-analyzer",
    "web-security", "file-analysis", "apk-analysis",
    "threat-intelligence", "developer-utility", "rule-pack",
    "report-export",
}
PLATFORMS = {"web", "pwa", "android", "windows", "linux", "macos"}
ID_RE = re.compile(r"^[a-z][a-z0-9]*(\.[a-z][a-z0-9-]*)+$")
SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")
MAX_CODE_BYTES = 512 * 1024
# Ed25519 SubjectPublicKeyInfo DER prefix; raw 32-byte key follows.
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def parse_semver(value):
    if not isinstance(value, str):
        return None
    m = SEMVER_RE.match(value.strip())
    if not m:
        return None
    return tuple(int(m.group(i)) for i in (1, 2, 3))


def compare_semver(a, b):
    pa, pb = parse_semver(a), parse_semver(b)
    if pa is None or pb is None:
        return None
    if pa != pb:
        return -1 if pa < pb else 1
    pre_a, pre_b = "-" in a, "-" in b
    if pre_a == pre_b:
        return 0
    return -1 if pre_a else 1


def validate_manifest(manifest):
    """Mirror of web/src/plugins.ts validateManifest. Returns errors."""
    errors = []
    if not isinstance(manifest, dict):
        return ["manifest-not-object"]
    if len(json.dumps(manifest)) > 16 * 1024:
        errors.append("manifest-too-large")

    def need_str(key, max_len):
        value = manifest.get(key)
        if not isinstance(value, str) or not value.strip():
            errors.append(f"missing-{key}")
            return ""
        if len(value) > max_len:
            errors.append(f"{key}-too-long")
        return value

    pid = need_str("id", 128)
    if pid and not ID_RE.match(pid):
        errors.append("bad-id")
    need_str("name", 80)
    need_str("description", 300)
    need_str("author", 80)
    version = need_str("version", 32)
    if version and parse_semver(version) is None:
        errors.append("bad-version")
    category = need_str("category", 40)
    if category and category not in CATEGORIES:
        errors.append("bad-category")
    platforms = manifest.get("platforms")
    if not isinstance(platforms, list) or not platforms:
        errors.append("missing-platforms")
    else:
        valid = []
        for p in platforms:
            if p in PLATFORMS:
                valid.append(p)
            else:
                errors.append("bad-platform")
        if valid and "web" not in valid and "pwa" not in valid:
            errors.append("platform-incompatible")
    min_version = need_str("minSafePhoneVersion", 32)
    if min_version:
        cmp_ = compare_semver(min_version, HOST_VERSION)
        if cmp_ is None:
            errors.append("bad-min-version")
        elif cmp_ > 0:
            errors.append("host-too-old")
    sdk = need_str("sdkVersion", 32)
    if sdk:
        parsed = parse_semver(sdk)
        if parsed is None:
            errors.append("bad-sdk-version")
        elif parsed[0] != parse_semver(SDK_VERSION)[0]:
            errors.append("sdk-incompatible")
    permissions = manifest.get("permissions")
    if not isinstance(permissions, list):
        errors.append("missing-permissions")
        permissions = []
    for p in permissions:
        if p not in PERMISSIONS:
            errors.append(f"unknown-permission:{str(p)[:40]}")
    if "report-findings" not in permissions:
        errors.append("missing-report-findings-permission")
    deps = manifest.get("dependencies", [])
    if not isinstance(deps, list) or len(deps) > 20:
        errors.append("bad-dependencies")
    else:
        for dep in deps:
            if not isinstance(dep, dict) or not ID_RE.match(str(dep.get("id", ""))):
                errors.append("bad-dependency")
            elif "minVersion" in dep and parse_semver(dep["minVersion"]) is None:
                errors.append("bad-dependency-version")
    entry = need_str("entry", 128)
    if entry and (".." in entry or entry.startswith("/") or "\\" in entry):
        errors.append("bad-entry")
    integrity = need_str("integrity", 80)
    if integrity and not re.match(r"^sha256:[0-9a-f]{64}$", integrity):
        errors.append("bad-integrity")
    need_str("license", 60)
    if bool(manifest.get("signature")) != bool(manifest.get("publicKey")):
        errors.append("signature-key-mismatch")
    return errors


def code_hash(code):
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def validate_package(package):
    if not isinstance(package, dict):
        return ["package-not-object"]
    errors = validate_manifest(package.get("manifest"))
    if errors:
        return errors
    code = package.get("code")
    if not isinstance(code, str) or not code.strip():
        return ["missing-code"]
    if len(code.encode("utf-8")) > MAX_CODE_BYTES:
        return ["code-too-large"]
    if not re.search(r"\bfunction\s+run\s*\(|\brun\s*=\s*(?:async\s*)?\(|"
                     r"\bconst\s+run\b|\blet\s+run\b|\bvar\s+run\b", code):
        return ["missing-run-entry"]
    expected = package["manifest"]["integrity"][len("sha256:"):]
    if code_hash(code) != expected:
        return ["integrity-mismatch"]
    return []


def canonical_payload(manifest):
    return f"{manifest['id']}@{manifest['version']}\n{manifest['integrity']}"


def load_json(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def is_package(data):
    return isinstance(data, dict) and "manifest" in data and "code" in data


def resolve_project(path):
    """Return (manifest, code) from a project dir or package file."""
    if os.path.isdir(path):
        manifest = load_json(os.path.join(path, "plugin.json"))
        entry = manifest.get("entry", "plugin.js")
        if ".." in entry or entry.startswith("/"):
            raise ValueError("bad-entry")
        with open(os.path.join(path, entry), "r", encoding="utf-8") as fh:
            return manifest, fh.read()
    data = load_json(path)
    if is_package(data):
        return data["manifest"], data["code"]
    raise ValueError("not-a-package-or-project")


# ---------------- commands ----------------

TEMPLATE_CODE = '''"use strict";
/**
 * Example SafePhone BD plugin.
 * Contract: define async function run(input, host) and return
 * { findings: [...], details: {...} } using the shared finding
 * schema. You only receive input your manifest permissions allow.
 * Network APIs are unavailable inside the sandbox.
 */
async function run(input, host) {
  const text = input.text || "";
  const findings = [];
  if (/http:\\/\\//i.test(text)) {
    findings.push({
      id: "EX-001",
      category: "transport-security",
      severity: "MEDIUM",
      confidence: 90,
      evidence: "input contains a plain http:// URL",
      explanation: {
        bn: "Input-এ plain http:// link আছে — তথ্য encrypt হয় না।",
        en: "The input contains a plain http:// URL — traffic is not encrypted.",
      },
      remediation: {
        bn: "https:// ব্যবহার করুন।",
        en: "Use https:// instead.",
      },
    });
  }
  if (host && host.log) host.log("checked " + text.length + " characters");
  return { findings, details: { characters: String(text.length) } };
}
'''


def cmd_init(args):
    target = args.directory
    if os.path.exists(target) and os.listdir(target):
        print(f"error: {target} exists and is not empty", file=sys.stderr)
        return 1
    os.makedirs(target, exist_ok=True)
    manifest = {
        "id": args.id,
        "name": args.name,
        "description": args.description,
        "author": args.author,
        "version": "1.0.0",
        "category": args.category,
        "platforms": ["web", "pwa"],
        "minSafePhoneVersion": HOST_VERSION,
        "sdkVersion": SDK_VERSION,
        "permissions": ["read-input-text", "report-findings", "log"],
        "entry": "plugin.js",
        "integrity": "sha256:" + "0" * 64,
        "license": args.license,
    }
    with open(os.path.join(target, "plugin.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
        fh.write("\n")
    with open(os.path.join(target, "plugin.js"), "w", encoding="utf-8") as fh:
        fh.write(TEMPLATE_CODE)
    with open(os.path.join(target, "fixture.json"), "w", encoding="utf-8") as fh:
        json.dump({"text": "visit http://example.com/login"}, fh, indent=2)
        fh.write("\n")
    with open(os.path.join(target, "README.md"), "w", encoding="utf-8") as fh:
        fh.write(
            f"# {args.name}\n\nSafePhone BD plugin `{args.id}`.\n\n"
            "Build: `safephone_plugin.py build .`\n"
            "Test: `safephone_plugin.py test .`\n"
            "See docs/plugins/ in the SafePhone BD repository.\n")
    print(f"created plugin project in {target}")
    print("next: safephone_plugin.py test " + target)
    return 0


def cmd_validate(args):
    if os.path.isdir(args.path):
        manifest, code = resolve_project(args.path)
        # Integrity is (re)computed at build time for projects.
        manifest = dict(manifest)
        manifest["integrity"] = "sha256:" + code_hash(code)
        errors = validate_manifest(manifest)
    else:
        data = load_json(args.path)
        if is_package(data):
            errors = validate_package(data)
        else:
            errors = validate_manifest(data)
    if errors:
        print("INVALID: " + ", ".join(errors))
        return 1
    print("valid")
    return 0


NODE_HARNESS = r"""
const vm = require("node:vm");
const fs = require("node:fs");
const code = fs.readFileSync(process.argv[2], "utf8");
const input = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const logs = [];
const host = {
  log: (m) => logs.push(String(m).slice(0, 500)),
  progress: () => {},
  storageGet: async () => null,
  storageSet: async () => {},
};
const sandbox = {
  console: { log: (...a) => logs.push(a.join(" ").slice(0, 500)) },
  setTimeout, clearTimeout, TextEncoder, TextDecoder, URL,
  crypto: globalThis.crypto, atob, btoa,
  fetch: () => { throw new Error("blocked in plugin sandbox: fetch"); },
};
sandbox.globalThis = sandbox;
vm.createContext(sandbox);
(async () => {
  const script = new vm.Script(code + "\n;run;", { filename: "plugin.js" });
  const run = script.runInContext(sandbox, { timeout: 5000 });
  if (typeof run !== "function") throw new Error("run() not defined");
  const output = await run(input, host);
  process.stdout.write(JSON.stringify({ output, logs }));
})().catch((err) => {
  process.stderr.write(String(err && err.message ? err.message : err));
  process.exit(2);
});
"""


def check_output_shape(output):
    errors = []
    findings = output.get("findings") if isinstance(output, dict) else output
    if not isinstance(findings, list):
        return ["output-findings-not-list"]
    if len(findings) > 200:
        errors.append("too-many-findings")
    for i, f in enumerate(findings):
        if not isinstance(f, dict):
            errors.append(f"finding-{i}-not-object")
            continue
        fid = f.get("id") or f.get("findingId") or ""
        if not re.match(r"^[A-Z][A-Z0-9]{1,9}-[A-Z0-9]{1,12}$", str(fid)):
            errors.append(f"finding-{i}-bad-id")
        if f.get("severity") not in {"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            errors.append(f"finding-{i}-bad-severity")
        conf = f.get("confidence")
        if not isinstance(conf, (int, float)) or not 0 <= conf <= 100:
            errors.append(f"finding-{i}-bad-confidence")
        for key in ("category", "evidence", "explanation", "remediation"):
            if key not in f:
                errors.append(f"finding-{i}-missing-{key}")
    return errors


def cmd_test(args):
    manifest, code = resolve_project(args.path)
    manifest = dict(manifest)
    manifest["integrity"] = "sha256:" + code_hash(code)
    errors = validate_package({"manifest": manifest, "code": code})
    if errors:
        print("FAIL contract: " + ", ".join(errors))
        return 1
    print("ok   manifest + integrity + run() entry")
    fixture = {"text": "visit http://example.com/login"}
    fixture_path = os.path.join(args.path, "fixture.json") \
        if os.path.isdir(args.path) else None
    if fixture_path and os.path.exists(fixture_path):
        fixture = load_json(fixture_path)
    # Permission gate, mirroring the host.
    gated = {}
    if "read-input-text" in manifest["permissions"] and "text" in fixture:
        gated["text"] = fixture["text"]
    if "config" in fixture:
        gated["config"] = fixture["config"]
    node = shutil.which("node")
    if not node:
        print("skip execution: node not found "
              "(contract checks only; install Node.js to execute)")
        return 0
    with tempfile.TemporaryDirectory() as tmp:
        code_path = os.path.join(tmp, "plugin.js")
        input_path = os.path.join(tmp, "input.json")
        harness_path = os.path.join(tmp, "harness.cjs")
        with open(code_path, "w", encoding="utf-8") as fh:
            fh.write(code)
        with open(input_path, "w", encoding="utf-8") as fh:
            json.dump(gated, fh)
        with open(harness_path, "w", encoding="utf-8") as fh:
            fh.write(NODE_HARNESS)
        try:
            proc = subprocess.run(
                [node, harness_path, code_path, input_path],
                capture_output=True, text=True, timeout=10)
        except subprocess.TimeoutExpired:
            print("FAIL execution: timeout (10s)")
            return 1
    if proc.returncode != 0:
        print("FAIL execution: " + (proc.stderr.strip()[:300] or "unknown"))
        return 1
    result = json.loads(proc.stdout)
    shape_errors = check_output_shape(result["output"])
    if shape_errors:
        print("FAIL output shape: " + ", ".join(shape_errors))
        return 1
    count = len(result["output"].get("findings", []))
    print(f"ok   executed in isolated Node vm, {count} finding(s), "
          f"{len(result['logs'])} log line(s)")
    print("note: development harness only; production runs in the "
          "browser Worker sandbox")
    return 0


def build_package(path):
    manifest, code = resolve_project(path)
    manifest = dict(manifest)
    manifest["integrity"] = "sha256:" + code_hash(code)
    # A rebuild invalidates any previous signature.
    manifest.pop("signature", None)
    manifest.pop("publicKey", None)
    package = {"manifest": manifest, "code": code}
    errors = validate_package(package)
    if errors:
        raise ValueError(", ".join(errors))
    return package


def cmd_build(args):
    try:
        package = build_package(args.path)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"error: build failed: {exc}", file=sys.stderr)
        return 1
    out = args.output or (
        package["manifest"]["id"] + "-" + package["manifest"]["version"]
        + ".spplugin.json")
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(package, fh, indent=2)
        fh.write("\n")
    print(f"built {out}")
    print(f"integrity {package['manifest']['integrity']}")
    return 0


def cmd_package(args):
    rc = cmd_build(args)
    if rc != 0:
        return rc
    out = args.output or None
    if out is None:
        manifest, _ = resolve_project(args.path)
        out = manifest["id"] + "-" + manifest["version"] + ".spplugin.json"
    errors = validate_package(load_json(out))
    if errors:
        print("FAIL package round-trip: " + ", ".join(errors))
        return 1
    print(f"package verified: {out} (unsigned; sign before publishing)")
    return 0


def require_openssl():
    exe = shutil.which("openssl")
    if not exe:
        print("error: openssl not found; Ed25519 signing needs OpenSSL",
              file=sys.stderr)
    return exe


def cmd_keygen(args):
    exe = require_openssl()
    if not exe:
        return 1
    if os.path.exists(args.output):
        print(f"error: {args.output} exists; refusing to overwrite a key",
              file=sys.stderr)
        return 1
    proc = subprocess.run(
        [exe, "genpkey", "-algorithm", "ED25519", "-out", args.output],
        capture_output=True, text=True)
    if proc.returncode != 0:
        print("error: " + proc.stderr.strip()[:300], file=sys.stderr)
        return 1
    os.chmod(args.output, 0o600)
    print(f"wrote Ed25519 private key: {args.output} (mode 600)")
    print("keep it private; never commit it to a repository")
    return 0


def cmd_sign(args):
    exe = require_openssl()
    if not exe:
        return 1
    package = load_json(args.package)
    errors = validate_package(package)
    if errors:
        print("error: invalid package: " + ", ".join(errors), file=sys.stderr)
        return 1
    manifest = package["manifest"]
    payload = canonical_payload(manifest).encode("utf-8")
    with tempfile.TemporaryDirectory() as tmp:
        payload_path = os.path.join(tmp, "payload.txt")
        sig_path = os.path.join(tmp, "sig.bin")
        pub_path = os.path.join(tmp, "pub.der")
        with open(payload_path, "wb") as fh:
            fh.write(payload)
        proc = subprocess.run(
            [exe, "pkeyutl", "-sign", "-inkey", args.key, "-rawin",
             "-in", payload_path, "-out", sig_path],
            capture_output=True, text=True)
        if proc.returncode != 0:
            print("error: signing failed: " + proc.stderr.strip()[:300],
                  file=sys.stderr)
            return 1
        proc = subprocess.run(
            [exe, "pkey", "-in", args.key, "-pubout", "-outform", "DER",
             "-out", pub_path],
            capture_output=True, text=True)
        if proc.returncode != 0:
            print("error: public key export failed", file=sys.stderr)
            return 1
        with open(sig_path, "rb") as fh:
            signature = fh.read()
        with open(pub_path, "rb") as fh:
            spki = fh.read()
    if not spki.startswith(ED25519_SPKI_PREFIX) or len(spki) != 44:
        print("error: key is not Ed25519", file=sys.stderr)
        return 1
    manifest["signature"] = base64.b64encode(signature).decode("ascii")
    manifest["publicKey"] = base64.b64encode(spki[12:]).decode("ascii")
    out = args.output or args.package
    with open(out, "w", encoding="utf-8") as fh:
        json.dump(package, fh, indent=2)
        fh.write("\n")
    print(f"signed {out} (Ed25519 over id@version + integrity)")
    return 0


def verify_signature(manifest):
    """Returns unsigned | verified | invalid | unsupported."""
    if not manifest.get("signature") or not manifest.get("publicKey"):
        return "unsigned"
    exe = shutil.which("openssl")
    if not exe:
        return "unsupported"
    try:
        signature = base64.b64decode(manifest["signature"])
        raw_key = base64.b64decode(manifest["publicKey"])
    except (ValueError, TypeError):
        return "invalid"
    if len(raw_key) != 32:
        return "invalid"
    with tempfile.TemporaryDirectory() as tmp:
        payload_path = os.path.join(tmp, "payload.txt")
        sig_path = os.path.join(tmp, "sig.bin")
        pub_path = os.path.join(tmp, "pub.der")
        with open(payload_path, "wb") as fh:
            fh.write(canonical_payload(manifest).encode("utf-8"))
        with open(sig_path, "wb") as fh:
            fh.write(signature)
        with open(pub_path, "wb") as fh:
            fh.write(ED25519_SPKI_PREFIX + raw_key)
        proc = subprocess.run(
            [exe, "pkeyutl", "-verify", "-pubin", "-inkey", pub_path,
             "-keyform", "DER", "-rawin", "-in", payload_path,
             "-sigfile", sig_path],
            capture_output=True, text=True)
    return "verified" if proc.returncode == 0 else "invalid"


def cmd_inspect(args):
    data = load_json(args.package)
    if not is_package(data):
        print("error: not a plugin package", file=sys.stderr)
        return 1
    manifest = data["manifest"]
    errors = validate_package(data)
    print(f"id:          {manifest.get('id')}")
    print(f"name:        {manifest.get('name')} {manifest.get('version')}")
    print(f"author:      {manifest.get('author')}")
    print(f"category:    {manifest.get('category')}")
    print(f"platforms:   {', '.join(manifest.get('platforms', []))}")
    print(f"permissions: {', '.join(manifest.get('permissions', []))}")
    print(f"license:     {manifest.get('license')}")
    print(f"integrity:   {manifest.get('integrity')}")
    print(f"code bytes:  {len(data['code'].encode('utf-8'))}")
    print(f"signature:   {verify_signature(manifest)}")
    print(f"valid:       {'yes' if not errors else 'no (' + ', '.join(errors) + ')'}")
    return 0 if not errors else 1


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="safephone plugin",
        description="SafePhone BD plugin SDK CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("init", help="scaffold a new plugin project")
    p.add_argument("directory")
    p.add_argument("--id", default="com.example.my-plugin")
    p.add_argument("--name", default="My Plugin")
    p.add_argument("--description", default="A SafePhone BD plugin.")
    p.add_argument("--author", default="Your Name")
    p.add_argument("--category", default="security-scanner",
                   choices=sorted(CATEGORIES))
    p.add_argument("--license", default="MIT")
    p.set_defaults(fn=cmd_init)

    p = sub.add_parser("validate", help="validate manifest or package")
    p.add_argument("path")
    p.set_defaults(fn=cmd_validate)

    p = sub.add_parser("test", help="contract-test a plugin project/package")
    p.add_argument("path")
    p.set_defaults(fn=cmd_test)

    for name, fn, help_text in (
            ("build", cmd_build, "build a package JSON with integrity hash"),
            ("package", cmd_package, "build and round-trip verify a package")):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("path")
        p.add_argument("-o", "--output")
        p.set_defaults(fn=fn)

    p = sub.add_parser("keygen", help="generate an Ed25519 signing key")
    p.add_argument("--out", dest="output", default="plugin-signing-key.pem")
    p.set_defaults(fn=cmd_keygen)

    p = sub.add_parser("sign", help="sign a package with an Ed25519 key")
    p.add_argument("package")
    p.add_argument("--key", required=True)
    p.add_argument("-o", "--output")
    p.set_defaults(fn=cmd_sign)

    p = sub.add_parser("inspect", help="inspect a package")
    p.add_argument("package")
    p.set_defaults(fn=cmd_inspect)

    args = parser.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
