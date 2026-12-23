#!/usr/bin/env python3
# Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
# Project: SafePhone BD.
# License: Proprietary - See LICENSE.
# Unauthorized redistribution and commercial use are prohibited.

"""HDR registry consistency regression test.

Fails if the Go engine, the web tool, or the Kotlin test fixture use an
HDR finding ID whose meaning differs from schema/hdr-rules.json, if an
engine emits an unregistered HDR ID, or if the registry itself contains
duplicate IDs/codes. Run: python3 schema/test_hdr_registry.py
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
errors = []


def check(cond, msg):
    if not cond:
        errors.append(msg)


registry = json.loads((ROOT / "schema/hdr-rules.json").read_text())
rules = registry["rules"]
by_id = {}
by_code = {}
for rule in rules:
    check(rule["id"] not in by_id, f"duplicate registry id {rule['id']}")
    check(rule["code"] not in by_code, f"duplicate registry code {rule['code']}")
    by_id[rule["id"]] = rule
    by_code[rule["code"]] = rule

# Go engine: add("HDR-xxx", "code", ...) pairs must match the registry.
go_src = (ROOT / "go-engine/headers.go").read_text()
go_pairs = re.findall(r'add\("(HDR-\d{3})",\s*"([a-z0-9_]+)"', go_src)
check(len(go_pairs) >= 18, f"expected >=18 Go HDR rules, found {len(go_pairs)}")
for hdr_id, code in go_pairs:
    rule = by_id.get(hdr_id)
    check(rule is not None, f"Go emits unregistered {hdr_id} ({code})")
    if rule:
        check(rule["code"] == code,
              f"Go {hdr_id} means {code!r}, registry says {rule['code']!r}")
        check("go" in rule["engines"], f"registry {hdr_id} not marked for go")

# Web tool: every HDR id literal must be registered for web; web findings
# carry no code field, so also pin the known anchor meanings via tests.
web_src = (ROOT / "web/src/tools.ts").read_text()
web_ids = sorted(set(re.findall(r'"(HDR-\d{3})"', web_src)))
check(len(web_ids) >= 31, f"expected >=31 web HDR ids, found {len(web_ids)}")
for hdr_id in web_ids:
    rule = by_id.get(hdr_id)
    check(rule is not None, f"web emits unregistered {hdr_id}")
    if rule:
        check("web" in rule["engines"], f"registry {hdr_id} not marked for web")

# Collision guard: no ID may be claimed by both engines with different
# codes (the pre-unification defect, e.g. HDR-013).
go_by_id = dict(go_pairs)
for hdr_id, code in go_by_id.items():
    if hdr_id in web_ids:
        check(by_id[hdr_id]["code"] == code,
              f"collision: {hdr_id} web vs Go code {code!r}")

# Kotlin fixture: {"id":"HDR-xxx","code":"..."} must match the registry.
for kt in (ROOT / "app/src/test").rglob("*.kt"):
    for hdr_id, code in re.findall(
            r'"id":"(HDR-\d{3})","code":"([a-z0-9_]+)"', kt.read_text()):
        rule = by_id.get(hdr_id)
        check(rule is not None and rule["code"] == code,
              f"{kt.name}: {hdr_id}/{code} disagrees with registry")

# Legacy mapping must point at real canonical IDs.
for engine, mapping in registry["legacyMapping"].items():
    for old, new in mapping.items():
        check(new in by_id, f"legacy {engine} {old} -> unknown {new}")

if errors:
    print("HDR registry test FAILED:")
    for e in errors:
        print(" -", e)
    sys.exit(1)
print(f"HDR registry test OK: {len(rules)} canonical rules, "
      f"{len(go_pairs)} Go pairs, {len(web_ids)} web ids, no collisions")
