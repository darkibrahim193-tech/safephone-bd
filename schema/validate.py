#!/usr/bin/env python3
# Copyright (c) 2026 DARK IBRAHIM. All rights reserved.
# Project: SafePhone BD.
# License: Proprietary - See LICENSE.
# Unauthorized redistribution and commercial use are prohibited.

"""Validate SafePhone BD shared results against schema/result.schema.json.

Pure-stdlib validator for the subset of JSON Schema used by this project
(type, required, properties, items, enum, pattern, min/max, length,
$ref to local $defs). It exists so CI and local checks need no paid or
heavy dependency. It also enforces the evidence-redaction rule: obvious
secret material in evidence/reference fails validation.
"""
import json
import re
import sys
from pathlib import Path

SECRET_PATTERNS = [
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"(?i)\b(?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*[^\s'\"]{4,}"),
]

TYPES = {
    "object": dict, "array": list, "string": str,
    "integer": int, "number": (int, float), "boolean": bool,
}


def check(value, schema, root, path, errors):
    if "$ref" in schema:
        ref = schema["$ref"]
        assert ref.startswith("#/$defs/"), f"unsupported ref {ref}"
        schema = root["$defs"][ref.split("/")[-1]]
    t = schema.get("type")
    if t:
        py = TYPES[t]
        if t == "integer" and isinstance(value, bool):
            errors.append(f"{path}: expected integer")
            return
        if not isinstance(value, py):
            errors.append(f"{path}: expected {t}, got {type(value).__name__}")
            return
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: {value!r} not in {schema['enum']}")
    if isinstance(value, str):
        if "pattern" in schema and not re.search(schema["pattern"], value):
            errors.append(f"{path}: {value!r} does not match {schema['pattern']}")
        if len(value) < schema.get("minLength", 0):
            errors.append(f"{path}: shorter than minLength")
        if len(value) > schema.get("maxLength", 1 << 62):
            errors.append(f"{path}: longer than maxLength")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if value < schema.get("minimum", -1 << 62):
            errors.append(f"{path}: below minimum")
        if value > schema.get("maximum", 1 << 62):
            errors.append(f"{path}: above maximum")
    if isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                errors.append(f"{path}: missing required '{key}'")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for key in value:
                if key not in props:
                    errors.append(f"{path}: unexpected property '{key}'")
        for key, sub in props.items():
            if key in value:
                check(value[key], sub, root, f"{path}.{key}", errors)
    if isinstance(value, list):
        if len(value) > schema.get("maxItems", 1 << 62):
            errors.append(f"{path}: more than maxItems")
        if "items" in schema:
            for i, item in enumerate(value):
                check(item, schema["items"], root, f"{path}[{i}]", errors)


def redaction_errors(doc):
    errors = []
    for i, f in enumerate(doc.get("findings", [])):
        for field in ("evidence",):
            text = f.get(field, "")
            for pat in SECRET_PATTERNS:
                if pat.search(text):
                    errors.append(
                        f"$.findings[{i}].{field}: possible unredacted secret "
                        f"({pat.pattern[:40]}...) — evidence must be redacted")
        ref = f.get("reference", {}).get("value", "")
        if "://" in ref and "@" in ref.split("://", 1)[1].split("/", 1)[0]:
            errors.append(f"$.findings[{i}].reference: URL contains credentials")
    return errors


def validate(doc, schema):
    errors = []
    check(doc, schema, schema, "$", errors)
    if isinstance(doc, dict):
        errors += redaction_errors(doc)
    return errors


def main(argv):
    here = Path(__file__).parent
    schema = json.loads((here / "result.schema.json").read_text())
    targets = argv[1:] or [str(here / "examples" / "url-result.example.json")]
    failed = 0
    for target in targets:
        doc = json.loads(Path(target).read_text())
        errors = validate(doc, schema)
        if errors:
            failed += 1
            print(f"FAIL {target}")
            for e in errors:
                print(f"  {e}")
        else:
            print(f"OK   {target}")
    # Negative self-tests: redaction + missing field must be caught.
    bad = json.loads(json.dumps(
        json.loads((here / "examples" / "url-result.example.json").read_text())))
    bad["findings"][0]["evidence"] = "password=SuperSecret123"
    assert validate(bad, schema), "redaction self-test failed"
    bad2 = {"schemaVersion": "1.0.0"}
    assert validate(bad2, schema), "required-field self-test failed"
    print("OK   validator self-tests (redaction + required fields)")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
