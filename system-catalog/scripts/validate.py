#!/usr/bin/env python3
"""Validate a raw catalog against the schema. Uses jsonschema if present,
otherwise minimal structural checks. Exit 0 = valid."""
import json, sys

DOC, SCHEMA = sys.argv[1], sys.argv[2]
try:
    doc = json.load(open(DOC))
except Exception as e:
    sys.exit(f"VALIDATION FAILED: {DOC}: {e}")
schema = json.load(open(SCHEMA))

try:
    import jsonschema
    try:
        jsonschema.validate(doc, schema)
        print(f"VALID: {DOC} ({len(doc.get('components', []))} components, "
              f"{len(doc.get('services', []))} services, "
              f"{len(doc.get('collection_gaps', []))} gaps)")
        sys.exit(0)
    except jsonschema.ValidationError as e:
        sys.exit(f"VALIDATION FAILED: {e.json_path}: {e.message}")
except ImportError:
    pass

# stdlib fallback checks
errors = []
for key in ("host", "collected_at", "os", "components", "services",
            "hardening", "collection_gaps"):
    if key not in doc:
        errors.append(f"missing key: {key}")
for i, c in enumerate(doc.get("components", [])):
    if not str(c.get("purl", "")).startswith("pkg:"):
        errors.append(f"components[{i}]: purl must start with 'pkg:'")
for i, s in enumerate(doc.get("services", [])):
    if not isinstance(s.get("port"), int):
        errors.append(f"services[{i}]: port must be integer")
    if s.get("exposure") not in ("internet", "lan", "local", None):
        errors.append(f"services[{i}]: bad exposure {s.get('exposure')!r}")
if errors:
    sys.exit("VALIDATION FAILED:\n- " + "\n- ".join(errors))
print(f"VALID (basic checks): {DOC}")
