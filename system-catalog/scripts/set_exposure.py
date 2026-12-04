#!/usr/bin/env python3
"""Apply the model's exposure classifications to the raw catalog.
Usage: set_exposure.py data/catalog.raw.json data/exposure_decisions.json

exposure_decisions.json:
  [{"port": 22, "proto": "tcp", "bind": "0.0.0.0",
    "exposure": "internet", "reason": "router forwards 22443->22"}]
Matching is on (port, proto, bind). Any service left unset after this run
defaults to 'lan' (worst-case rule) and is flagged in collection_gaps.
"""
import json, sys

DOC, PATCH = sys.argv[1], sys.argv[2]
doc = json.load(open(DOC))
patch = json.load(open(PATCH))

key = lambda s: (s["port"], s["proto"], s["bind"])
by_key = {key(s): s for s in doc.get("services", [])}
applied = 0
for p in patch:
    k = (p["port"], p.get("proto", "tcp"), p["bind"])
    s = by_key.get(k)
    if not s:
        sys.exit(f"error: exposure decision matches no service: {p}")
    if p["exposure"] not in ("internet", "lan", "local"):
        sys.exit(f"error: bad exposure for {k}: {p['exposure']!r}")
    s["exposure"] = p["exposure"]
    s["exposure_reason"] = p.get("reason", "")
    applied += 1

defaulted = 0
for s in doc["services"]:
    if s.get("exposure") is None:
        s["exposure"] = "lan"
        s["exposure_reason"] = "defaulted (worst case)"
        defaulted += 1
doc["collection_gaps"].append(
    {"collector": "set_exposure.py",
     "reason": f"{defaulted} services defaulted to exposure=lan"})

json.dump(doc, open(DOC, "w"), indent=1)
print(f"OK: {applied} exposures applied, {defaulted} defaulted to lan")
