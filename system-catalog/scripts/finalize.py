#!/usr/bin/env python3
"""Finalize: write catalog.json, rotate previous copy, write diff.
Usage: finalize.py data/catalog.raw.json --out data/catalog.json \
       --diff data/catalog.prev.json"""
import argparse, json, os, shutil, sys, time

ap = argparse.ArgumentParser()
ap.add_argument("raw")
ap.add_argument("--out", required=True)
ap.add_argument("--diff", default=None)
ap.add_argument("--diff-out", default=None)
a = ap.parse_args()

doc = json.load(open(a.raw))
if any(s.get("exposure") is None for s in doc.get("services", [])):
    sys.exit("error: some services have exposure=null; run set_exposure.py first")

doc["collected_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
doc["unknowns"] = []  # must have been resolved by step 3

# diff vs previous catalog
prev = json.load(open(a.diff)) if a.diff and os.path.exists(a.diff) else None
diff = None
if prev:
    oldc = {c["purl"]: c for c in prev.get("components", [])}
    newc = {c["purl"]: c for c in doc["components"]}
    ver = lambda c: c["purl"].rsplit("@", 1)[-1]
    common = set(oldc) & set(newc)
    diff = {
        "added": sorted(set(newc) - set(oldc)),
        "removed": sorted(set(oldc) - set(newc)),
        "version_changes": [
            {"purl": p, "old": ver(oldc[p]), "new": ver(newc[p])}
            for p in sorted(common) if ver(oldc[p]) != ver(newc[p])],
        "services_added": sorted(
            {(s["port"], s["proto"], s["exposure"]) for s in doc["services"]} -
            {(s["port"], s["proto"], s["exposure"]) for s in prev.get("services", [])}),
        "services_removed": sorted(
            {(s["port"], s["proto"], s["exposure"]) for s in prev.get("services", [])} -
            {(s["port"], s["proto"], s["exposure"]) for s in doc["services"]}),
    }

os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
if a.diff and os.path.exists(a.out):
    shutil.copy(a.out, a.diff)          # rotate: catalog.json -> catalog.prev.json
json.dump(doc, open(a.out, "w"), indent=1)

diff_out = a.diff_out or os.path.join(os.path.dirname(a.out), "catalog.diff.json")
json.dump(diff, open(diff_out, "w"), indent=1)
print(f"OK: catalog -> {a.out}" + (f", diff -> {diff_out}" if diff else
                                   " (no previous catalog, diff skipped)"))
