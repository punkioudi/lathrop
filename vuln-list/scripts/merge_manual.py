#!/usr/bin/env python3
"""Merge model-researched manual findings into the OSV match file.

Usage: merge_manual.py data/vulns.raw.json data/manual_vulns.json --out data/vulns.merged.json \
       [--dismissed data/dismissed.json]

Every manual vuln MUST have source_url. Manual items are marked
"source": "manual" so the report can flag them as lower-confidence.

--dismissed removes feed hits that research **refuted** (right product, wrong
version, or not installed). A dismissal needs the same evidence as a finding:
purl, cve, reason, source_url. Refuted items are kept in the output under
`dismissed` so the report shows them and why they are not urgent - silence is
never the record of a check.
"""
import argparse, json, pathlib, sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("raw")
    ap.add_argument("manual")
    ap.add_argument("--out", required=True)
    ap.add_argument("--dismissed", default=None,
                    help="file of research-refuted feed hits to remove")
    args = ap.parse_args()

    raw = json.loads(pathlib.Path(args.raw).read_text())
    manual = json.loads(pathlib.Path(args.manual).read_text())

    known = {m["purl"]: m for m in raw["matches"]}
    added = 0
    for entry in manual:
        purl = entry.get("purl")
        if not purl:
            sys.exit(f"error: manual entry without purl: {entry}")
        for v in entry.get("vulns", []):
            if not v.get("source_url"):
                sys.exit(f"error: manual vuln for {purl} without source_url")
            v.setdefault("osv_id", v.get("cve", "MANUAL"))
            v.setdefault("cve", v.get("osv_id"))
            v.setdefault("cvss_score", 5.0)   # unknown -> medium, flagged unscored
            if isinstance(v.get("fixed"), str):
                v["fixed"] = [v["fixed"]]
            if "cvss_score" not in v:
                v["unscored"] = True
            v["source"] = "manual"
            v.setdefault("kev", False)
        if purl in known:
            existing = {x.get("cve") for x in known[purl]["vulns"]}
            known[purl]["vulns"] += [v for v in entry["vulns"]
                                     if v.get("cve") not in existing]
        else:
            m = {"purl": purl, "source": "manual", "location": "host",
                 "vulns": entry["vulns"]}
            raw["matches"].append(m)
            known[purl] = m
        added += len(entry["vulns"])

    raw["unmapped"] = [u for u in raw.get("unmapped", [])
                       if u["purl"] not in {e["purl"] for e in manual}]

    if args.dismissed:
        p = pathlib.Path(args.dismissed)
        if not p.exists():
            sys.exit(f"error: --dismissed file not found: {args.dismissed}")
        dismissed = []
        for d in json.loads(p.read_text()):
            if not (d.get("purl") and d.get("cve") and d.get("source_url")
                    and d.get("reason")):
                sys.exit(f"error: dismissal needs purl, cve, reason and "
                         f"source_url: {d}")
            dismissed.append(d)
        by_purl = {m["purl"]: m for m in raw["matches"]}
        for d in dismissed:
            m = by_purl.get(d["purl"])
            if m:
                m["vulns"] = [v for v in m["vulns"]
                              if (v.get("cve") or v.get("osv_id")) != d["cve"]]
        raw["matches"] = [m for m in raw["matches"] if m["vulns"]]
        raw["dismissed"] = dismissed
        print(f"dismissed {len(dismissed)} refuted feed hits, "
              "evidence kept in the report")
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(raw, indent=2))
    left = sum(len(m["vulns"]) for m in raw["matches"])
    print(f"OK: merged {added} manual findings, {left} advisory items -> {args.out}")


if __name__ == "__main__":
    main()
