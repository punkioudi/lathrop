#!/usr/bin/env python3
"""Score and bucket matched vulnerabilities by exposure and CVSS.

Usage: prioritize.py data/vulns.merged.json data/catalog.json \
       --config config/priorities.json [--kev-cache data/kev_cache.json] \
       --out data/vulns.prioritized.json

priority = cvss x exposure_weight; KEV-listed -> forced 'urgent'.
Exposure of a component comes from the service that uses it.
"""
import argparse, json, pathlib, sys
from datetime import datetime, timezone

# widest-exposure aggregation and report ordering. 'unknown' (installed, not
# serving a port) ranks below 'lan' so truncation never hides the findings that
# are actually reachable - the report is ordered by exposure, not by score.
RANK = {"internet": 3, "lan": 2, "unknown": 1, "local": 0}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("vulns")
    ap.add_argument("catalog")
    ap.add_argument("--config", required=True)
    ap.add_argument("--kev-cache", default=None)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    data = json.loads(pathlib.Path(args.vulns).read_text())
    catalog = json.loads(pathlib.Path(args.catalog).read_text())
    cfg = json.loads(pathlib.Path(args.config).read_text())

    # purl -> widest exposure and the services that use it
    exposure, svc_by_purl = {}, {}
    for svc in catalog.get("services", []):
        comp, exp = svc.get("component"), svc.get("exposure", "unknown")
        if comp:
            cur = exposure.get(comp, "local")
            if RANK.get(exp, 2) > RANK.get(cur, 1):
                exposure[comp] = exp
            svc_by_purl.setdefault(comp, []).append(
                {"port": svc.get("port"), "bind": svc.get("bind"),
                 "proto": svc.get("proto"), "exposure": exp,
                 "process": svc.get("process")})
    for m in data["matches"]:
        m.setdefault("exposure", exposure.get(m["purl"],
                       exposure_by_location(catalog).get(m.get("location"),
                       cfg.get("default_exposure", "unknown"))))
        # the report needs to name the port a finding is listening on
        if not m.get("services") and m["purl"] in svc_by_purl:
            m["services"] = svc_by_purl[m["purl"]]

    weights = cfg["exposure_weights"]
    thr = cfg["level_thresholds"]
    items = []
    for m in data["matches"]:
        w = weights.get(m["exposure"], weights.get("unknown", 1.2))
        for v in m["vulns"]:
            cvss = v.get("cvss_score") or 5.0
            score = round(cvss * w, 2)
            level = ("urgent" if v.get("kev") else
                     "high" if score >= thr["high"] else
                     "medium" if score >= thr["medium"] else
                     "low")
            if score >= thr["urgent"]:
                level = "urgent"
            items.append({**m, "vuln": v, "cvss": cvss,
                          "priority_score": score, "level": level})

    kev_cves = set()
    if args.kev_cache and pathlib.Path(args.kev_cache).exists():
        kev_cves = set(json.loads(pathlib.Path(args.kev_cache).read_text())
                       .get("cves", []))
    for it in items:
        if it["vuln"].get("cve") in kev_cves:
            it["vuln"]["kev"] = True
            it["level"] = "urgent"

    order = {"urgent": 0, "high": 1, "medium": 2, "low": 3}
    # KEV first inside a level: the report promises "exploited in the wild" at
    # the top, and truncation must never drop those items for a higher score.
    items.sort(key=lambda i: (order[i["level"]],
                              0 if i["vuln"].get("kev") else 1,
                              RANK.get(i["exposure"], 2) * -1,
                              -i["priority_score"]))
    items = items[:cfg.get("max_items_in_report", 200)]

    counts = {lvl: sum(1 for i in items if i["level"] == lvl)
              for lvl in order}
    result = {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "host": catalog.get("host"),
              "counts": counts,
              "collection_gaps": data.get("collection_gaps", []),
              "items": items}
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2))
    print(f"OK: {len(items)} advisory items "
          f"(urgent={counts['urgent']} high={counts['high']} "
          f"medium={counts['medium']} low={counts['low']}) -> {args.out}")


def exposure_by_location(catalog):
    """Widest exposure seen inside a container location -> that location."""
    res = {}
    for svc in catalog.get("services", []):
        loc = svc.get("location")
        exp = svc.get("exposure", "unknown")
        if loc and RANK.get(exp, 2) > RANK.get(res.get(loc, "local"), 1):
            res[loc] = exp
    return res


if __name__ == "__main__":
    main()
