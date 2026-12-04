#!/usr/bin/env python3
"""Merge vulnerability match files that share the vulns.raw.json schema.

Usage: merge_vulns.py data/vulns.raw.json data/vulns.osv.json --out data/vulns.scoped.json

The first file is the primary: its feed statistics, unmapped list and
collection gaps are kept. Later files add findings (typically the optional
per-package OSV sweep) and retire `unmapped` entries they actually covered.

Vulns are deduplicated per component by CVE/OSV id; the more trustworthy
record wins (exact > version-checked CPE > name-only), and provenance is
combined so the report can show where each item came from.
"""
import argparse, json, pathlib, sys

CONF_RANK = {"exact": 3, "cpe-versioned": 2, "ecosystem-unranged": 2,
             "cpe-name": 1, "name-only": 0}


def key(v):
    return v.get("cve") or v.get("osv_id") or v.get("source_url")


def better(a, b):
    """Prefer higher match confidence, then CVSS, then KEV."""
    ra = (CONF_RANK.get(a.get("match_confidence"), 1),
          a.get("cvss_score") or 0, bool(a.get("kev")))
    rb = (CONF_RANK.get(b.get("match_confidence"), 1),
          b.get("cvss_score") or 0, bool(b.get("kev")))
    return a if ra >= rb else b


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("primary")
    ap.add_argument("extra", nargs="+")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    primary = json.loads(pathlib.Path(args.primary).read_text())
    for path in args.extra:
        p = pathlib.Path(path)
        if not p.exists():
            sys.exit(f"error: {path} not found")
        extra = json.loads(p.read_text())
        by_purl = {m["purl"]: m for m in primary["matches"]}
        for m in extra.get("matches", []):
            cur = by_purl.get(m["purl"])
            if cur is None:
                primary["matches"].append(m)
                by_purl[m["purl"]] = m
                continue
            known = {key(v): v for v in cur["vulns"]}
            for v in m.get("vulns", []):
                k = key(v)
                if k in known:
                    merged = better(known[k], v)
                    merged["source"] = ",".join(sorted(
                        set((str(known[k].get("source", "")) + "," +
                             str(v.get("source", ""))).split(",")) - {""}))
                    urls = list(dict.fromkeys(
                        (known[k].get("source_urls") or []) +
                        (v.get("source_urls") or [])))
                    merged["source_urls"] = [u for u in urls if u]
                    cur["vulns"] = [merged if x is known[k] else x
                                    for x in cur["vulns"]]
                else:
                    cur["vulns"].append(v)
            covered = {key(v) for v in m.get("vulns", [])}
            cur["vulns"].sort(key=lambda v: (bool(v.get("kev")),
                                             v.get("cvss_score") or 0), reverse=True)
            m["merged_cves"] = sorted(covered)
        # an unmapped component that a later file resolved is no longer unmapped
        resolved = {m["purl"] for m in extra.get("matches", [])}
        primary["unmapped"] = [u for u in primary.get("unmapped", [])
                               if u["purl"] not in resolved]
        seen = {u["purl"] for u in primary["unmapped"]}
        for u in extra.get("unmapped", []):
            if u["purl"] not in seen:
                seen.add(u["purl"])
                primary["unmapped"].append(u)
        primary.setdefault("merged_from", []).append(path)
        # snap/alias stub versions discovered by the sweep are a coverage limit
        stubs = set(primary.get("stub_versions", [])) | set(extra.get("stub_versions", []))
        if stubs:
            primary["stub_versions"] = sorted(stubs)
        g = extra.get("feed", {})
        if g:
            primary.setdefault("merged_feed", {})[path] = {
                "threats_scanned": g.get("threats_scanned"),
                "tiers": g.get("tiers"), "generated_at": g.get("generated_at")}

    primary["matches"].sort(key=lambda m: (len(m["vulns"]), m["purl"]),
                            reverse=True)
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(primary, indent=2))
    n = sum(len(m["vulns"]) for m in primary["matches"])
    print(f"OK: {len(primary['matches'])} components / {n} vuln items, "
          f"{len(primary['unmapped'])} unmapped -> {args.out}")


if __name__ == "__main__":
    main()
