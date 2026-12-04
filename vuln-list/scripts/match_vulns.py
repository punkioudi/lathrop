#!/usr/bin/env python3
"""Match catalog.json components against the OSV API; tag CISA KEV CVEs.

Usage: match_vulns.py data/catalog.json --out data/vulns.raw.json \
       [--cache data/osv_cache.json] [--kev-cache data/kev_cache.json]

Stdlib only. Reads catalog, writes matches/unmapped JSON. Network:
api.osv.dev and the CISA KEV feed. Cache files make re-runs cheap/offline.
"""
import argparse, json, pathlib, re, sys, time, urllib.request, urllib.error
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from lib_purl import parse_purl, osv_query, base_ecosystem   # noqa: E402
from lib_cvss import score_from_osv_severity          # noqa: E402
from lib_versions import (events_contains, style_for, at_or_above_newest_fix)  # noqa: E402

OSV_URL = "https://api.osv.dev/v1/query"
KEV_URL = ("https://www.cisa.gov/sites/default/files/"
           "feeds/known_exploited_vulnerabilities.json")


def http_json(url, payload=None, timeout=20):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data,
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "vuln-list/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def load_json(path, default=None):
    p = pathlib.Path(path)
    if p.exists():
        return json.loads(p.read_text())
    return default


def cache_entry(entry):
    """(vulns, dropped) - tolerates records written by older runs."""
    if isinstance(entry, list) and len(entry) == 2 and isinstance(entry[0], list):
        return entry[0], entry[1]
    return [], 0


def version_stub(version):
    """True for versions that carry no real version, e.g. the Ubuntu snap
    meta-packages (firefox 1:1snap1-0ubuntu9.1) and alias packages. Matching
    them against version ranges invents findings, so they are reported as a
    collection gap instead."""
    if not version:
        return True
    return bool(re.search(r"\dsnap\d", version)) or version in ("0", "0.0", "1")


def get_kev(kev_cache_path):
    """Set of CVE IDs exploited in the wild. Cache kept for 1 day."""
    cache = load_json(kev_cache_path)
    if cache and (time.time() - cache.get("fetched_at", 0) < 86400):
        return set(cache["cves"])
    try:
        kev = http_json(KEV_URL)
        cves = sorted(e["cveID"] for e in kev.get("vulnerabilities", []))
        if kev_cache_path:
            pathlib.Path(kev_cache_path).parent.mkdir(parents=True, exist_ok=True)
            pathlib.Path(kev_cache_path).write_text(json.dumps(
                {"fetched_at": time.time(), "cves": cves}))
        return set(cves)
    except Exception as e:
        print(f"warning: KEV feed unavailable ({e}); continuing without it",
              file=sys.stderr)
        cached = load_json(kev_cache_path) or {}
        return set(cached.get("cves", []))


def applicability(v, version, style):
    """True / False / None - is the installed version inside this advisory?

    None means the version spaces are not comparable; the caller must keep the
    item and label it for verification, never drop it.
    """
    if not version:
        return None
    comparable = False
    for aff in v.get("affected", []):
        for rng in aff.get("ranges", []):
            res = events_contains(version, rng.get("events", []), style)
            if res is True:
                return True
            if res is not None:
                comparable = True
    return False if comparable else None


def simplify_osv(vulns, kev_cves, version=None, style="loose"):
    out, dropped = [], 0
    stub = version_stub(version)
    for v in vulns:
        inside = None if stub else applicability(v, version, style)
        if inside is False:
            dropped += 1          # installed version is outside every range
            continue
        score, vector = score_from_osv_severity(v.get("severity"))
        fixed = []
        for aff in v.get("affected", []):
            for rng in aff.get("ranges", []):
                for ev in rng.get("events", []):
                    if "fixed" in ev:
                        fixed.append(ev["fixed"])
        aliases = v.get("aliases", [])
        cve = next((a for a in aliases if a.startswith("CVE-")), v["id"])
        if style == "dpkg" and inside and at_or_above_newest_fix(
                version, sorted(set(fixed)), style):
            dropped += 1     # distro published a fix this version already has
            continue
        out.append({"osv_id": v["id"], "cve": cve, "aliases": aliases,
                    "summary": (v.get("summary") or "")[:200],
                    "cvss_score": score, "cvss_vector": vector,
                    "fixed": sorted(set(fixed))[-3:],
                    "kev": cve in kev_cves,
                    "match_confidence": "exact" if inside else "ecosystem-unranged",
                    "needs_verification": inside is not True,
                    "match_note": (f"installed {version} is inside a vulnerable "
                                   f"range" if inside else
                                   (f"{version} is a snap/alias stub - no real "
                                    f"version, matching impossible" if stub else
                                    f"version space of {version} not comparable "
                                    f"to the advisory ranges")),
                    "installed": version,
                    "source": "osv",
                    "source_url": f"https://osv.dev/vulnerability/{v['id']}"})
    out.sort(key=lambda x: (x["kev"], x["cvss_score"] or 0), reverse=True)
    return out, dropped


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("catalog")
    ap.add_argument("--out", required=True)
    ap.add_argument("--cache", default="data/osv_cache.json")
    ap.add_argument("--kev-cache", default="data/kev_cache.json")
    ap.add_argument("--max-queries", type=int, default=500)
    ap.add_argument("--max-items-per-component", type=int, default=25)
    ap.add_argument("--flush-every", type=int, default=100,
                    help="write the cache every N queries so an interrupted "
                         "sweep keeps its work")
    args = ap.parse_args()

    catalog = load_json(args.catalog)
    if not catalog:
        sys.exit(f"error: cannot read catalog at {args.catalog}")
    kev_cves = get_kev(args.kev_cache)
    cache = load_json(args.cache, {}) or {}
    cache_ver = cache.get("__schema__")
    if cache_ver != 3:                       # older caches predate the filters
        cache, cache_ver = {}, 3
    cache["__schema__"] = cache_ver

    components = catalog.get("components", [])
    seen, matches, unmapped, queries, filtered = set(), [], [], 0, 0
    for comp in components:
        purl = comp.get("purl")
        if not purl or purl in seen:
            continue
        seen.add(purl)
        parsed = parse_purl(purl) or {}
        style = style_for(parsed.get("type"))
        if version_stub(parsed.get("version")):
            # e.g. Ubuntu snap meta-packages (firefox 1:1snap1-0ubuntu9.1): the
            # real version lives inside the snap, so no version comparison is
            # possible. Emitting advisories here would be invented precision.
            unmapped.append({"purl": purl, "name": parsed.get("name"),
                             "version": parsed.get("version"),
                             "reason": "stub version (snap/alias package) - real "
                                       "version not in the catalog; read it from "
                                       "`snap list` / the app itself"})
            continue
        query, label = osv_query(purl)
        if query is None:
            p = parse_purl(purl) or {}
            unmapped.append({"purl": purl, "name": p.get("name"),
                             "version": p.get("version"), "reason": label})
            continue
        if label == "Pack":  # OSV Pack needs a real query w/ purl
            query = {"package": {"purl": purl}}
        key = json.dumps(query, sort_keys=True)
        if key not in cache:
            if queries >= args.max_queries:
                unmapped.append({"purl": purl, "name": parsed.get("name"),
                                 "version": parsed.get("version"),
                                 "reason": "max-queries reached"})
                continue
            try:
                resp = http_json(OSV_URL, query)
                entry = simplify_osv(resp.get("vulns", []), kev_cves,
                                     parsed.get("version"), style)
                # A release-specific ecosystem that answers with nothing may just
                # mean OSV has no such database line - confirm against the
                # generic ecosystem before concluding "clean".
                if ":" in label and not entry[0]:
                    q2 = {"package": {"name": query["package"]["name"],
                                      "ecosystem": base_ecosystem(label),
                                      "version": query["package"]["version"]}}
                    key2 = json.dumps(q2, sort_keys=True)
                    if key2 not in cache:
                        cache[key2] = simplify_osv(
                            http_json(OSV_URL, q2).get("vulns", []), kev_cves,
                            parsed.get("version"), style)
                        queries += 1
                    if cache[key2][0]:
                        entry = cache[key2]
                cache[key] = entry
            except urllib.error.HTTPError as e:
                if e.code == 429:
                    time.sleep(5)
                    continue  # leave uncached; retried on next run
                cache[key] = ([], 0)
            except Exception as e:
                print(f"warning: OSV query failed for {purl}: {e}",
                      file=sys.stderr)
                cache[key] = ([], 0)
                continue
            queries += 1
            if args.flush_every and queries % args.flush_every == 0:
                pathlib.Path(args.cache).parent.mkdir(parents=True, exist_ok=True)
                pathlib.Path(args.cache).write_text(json.dumps(cache))
                print(f"  ... {queries} queries, {len(matches)} components hit",
                      file=sys.stderr, flush=True)
        vulns, dropped = cache_entry(cache[key])
        filtered += dropped
        if len(vulns) > args.max_items_per_component:
            vulns = vulns[:args.max_items_per_component]
            stub_note = f" (capped at {args.max_items_per_component} of " \
                        f"{len(cache_entry(cache[key])[0])} applicable advisories)"
            if vulns:
                vulns[0] = dict(vulns[0], match_note=vulns[0].get("match_note", "") + stub_note)
        if vulns:
            matches.append({"purl": purl, "source": comp.get("source"),
                            "location": comp.get("location", "host"),
                            "vulns": vulns})

    if args.cache:
        pathlib.Path(args.cache).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(args.cache).write_text(json.dumps(cache))

    result = {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "catalog_host": catalog.get("host"),
              "components_scanned": len(seen),
              "queries_made": queries,
              "filtered_out_of_range": filtered,
              "stub_versions": sorted({u["purl"] for u in unmapped
                                       if (u.get("reason") or "").startswith("stub version")}),
              "matches": matches,
              "unmapped": unmapped,
              "collection_gaps": catalog.get("collection_gaps", [])}
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2))
    print(f"OK: {len(matches)} components with vulns, "
          f"{len(unmapped)} unmapped, {queries} new OSV queries, "
          f"{filtered} advisories not applicable to the installed versions "
          f"-> {args.out}")


if __name__ == "__main__":
    main()
