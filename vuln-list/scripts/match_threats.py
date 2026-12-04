#!/usr/bin/env python3
"""Intersect the threat feed (data/threats.json) with the machine (catalog.json).

Usage: match_threats.py data/catalog.json data/threats.json --out data/vulns.raw.json \
       [--config config/threat_feeds.json]

Offline and deterministic: no network. The feed was built by fetch_threats.py.

Three matching tiers, each labelled so the report never overstates confidence:
  exact - ecosystem + package name + version inside a vulnerable range
  cpe   - NVD CPE product matched to a component/service, version bounds checked
  name  - CISA KEV vendor/product text matched to a component/service; unverifiable
          by version alone, so it is flagged needs_verification for Step 3.

Output keeps the schema the rest of the pipeline already reads:
  {matches: [{purl, source, location, vulns: [...]}], unmapped: [...], ...}
"""
import argparse, json, pathlib, re, sys
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from lib_purl import parse_purl                        # noqa: E402
from lib_versions import (range_contains, cpe_range_check, style_for)  # noqa: E402

RANK = {"internet": 3, "lan": 2, "local": 1, "unknown": 2}

# GHSA / CPE ecosystem label -> purl type
ECO_TO_PURL = {"npm": "npm", "pip": "pypi", "pypi": "pypi", "go": "golang",
               "golang": "golang", "rubygems": "gem", "crates.io": "cargo",
               "cargo": "cargo", "maven": "maven", "nuget": "nuget",
               "hex": "hex", "composer": "composer", "packagist": "composer",
               "hackage": "hackage", "pub": "pub", "swift": "swift",
               "debian": "deb", "ubuntu": "deb", "alpine": "apk",
               "redhat": "rpm", "conan": "generic"}

SUFFIXES = ("-server", "-daemon", "-client", "-common", "-utils", "-tools",
            "-bin", "-core", "-headless", "-dev", "-data", "-dbgsym", "-all",
            "-source", "-docs", "-extra", "-light", "-esr")


def canon(s):
    s = (s or "").lower().replace("_", "-").replace(" ", "-")
    return re.sub(r"-+", "-", s).strip("-")


def loose(s):
    """One suffix-insensitive step: openssh-server -> openssh, firefox-esr -> firefox.
    Deliberately single-pass: stripping every suffix ('linux-tools-common' ->
    'linux') invents matches, which is worse than missing one."""
    k = canon(s)
    k = re.sub(r"-\d+(\.\d+)*$", "", k)
    for suf in SUFFIXES:
        if k.endswith(suf) and len(k) > len(suf) + 2:
            return k[: -len(suf)]
    return k


class Index:
    def __init__(self, catalog):
        self.comps = []
        self.by_eco_name = {}
        self.by_eco_loose = {}
        self.by_name = {}
        self.by_loose = {}
        self.exposure = {}
        self.by_process = {}          # service process name -> component
        for c in catalog.get("components", []):
            purl = c.get("purl")
            if not purl:
                continue
            p = parse_purl(purl)
            if not p:
                self.comps.append({"purl": purl, "name": purl, "version": None,
                                   "type": "unknown", "ecosystem": None,
                                   "source": c.get("source"),
                                   "location": c.get("location", "host"),
                                   "unparseable": True})
                continue
            eco = self.ecosystem(p)
            item = {"purl": purl, "name": p["name"], "version": p["version"],
                    "type": p["type"], "ecosystem": eco,
                    "source": c.get("source"),
                    "location": c.get("location", "host")}
            self.comps.append(item)
            self.by_eco_name.setdefault((eco, canon(p["name"])), []).append(item)
            self.by_eco_loose.setdefault((eco, loose(p["name"])), []).append(item)
            self.by_name.setdefault(canon(p["name"]), []).append(item)
            self.by_loose.setdefault(loose(p["name"]), []).append(item)
        by_purl = {c["purl"]: c for c in self.comps}
        for svc in catalog.get("services", []):
            comp, exp = svc.get("component"), svc.get("exposure", "unknown")
            if comp:
                cur = self.exposure.get(comp, "local")
                if RANK.get(exp, 2) > RANK.get(cur, 1):
                    self.exposure[comp] = exp
                target = by_purl.get(comp)
                proc = canon(svc.get("process"))
                if target and proc:
                    self.by_process.setdefault(proc, target)
                    self.by_loose.setdefault(loose(svc.get("process")), []).append(target)
                    self.by_name.setdefault(proc, []).append(target)

    @staticmethod
    def ecosystem(p):
        qual = (p.get("qualifiers") or {}).get("distro", "")
        if p["type"] == "deb":
            return qual.split("-")[0].lower() if qual else (p["namespace"] or "deb")
        if p["type"] == "apk":
            return "alpine"
        return p["type"]

    def by_service(self, catalog):
        """Components referenced by a listening service."""
        out = {}
        for svc in catalog.get("services", []):
            comp = svc.get("component")
            if comp:
                out.setdefault(comp, []).append(
                    {"port": svc.get("port"), "bind": svc.get("bind"),
                     "exposure": svc.get("exposure"), "process": svc.get("process")})
        return out


def threat_eco(a):
    """Feed ecosystem label -> purl type. Accepts an affected-entry dict
    ({"ecosystem": "npm", ...}) or a bare label ("npm")."""
    eco = (a.get("ecosystem") if isinstance(a, dict) else a) or ""
    eco = eco.lower()
    return ECO_TO_PURL.get(eco, eco)


def is_kernel(name):
    k = canon(name).replace("@", "-")
    return "linux-kernel" in k or "linux_kernel" in k or k in ("kernel", "linux")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("catalog")
    ap.add_argument("threats")
    ap.add_argument("--config", default="config/threat_feeds.json")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    catalog = json.loads(pathlib.Path(args.catalog).read_text())
    feed = json.loads(pathlib.Path(args.threats).read_text())
    cfg = json.loads(pathlib.Path(args.config).read_text()).get("match", {})
    max_name = cfg.get("max_name_matches", 120)
    min_len = cfg.get("min_name_len", 4)

    idx = Index(catalog)
    services = idx.by_service(catalog)
    hits = {}            # purl -> list of vuln dicts
    stats = {"exact": 0, "cpe": 0, "name": 0, "not_affected": 0,
             "name_overflow": 0}
    unmatched_threats = []
    uncheckable = []
    name_matches = 0

    for t in feed.get("threats", []):
        cve = t.get("cve") or t["id"]
        found = False
        affected = t.get("affected") or [{}]

        # --- tier 1: ecosystem + package + version range (mechanical)
        for a in affected:
            if a.get("kind") != "ecosystem" or not a.get("package"):
                continue
            eco = threat_eco(a)
            name = canon(a["package"])
            comps = idx.by_eco_name.get((eco, name)) or \
                idx.by_eco_loose.get((eco, loose(a["package"]))) or []
            style = style_for(a.get("ecosystem") or eco)
            rng = a.get("range")
            for c in comps:
                inside = range_contains(c["version"], rng, style)
                if inside is True:
                    add(hits, c, vuln(t, a, c, "exact",
                                      fixed=a.get("fixed"),
                                      note=f"{name} {c['version']} is inside "
                                          f"'{rng}' ({a.get('ecosystem')})"))
                    stats["exact"] += 1
                    found = True
                elif inside is False:
                    stats["not_affected"] += 1
                else:
                    add(hits, c, vuln(t, a, c, "ecosystem-unranged",
                                      fixed=a.get("fixed"),
                                      note=f"ecosystem+name match, no usable "
                                          f"version range in the feed"))
                    stats["exact"] += 1
                    found = True

        # --- tier 2: NVD CPE product -> component / service, version bounds
        for a in affected:
            if a.get("kind") != "cpe":
                continue
            prod = a.get("product") or ""
            if len(canon(prod)) < min_len and not is_kernel(prod):
                continue
            comps = lookup(idx, prod)
            if is_kernel(prod):
                comps = [c for c in idx.comps if is_kernel(c["name"])
                         or c["type"] == "linux-kernel"] + comps
            for c in comps:
                if name_matches >= max_name:
                    stats["name_overflow"] += 1
                    continue
                name_matches += 1
                style = "dpkg" if c["type"] == "deb" else style_for(c["ecosystem"])
                checked = cpe_range_check(c["version"], a.get("start_including"),
                                          a.get("start_excluding"),
                                          a.get("end_including"),
                                          a.get("end_excluding"), style)
                if checked is False:
                    stats["not_affected"] += 1
                    continue
                conf = "cpe-versioned" if checked else "cpe-name"
                add(hits, c, vuln(t, a, c, conf,
                                  note=f"CPE product '{prod}' matched component "
                                       f"'{c['name']}'"
                                       + (f" (version bounds checked against "
                                          f"{c['version']})" if checked else
                                          " (CPE version space not comparable)")))
                stats["cpe"] += 1
                found = True

        # --- tier 3: CISA KEV vendor/product text -> component / service
        if not found:
            products = [p for p in (t.get("products") or [])
                        if len(canon(p)) >= min_len]
            for prod in products[:12]:
                comps = ([c for c in idx.comps if is_kernel(c["name"])]
                         if is_kernel(prod) else []) + lookup(idx, prod)
                for c in comps:
                    if name_matches >= max_name:
                        stats["name_overflow"] += 1
                        continue
                    name_matches += 1
                    add(hits, c, vuln(t, {}, c, "name-only",
                                      note=f"KEV product text '{prod}' matched "
                                           f"component '{c['name']}' - version "
                                           f"not checked"))
                    stats["name"] += 1
                    found = True
        if not found:
            rec = {"cve": cve, "kev": t.get("kev", False),
                   "cvss_score": t.get("cvss_score"),
                   "products": (t.get("products") or [])[:6],
                   "summary": (t.get("summary") or "")[:160],
                   "source_url": (t.get("source_urls")
                                  or [t.get("source_url")])[0]}
            if t.get("analyzed", True) and (t.get("products") or t.get("affected")):
                unmatched_threats.append(rec)
            else:
                # feed item with no machine-readable affected data: the script
                # cannot prove it does not apply, so it must not disappear.
                rec["reason"] = "no CPE / package data in the feed"
                uncheckable.append(rec)

    # ---------------- assemble output (schema shared with prioritize.py)
    matches = []
    for c in idx.comps:
        v = hits.get(c["purl"])
        if not v:
            continue
        v.sort(key=lambda x: (x["kev"], x.get("cvss_score") or 0), reverse=True)
        m = {"purl": c["purl"], "source": c["source"],
             "location": c["location"],
             "services": services.get(c["purl"], []),
             "vulns": v}
        if c["purl"] in idx.exposure:      # only when known: prioritize fills the rest
            m["exposure"] = idx.exposure[c["purl"]]
        matches.append(m)
    matches.sort(key=lambda m: (RANK.get(m.get("exposure"), 0), len(m["vulns"])),
                 reverse=True)

    covered_ecos = set()
    for t in feed.get("threats", []):
        for a in t.get("affected") or []:
            if a.get("kind") == "ecosystem":
                covered_ecos.add(threat_eco(a.get("ecosystem") or ""))
    unmapped = []
    for c in idx.comps:
        if c["purl"] in hits:
            continue
        if c.get("unparseable") or c["type"] in ("generic", "rpm", "linux-kernel") \
                or c["ecosystem"] not in covered_ecos:
            svc = services.get(c["purl"], [])
            unmapped.append({"purl": c["purl"], "name": c["name"],
                             "version": c["version"],
                             "reason": ("unparseable purl" if c.get("unparseable")
                                        else cfg.get("unmapped_note",
                                                     "no feed coverage")),
                             "exposure": idx.exposure.get(c["purl"], "unknown"),
                             "listening_services": [s["port"] for s in svc]})
    unmapped.sort(key=lambda u: (RANK.get(u["exposure"], 0),
                                 1 if u["listening_services"] else 0,
                                 1 if is_kernel(u["name"]) else 0,
                                 u["name"]), reverse=True)
    max_unmapped = cfg.get("max_unmapped", 400)
    unmapped_total = len(unmapped)
    unmapped = unmapped[:max_unmapped]

    feed_gaps = [f"feed {k}: {v.get('error')}" for k, v in
                 (feed.get("sources") or {}).items() if not v.get("ok")]
    result = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "catalog_host": catalog.get("host"),
        "catalog_collected_at": catalog.get("collected_at"),
        "components_scanned": len(idx.comps),
        "feed": {"generated_at": feed.get("generated_at"),
                 "threats_scanned": feed.get("threat_count"),
                 "kev_cves_in_window": feed.get("kev_cve_count"),
                 "sources": feed.get("sources"),
                 "matched_threats": sum(1 for t in feed.get("threats", [])
                                        if (t.get("cve") or t["id"]) in
                                        {x["cve"] for m in matches for x in m["vulns"]}),
                 "threats_not_applicable": len(unmatched_threats),
                 "threats_uncheckable": len(uncheckable),
                 "unmapped_total": unmapped_total,
                 "tiers": stats},
        "matches": matches,
        "unmapped": unmapped,
        "threats_not_applicable": unmatched_threats[:50],
        "threats_uncheckable": uncheckable[:50],
        "feed_gaps": feed_gaps,
        "collection_gaps": catalog.get("collection_gaps", []),
    }
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2))
    print(f"OK: {len(matches)} components hit by the feed "
          f"(exact={stats['exact']} cpe={stats['cpe']} name={stats['name']}), "
          f"{len(unmapped)} components without feed coverage, "
          f"{len(unmatched_threats)} threats do not apply, "
          f"{len(uncheckable)} threats have no matchable data -> {args.out}")
    if feed_gaps:
        print("feed gaps: " + "; ".join(feed_gaps))


def add(hits, comp, v):
    """Attach a threat to a component; keep the best-confidence view per CVE."""
    lst = hits.setdefault(comp["purl"], [])
    RANKC = {"exact": 3, "cpe-versioned": 2, "ecosystem-unranged": 2,
             "cpe-name": 1, "name-only": 0}
    for i, old in enumerate(lst):
        if old["cve"] == v["cve"]:
            if RANKC.get(v["match_confidence"], 0) > RANKC.get(old["match_confidence"], 0):
                lst[i] = v
            return
    lst.append(v)


def lookup(idx, name):
    k, lk = canon(name), loose(name)
    seen, out = set(), []
    for comp in (idx.by_name.get(k, []) + idx.by_loose.get(lk, [])
                 + idx.by_loose.get(k, [])):
        if comp["purl"] not in seen:
            seen.add(comp["purl"])
            out.append(comp)
    return out


def vuln(t, affected, comp, confidence, fixed=None, note=""):
    fx = fixed or affected.get("fixed")
    return {"osv_id": t.get("id"), "cve": t.get("cve") or t["id"],
            "aliases": [t.get("id")] if t.get("id") != t.get("cve") else [],
            "summary": (t.get("summary") or "")[:200],
            "cvss_score": t.get("cvss_score"),
            "cvss_vector": t.get("cvss_vector"),
            "fixed": [fx] if fx else [],
            "kev": t.get("kev", False),
            "kev_date": t.get("kev_date"),
            "ransomware": t.get("ransomware", False),
            "published": t.get("published"),
            "source": t.get("source"),
            "source_url": (t.get("source_urls") or [t.get("source_url")])[0],
            "source_urls": t.get("source_urls") or [t.get("source_url")],
            "match_confidence": confidence,
            "needs_verification": confidence not in ("exact",),
            "match_note": note,
            "installed": comp.get("version")}


if __name__ == "__main__":
    main()
