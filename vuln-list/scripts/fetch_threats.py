#!/usr/bin/env python3
"""Fetch the important, currently-relevant vulnerabilities from the internet.

Usage: fetch_threats.py --out data/threats.json [--config config/threat_feeds.json]
       [--cache data/threats_cache.json] [--kev-cache data/kev_cache.json]
       [--sources kev,nvd,ghsa] [--days N] [--offline] [--nvd-key KEY]

Stdlib only. Network (allowlisted):
  CISA KEV feed  https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
  NVD API 2.0    https://services.nvd.nist.gov/rest/json/cves/2.0
  GitHub Advisories https://api.github.com/advisories

This is the feed side of the pipeline: it builds a list of threats, it does NOT
look at the machine. The catalog intersection happens in match_threats.py.
Only CVE identifiers and package names are sent outbound - never package lists.
Every threat keeps its source_url so nothing in the advisory is unverifiable.
"""
import argparse, json, os, pathlib, sys, time, urllib.parse, urllib.request
from datetime import datetime, timedelta, timezone

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from lib_cvss import score_v3                                   # noqa: E402

KEV_URL = ("https://www.cisa.gov/sites/default/files/"
           "feeds/known_exploited_vulnerabilities.json")
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GHSA_URL = "https://api.github.com/advisories"
UA = "vuln-list/0.2 (security advisory; contact: local)"

# purl ecosystems we can match mechanically; GHSA labels are lowercase
GHSA_ECOSYSTEMS = {
    "npm": "npm", "pypi": "pip", "golang": "go", "maven": "maven",
    "gem": "rubygems", "cargo": "crates.io", "nuget": "nuget",
    "hex": "hex", "composer": "composer", "hackage": "hackage",
    "pub": "pub", "swift": "swift", "debian": "debian", "ubuntu": "ubuntu",
    "alpine": "alpine",
}


# ------------------------------------------------------------------ helpers

def http_json(url, headers=None, timeout=30):
    req = urllib.request.Request(url, headers={"User-Agent": UA,
                                               "Accept": "application/json",
                                               **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def load(path, default=None):
    p = pathlib.Path(path) if path else None
    if p and p.exists():
        try:
            return json.loads(p.read_text())
        except json.JSONDecodeError as e:
            sys.exit(f"error: {path} is not valid JSON: {e}")
    return default


def cached_get(cache, url, headers=None, ttl=21600, offline=False, min_gap=0.0):
    """Cached GET. A fresh cache entry skips the network (and the rate limit)."""
    entry = cache.get(url)
    if entry and (time.time() - entry.get("fetched_at", 0) < ttl):
        return entry["body"]
    if offline:
        return None
    if min_gap:
        time.sleep(min_gap)
    body = http_json(url, headers)
    cache[url] = {"fetched_at": time.time(), "body": body}
    return body


def iso(days_ago):
    return (datetime.now(timezone.utc) - timedelta(days=days_ago))


# ------------------------------------------------------------------ sources

def fetch_kev(cfg, cache, offline):
    """CISA Known Exploited Vulnerabilities: exploited in the wild."""
    body = cached_get(cache, KEV_URL, ttl=cfg.get("cache_ttl_s", 21600),
                      offline=offline)
    out = []
    for e in body.get("vulnerabilities", []):
        if iso(cfg.get("kev", {}).get("window_days", 365)).strftime(
                "%Y-%m-%d") > (e.get("dateAdded") or "1970-01-01"):
            continue
        products = [p.strip() for p in re_split(e.get("product", "")) if p]
        out.append({
            "id": e["cveID"], "cve": e["cveID"], "source": "kev",
            "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "summary": f"{e.get('vulnerabilityName', '')} "
                       f"({e.get('vendorProject', '')} / {e.get('product', '')})"
                       f" - {e.get('shortDescription', '')}"[:300],
            "published": e.get("dateAdded"), "kev": True,
            "analyzed": True,
            "kev_date": e.get("dateAdded"), "required_action": e.get("requiredAction"),
            "ransomware": str(e.get("knownRansomwareCampaignUse", "")).lower() == "known",
            "cvss_score": None, "cvss_vector": None,
            "products": products + [e.get("vendorProject", "")],
            "vendors": [e.get("vendorProject", "")],
            "affected": [{"kind": "name", "product": p,
                          "vendor": e.get("vendorProject", "")}
                         for p in products],
        })
    return out, {"count": len(out), "feed_count": body.get("count"),
                 "feed_version": body.get("catalogVersion"),
                 "window_days": cfg.get("kev", {}).get("window_days", 365)}


def fetch_nvd(cfg, cache, offline, api_key):
    """NVD API 2.0: recent CVEs at/above the requested severity."""
    if not api_key:
        print("warning: no NVD API key (env NVD_API_KEY or --nvd-key); "
              "using the unauthenticated rate limit", file=sys.stderr)
    headers = {"key": api_key} if api_key else None
    nvd_cfg = cfg.get("nvd", {})
    window = min(nvd_cfg.get("window_days", 14), 120)
    start = iso(window).strftime("%Y-%m-%dT%H:%M:%S.000")
    end = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")
    per = nvd_cfg.get("results_per_page", 200)
    gap = 0.0 if api_key else nvd_cfg.get("min_interval_s", 6.5)
    out, total, seen = [], 0, 0
    for sev in nvd_cfg.get("severities", ["CRITICAL"]):
        idx, pages = 0, 0
        while True:
            q = urllib.parse.urlencode(
                {"cvssV3Severity": sev, "pubStartDate": start, "pubEndDate": end,
                 "resultsPerPage": per, "startIndex": idx})
            body = cached_get(cache, f"{NVD_URL}?{q}", headers,
                              ttl=cfg.get("cache_ttl_s", 21600), offline=offline,
                              min_gap=gap)
            if body is None:
                break
            total = body.get("totalResults", 0)
            items = body.get("vulnerabilities", [])
            for v in items:
                t = nvd_threat(v)
                if t:
                    out.append(t)
            seen += len(items)
            pages += 1
            idx += per
            if idx >= total or not items or pages >= nvd_cfg.get("max_pages", 5):
                break
    return out, {"count": len(out), "feed_count": total, "fetched": seen,
                 "window_days": window, "severities": nvd_cfg.get("severities")}


def nvd_threat(entry):
    c = entry.get("cve", {})
    score, vector = None, None
    for key, metric in (c.get("metrics") or {}).items():
        for m in metric:
            d = m.get("cvssData", {})
            s = d.get("baseScore")
            if not s:
                continue
            s = float(s)
            if score is None or s > score:
                score, vector = s, d.get("vectorString")
    affected, products, vendors = [], [], []
    for cfgnode in c.get("configurations", []):
        for node in walk_nodes(cfgnode):
            for m in node.get("cpeMatch", []):
                crit = m.get("criteria", "")
                parts = crit.split(":")
                if len(parts) < 6:
                    continue
                vendor, product = parts[3], parts[4]
                affected.append({"kind": "cpe", "cpe": crit, "vendor": vendor,
                                 "product": product,
                                 "start_including": m.get("versionStartIncluding"),
                                 "start_excluding": m.get("versionStartExcluding"),
                                 "end_including": m.get("versionEndIncluding"),
                                 "end_excluding": m.get("versionEndExcluding")})
                products.append(product)
                vendors.append(vendor)
    desc = next((d.get("value", "") for d in c.get("descriptions", [])
                 if d.get("lang", "").startswith("en")), "")
    if not c.get("id"):
        return None
    return {"id": c["id"], "cve": c["id"], "source": "nvd",
            "source_url": f"https://nvd.nist.gov/vuln/detail/{c['id']}",
            "summary": desc[:300], "published": c.get("published"),
            "kev": False, "ransomware": False,
            "analyzed": bool(affected),
            "cvss_score": score, "cvss_vector": vector,
            "products": sorted(set(p for p in products if p and p != "*")),
            "vendors": sorted(set(v for v in vendors if v and v != "*")),
            "affected": affected}


def walk_nodes(node):
    """Yield every leaf node of a NVD config node tree."""
    yield node
    for child in node.get("children", []) or []:
        yield from walk_nodes(child)


def fetch_ghsa(cfg, cache, offline, ecosystems):
    """GitHub Security Advisories: machine-readable ranges for package ecosystems."""
    gcfg = cfg.get("ghsa", {})
    window = gcfg.get("window_days", 30)
    since = iso(window).strftime("%Y-%m-%d")
    out, stats = [], {}
    wanted = {GHSA_ECOSYSTEMS[e]: e for e in ecosystems if e in GHSA_ECOSYSTEMS}
    if not wanted:
        return out, {"count": 0, "skipped": "no package ecosystems in the catalog"}
    for eco in sorted(wanted):
        got, pages = 0, 0
        for sev in gcfg.get("severities", ["critical", "high"]):
            while pages < gcfg.get("max_pages", 3):
                pages += 1
                per = gcfg.get("per_page", 100)
                q = urllib.parse.urlencode(
                    {"ecosystem": eco, "severity": sev, "type": "reviewed",
                     "published": f">{since}", "per_page": per, "page": pages})
                body = cached_get(cache, f"{GHSA_URL}?{q}",
                                  {"X-GitHub-Api-Version": "2022-11-28"},
                                  ttl=cfg.get("cache_ttl_s", 21600),
                                  offline=offline,
                                  min_gap=gcfg.get("min_interval_s", 1.0))
                items = body.get("items") if isinstance(body, dict) else body
                for a in items or []:
                    out.append(ghsa_threat(a, wanted[eco]))
                    got += 1
                if not items or len(items) < per:
                    break
        stats[eco] = got
    return out, {"count": len(out), "per_ecosystem": stats, "window_days": window}


def ghsa_threat(a, purl_type):
    affected = []
    for v in a.get("vulnerabilities", []) or []:
        pkg = v.get("package", {})
        affected.append({"kind": "ecosystem",
                         "ecosystem": (pkg.get("ecosystem") or "").lower(),
                         "purl_type": purl_type,
                         "package": pkg.get("name"),
                         "range": v.get("vulnerable_version_range"),
                         "fixed": v.get("first_patched_version")})
    cvss = a.get("cvss") or {}
    score = cvss.get("score")
    if score is None:
        score = {"critical": 9.0, "high": 7.0}.get(a.get("severity"))
    return {"id": a.get("ghsa_id") or a.get("cve_id"),
            "cve": a.get("cve_id"), "source": "ghsa", "analyzed": bool(affected),
            "source_url": a.get("html_url"),
            "summary": (a.get("severity", "") + " - " +
                        (a.get("summary") or ""))[:300],
            "published": a.get("published_at"), "kev": False, "ransomware": False,
            "cvss_score": score, "cvss_vector": cvss.get("vector_string"),
            "products": sorted({(v.get("package") or "").lower()
                                for v in a.get("vulnerabilities") or []}),
            "vendors": [], "affected": affected}


def re_split(text):
    import re
    return [x for x in re.split(r"[,;/]", text or "") if x.strip()]


# ------------------------------------------------------------------ merge

def merge_threats(threats, max_items):
    """One record per CVE; KEV/NVD/GHSA views of the same CVE are unioned."""
    by_id = {}
    for t in threats:
        key = t.get("cve") or t["id"]
        cur = by_id.get(key)
        if not cur:
            t["sources"] = [t["source"]]
            t["source_urls"] = [t["source_url"]] if t.get("source_url") else []
            by_id[key] = t
            continue
        cur["sources"] = sorted(set(cur["sources"] + [t["source"]]))
        if t.get("source_url") and t["source_url"] not in cur["source_urls"]:
            cur["source_urls"].append(t["source_url"])
        cur["kev"] = cur["kev"] or t.get("kev", False)
        cur["analyzed"] = cur.get("analyzed", False) or t.get("analyzed", False)
        cur["ransomware"] = cur.get("ransomware") or t.get("ransomware", False)
        cur["kev_date"] = cur.get("kev_date") or t.get("kev_date")
        cur["required_action"] = cur.get("required_action") or t.get("required_action")
        if (t.get("cvss_score") or 0) > (cur.get("cvss_score") or 0):
            cur["cvss_score"], cur["cvss_vector"] = t["cvss_score"], t.get("cvss_vector")
        if not cur.get("summary") and t.get("summary"):
            cur["summary"] = t["summary"]
        cur["products"] = sorted(set(cur.get("products", []) + t.get("products", [])))
        cur["vendors"] = sorted(set(cur.get("vendors", []) + t.get("vendors", [])))
        cur["affected"] = merge_affected(cur["affected"], t.get("affected", []))
        cur["source"] = ",".join(cur["sources"])
    items = list(by_id.values())
    items.sort(key=lambda t: (t["kev"], t["ransomware"], t.get("cvss_score") or 0),
               reverse=True)
    return items[:max_items]


def merge_affected(a, b):
    seen, out = set(), []
    for x in list(a) + list(b):
        k = (x.get("kind"), x.get("ecosystem"), x.get("product"),
             x.get("package"), x.get("range"), x.get("cpe"))
        if k not in seen:
            seen.add(k)
            out.append(x)
    return out


# ------------------------------------------------------------------- main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--config", default="config/threat_feeds.json")
    ap.add_argument("--cache", default="data/threats_cache.json")
    ap.add_argument("--kev-cache", default="data/kev_cache.json")
    ap.add_argument("--catalog", default=None,
                    help="catalog.json, used only to pick GHSA ecosystems")
    ap.add_argument("--sources", default="kev,nvd,ghsa")
    ap.add_argument("--days", type=int, default=None, help="override window_days")
    ap.add_argument("--nvd-key", default=os.environ.get("NVD_API_KEY"))
    ap.add_argument("--offline", action="store_true", help="cache only, no network")
    args = ap.parse_args()

    cfg = load(args.config, {}) or {}
    if args.days:
        for k in ("nvd", "ghsa"):
            cfg.setdefault(k, {})["window_days"] = args.days
        cfg.setdefault("kev", {})["window_days"] = max(
            cfg["kev"].get("window_days", 365), args.days)
    cache = load(args.cache, {}) or {}
    wanted = [s.strip() for s in args.sources.split(",") if s.strip()]

    ecosystems = set()
    if args.catalog and pathlib.Path(args.catalog).exists():
        cat = load(args.catalog, {})
        for c in cat.get("components", []):
            purl = c.get("purl", "")
            if purl.startswith("pkg:"):
                ecosystems.add(purl[4:].split("/")[0].lower())

    threats, status, failures = [], {}, []
    for src in wanted:
        try:
            if src == "kev":
                items, st = fetch_kev(cfg, cache, args.offline)
            elif src == "nvd":
                items, st = fetch_nvd(cfg, cache, args.offline, args.nvd_key)
            elif src == "ghsa":
                items, st = fetch_ghsa(cfg, cache, args.offline, ecosystems)
            else:
                failures.append(f"{src}: unknown source")
                continue
            threats += items
            st["ok"] = True
            status[src] = st
        except Exception as e:
            failures.append(f"{src}: {type(e).__name__}: {e}")
            status[src] = {"ok": False, "error": f"{type(e).__name__}: {e}"}
            print(f"warning: source {src} failed: {type(e).__name__}: {e}",
                  file=sys.stderr)

    if all(not s.get("ok") for s in status.values()):
        pathlib.Path(args.cache).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(args.cache).write_text(json.dumps(cache))
        sys.exit("error: every feed failed - " + "; ".join(failures))

    merged = merge_threats(threats, cfg.get("max_threats", 4000))
    kev_cves = sorted({t["cve"] for t in merged if t.get("kev") and t.get("cve")})

    result = {"generated_at": datetime.now(timezone.utc)
              .isoformat(timespec="seconds"),
              "config": {"window_days": {k: cfg.get(k, {}).get("window_days")
                                         for k in ("nvd", "ghsa")},
                         "sources": wanted},
              "sources": status,
              "failures": failures,
              "threat_count": len(merged),
              "kev_cve_count": len(kev_cves),
              "threats": merged}
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2))

    # KEV cache in the layout prioritize.py --kev-cache expects
    if args.kev_cache:
        kev_all = sorted({t["cve"] for t in threats if t.get("kev") and t.get("cve")})
        pathlib.Path(args.kev_cache).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(args.kev_cache).write_text(json.dumps(
            {"fetched_at": time.time(), "cves": kev_all}))

    pathlib.Path(args.cache).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(args.cache).write_text(json.dumps(cache))

    parts = " / ".join(f"{k}={v.get('count', 0)}"
                       f"{' (FAILED)' if not v.get('ok') else ''}"
                       for k, v in status.items())
    print(f"OK: {len(merged)} unique threats ({parts}); "
          f"{len(kev_cves)} KEV CVEs in window -> {args.out}")
    if failures:
        print("feed problems: " + "; ".join(failures))


if __name__ == "__main__":
    main()
