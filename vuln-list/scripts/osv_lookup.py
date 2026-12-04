#!/usr/bin/env python3
"""One targeted OSV lookup - verifies a single component without spending search quota.

Usage: osv_lookup.py <ecosystem> <package> <installed-version>
       [--cache data/osv_cache.json] [--kev-cache data/kev_cache.json]
       [--limit 25] [--purl pkg:docker/nginx@sha256:...]

Examples:
  osv_lookup.py Ubuntu linux 7.0.0-44.44
  osv_lookup.py Ubuntu systemd 259.9-0ubuntu0.1
  osv_lookup.py npm fastify 4.2.0

Shares data/osv_cache.json (and its simplified, filtered record format) with
match_vulns.py: a component the Step 2b sweep already answered is free, and a
component answered here is already cached for the next sweep. Only advisories
whose version ranges contain the installed version are reported - the same
applicability logic the sweep uses, so the answer is not softer here.

Exit code 0 always (no findings is a valid answer); 2 on a query failure.
"""
import argparse, json, pathlib, sys, urllib.error

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from lib_versions import style_for                             # noqa: E402
from match_vulns import (get_kev, http_json, load_json,        # noqa: E402
                         simplify_osv, OSV_URL)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("ecosystem")
    ap.add_argument("package")
    ap.add_argument("version")
    ap.add_argument("--cache", default="data/osv_cache.json")
    ap.add_argument("--kev-cache", default="data/kev_cache.json")
    ap.add_argument("--limit", type=int, default=25)
    ap.add_argument("--purl", default=None,
                    help="query by purl instead (Pack/docker ecosystems)")
    args = ap.parse_args()

    if args.purl:
        query = {"package": {"purl": args.purl}}
    else:
        query = {"package": {"name": args.package, "ecosystem": args.ecosystem,
                             "version": args.version}}
    style = style_for(args.ecosystem)

    cache = load_json(args.cache, {}) or {}
    if cache.get("__schema__") != 3:          # match_vulns.py format
        cache, cache["__schema__"] = {}, 3
    kev = get_kev(args.kev_cache)
    key = json.dumps(query, sort_keys=True)
    queried = 0
    if key not in cache:
        try:
            resp = http_json(OSV_URL, query)
        except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
                OSError) as e:
            print(f"error: OSV query failed: {e}", file=sys.stderr)
            sys.exit(2)
        cache[key] = simplify_osv(resp.get("vulns", []), kev, args.version, style)
        queried = 1

    hits, filtered = cache[key]
    if args.cache:
        pathlib.Path(args.cache).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(args.cache).write_text(json.dumps(cache))

    print(json.dumps({"ecosystem": args.ecosystem, "package": args.package,
                      "installed": args.version, "queried_advisories":
                      len(hits) + filtered, "applicable": len(hits),
                      "vulns": hits[:args.limit]}, indent=2))
    print(f"# {len(hits)} advisories apply to {args.package} {args.version} "
          f"({args.ecosystem}); {filtered} ruled out by version; "
          f"{sum(1 for h in hits if h['kev'])} in CISA KEV; "
          f"{'live OSV query' if queried else 'cache hit'}", file=sys.stderr)


if __name__ == "__main__":
    main()
