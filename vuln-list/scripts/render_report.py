#!/usr/bin/env python3
"""Render the prioritized advisory as a report a person can act on.

Usage: render_report.py data/vulns.prioritized.json --out data/advisory.md \
       [--context data/vulns.merged.json] [--targets data/update_targets.json]

Order of the document = order of decisions:
  1. bottom line          - what is actually at risk here
  2. update these         - packages a fix exists for, with target versions
  3. exposed, no fix      - what to mitigate because updating cannot help
  4. rest of the CVEs     - known CVEs with no fix published for this release
  5. checked & not applicable - what was verified and refuted, with evidence
  6. coverage & gaps      - how far this advisory can be trusted
  7. appendix             - every item, grouped per package, one line each
"""
import argparse, json, pathlib, re
from datetime import datetime, timezone

LEVEL_TITLES = {
    "urgent": "URGENT - patch now (exploited in the wild or critical + exposed)",
    "high": "HIGH - patch this week",
    "medium": "MEDIUM - patch when convenient",
    "low": "LOW - informational",
}
EXPOSURE_TXT = {"internet": "reachable from the internet",
                "lan": "reachable on your LAN",
                "local": "local only",
                "unknown": "not listening on a port"}


def load(path):
    if not path or not pathlib.Path(path).exists():
        return None
    try:
        return json.loads(pathlib.Path(path).read_text())
    except json.JSONDecodeError:
        return None


def name_of(purl):
    return (purl or "").split("@")[0].split("/")[-1]


def group_items(items):
    """One row per package: worst CVE, exposure, ports, count."""
    g = {}
    for i in items:
        v, n = i["vuln"], name_of(i["purl"])
        row = g.setdefault(n, {"package": n, "purl": i["purl"], "count": 0,
                               "cvss": 0.0, "kev": False,
                               "exposure": i.get("exposure", "unknown"),
                               "ports": sorted({s.get("port") for s in
                                                i.get("services", []) if s.get("port")}),
                               "cves": [], "installed": v.get("installed"),
                               "level": "low"})
        row["count"] += 1
        if (v.get("cve") or v.get("osv_id")) not in row["cves"]:
            row["cves"].append(v.get("cve") or v.get("osv_id"))
        if (v.get("cvss_score") or 0) > row["cvss"]:
            row["cvss"], row["top"] = v.get("cvss_score"), v.get("cve")
        row["kev"] = row["kev"] or bool(v.get("kev"))
        if i.get("exposure") == "internet":
            row["exposure"] = "internet"
        elif i.get("exposure") == "lan" and row["exposure"] == "unknown":
            row["exposure"] = "lan"
        order = {"urgent": 0, "high": 1, "medium": 2, "low": 3}
        if order[i["level"]] < order[row["level"]]:
            row["level"] = i["level"]
    for row in g.values():
        row.setdefault("top", row["cves"][0] if row["cves"] else "")
    return g


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("prioritized")
    ap.add_argument("--out", required=True)
    ap.add_argument("--context", default=None,
                    help="the merged/raw match file: feed coverage + dismissals")
    ap.add_argument("--targets", default=None,
                    help="update_targets.json: apt candidate versions")
    ap.add_argument("--catalog", default=None,
                    help="catalog.json, so the footer can say whether today's "
                         "products exist in the inventory at all")
    ap.add_argument("--threats", default=None,
                    help="threats.json, for the 'At a glance' footer of what was "
                         "announced today")
    ap.add_argument("--max-rows", type=int, default=20,
                    help="rows shown per table before '+N more'")
    args = ap.parse_args()

    data = json.loads(pathlib.Path(args.prioritized).read_text())
    ctx, targets, feed_doc = load(args.context), load(args.targets), load(args.threats)
    inventory = inventory_tokens(load(args.catalog))
    items = data["items"]
    groups = group_items(items)
    for row in groups.values():
        t = (targets or {}).get("packages", {}).get(row["package"], {})
        row["status"], row["target"] = t.get("status"), t.get("target")
        row["installed"] = t.get("installed") or row["installed"]

    EXP = {"internet": 3, "lan": 2, "unknown": 1, "local": 0}
    by_risk = sorted(groups.values(),
                     key=lambda r: (-(EXP.get(r["exposure"], 1)), -(r["cvss"] or 0)))
    stale = [r for r in by_risk if r.get("status") == "not-installed"]
    by_risk = [r for r in by_risk if r.get("status") != "not-installed"]
    fixable = [r for r in by_risk if r.get("status") == "update-available"]
    exposed = [r for r in by_risk if r["exposure"] in ("internet", "lan")
               and r.get("status") != "update-available"]
    nofix = [r for r in by_risk if r.get("status") == "up-to-date"
             and r["exposure"] == "unknown"]
    unknown_status = [r for r in by_risk
                      if r.get("status") not in ("update-available", "up-to-date")]
    kev_items = [i for i in items if i["vuln"].get("kev")]

    L = [f"# Security update advisory - {data.get('host', 'host')}",
         f"_Generated {data.get('generated_at')}_", ""]

    # ---------------------------------------------------------------- verdict
    feed = (ctx or {}).get("feed") or {}
    dismissed = (ctx or {}).get("dismissed") or []
    L += ["## Bottom line", ""]
    L.append(f"- **{len(fixable)} packages can be fixed right now** by updating to "
             f"a version Ubuntu already published."
             if fixable else
             "- **Nothing can be fixed by updating today** - the Ubuntu archive "
             "has no newer version for any of the affected packages.")
    if nofix:
        L.append(f"- **{len(nofix)} packages carry known CVEs with no fix "
                 f"published for this release** - updating does not help; they are "
                 f"listed so you can decide what to mitigate or ignore.")
    if exposed:
        L.append("- **Listening services that need a decision:** "
                 + ", ".join(f"`{r['package']}` "
                             f"(port {'/'.join(map(str, r['ports'])) or '?'})"
                             for r in exposed[:5]))
    else:
        L.append("- **No listening service is affected by an applicable CVE.**")
    if kev_items:
        L.append(f"- **{len(kev_items)} CVE(s) exploited in the wild apply to this "
                 "machine** - see 'Exploited in the wild' below.")
    elif dismissed:
        L.append(f"- **Nothing exploited in the wild applies here**: {len(dismissed)} "
                 "KEV matches were checked and refuted (evidence below).")
    L.append(f"- Checked {feed.get('threats_scanned', '?')} important "
             f"vulnerabilities from CISA KEV / NVD / GitHub Advisories against "
             f"{data.get('components_scanned', (ctx or {}).get('components_scanned', '?'))} "
             "installed components.")
    L.append("")

    # ---------------------------------------------------------- update now
    if fixable:
        L += ["## 1. Update these (a fix is published)", ""]
        L.append("| Package | Installed | Update to | Top CVSS | Advisories | Exposure |")
        L.append("|---|---|---|---|---|---|")
        for r in fixable[:args.max_rows]:
            L.append(f"| `{r['package']}` | {r['installed']} | **{r['target']}** | "
                     f"{r['cvss'] or '?'} | {r['count']} | {EXPOSURE_TXT.get(r['exposure'])} |")
        if len(fixable) > args.max_rows:
            L.append(f"| ... | | | | | +{len(fixable) - args.max_rows} more |")
        L += ["", "```bash",
              "sudo apt update && sudo apt-get install -y --only-upgrade \\\n    "
              + " \\\n    ".join(r["package"] for r in fixable),
              "```", ""]

    # ------------------------------------------------- exposed, needs decision
    if exposed:
        L += ["## 2. Reachable from the network, no fix published - mitigate", ""]
        L.append("| Package | Installed | Port | Top CVSS | CVE | What helps |")
        L.append("|---|---|---|---|---|---|")
        for r in exposed[:args.max_rows]:
            help_txt = ("disable the service, or bind it to loopback"
                        if r["exposure"] in ("internet", "lan") else "see source")
            L.append(f"| `{r['package']}` | {r['installed']} | "
                     f"{'/'.join(map(str, r['ports'])) or '?'} | {r['cvss'] or '?'} | "
                     f"{r.get('top', '')} | {help_txt} |")
        L.append("")

    # ------------------------------------------------- no fix published (rest)
    if nofix:
        L += [f"## 3. Known CVEs with no fix in this release ({len(nofix)} packages)", ""]
        L.append("These are installed packages, not listening services; a fix is not "
                 "in the Ubuntu archive for this release yet. Most desktop apps here "
                 "are low risk in practice - keep them updated when a fix lands.")
        L.append("")
        L.append("| Package | Installed | Advisories | Top CVSS |")
        L.append("|---|---|---|---|")
        for r in nofix[:args.max_rows]:
            L.append(f"| `{r['package']}` | {r['installed']} | {r['count']} | "
                     f"{r['cvss'] or '?'} |")
        if len(nofix) > args.max_rows:
            L.append(f"| ... | | | +{len(nofix) - args.max_rows} more "
                     "(full list in the appendix) |")
        L.append("")

    # ------------------------------------------------------------- KEV detail
    if kev_items:
        L += ["## Exploited in the wild (CISA KEV) - apply first", ""]
        for i in kev_items:
            v = i["vuln"]
            L.append(f"- **{v.get('cve')}** on `{name_of(i['purl'])}` "
                     f"({EXPOSURE_TXT.get(i['exposure'])}) - "
                     f"added to KEV {v.get('kev_date') or 'date unknown'} | "
                     f"[source]({v.get('source_url', '')})")
        L.append("")

    # ---------------------------------------------------- checked & refuted
    if dismissed:
        L += ["## Checked and not applicable", ""]
        L.append("Matched by product name, then verified against this machine. "
                 "Kept so the check is on the record.")
        L.append("")
        seen = {}
        for d in dismissed:
            key = (name_of(d["purl"]), d["reason"][:60])
            seen.setdefault(key, {"cves": [], "url": d["source_url"],
                                  "pkg": name_of(d["purl"]),
                                  "reason": d["reason"]})["cves"].append(d["cve"])
        for row in seen.values():
            cves, reason = row["cves"], row["reason"]
            n = len(cves)
            L.append(f"- `{row['pkg']}` - {n} KEV CVE"
                     f"{'s' if n > 1 else ''} "
                     f"({', '.join(cves[:5])}{' …' if n > 5 else ''}): "
                     f"{reason[:200]}{'…' if len(reason) > 200 else ''} "
                     f"([source]({row['url']}))")
        L.append("")

    # ------------------------------------------------------ coverage & gaps
    lines = coverage_section(ctx)
    if stale:
        lines.append(f"- {len(stale)} catalog entries are no longer installed per apt "
                     f"(stale inventory, their advisories are not actionable): "
                     + ", ".join(r["package"] for r in stale[:6])
                     + (" …" if len(stale) > 6 else ""))
    if unknown_status:
        lines.append(f"- {len(unknown_status)} packages are not in the apt index "
                     "(kernel / snap / foreign arch) - their update target is not "
                     "known to this tool.")
    if targets:
        lines.append(f"- Update targets from `{targets.get('method', 'apt-cache policy')}`"
                     f" - {targets.get('update_available')} fixable, "
                     f"{targets.get('no_fix_published')} with no published fix.")
    if lines:
        L += ["## How far to trust this", ""] + lines + [""]

    # ------------------------------------------------------------- appendix
    L += ["## Appendix - every package with an applicable advisory", "",
          f"{len(groups)} packages, {len(items)} advisory items. "
          "Order: reachable first, then by CVSS.", ""]
    for r in by_risk:
        status = {"update-available": f"update to **{r['target']}**",
                  "up-to-date": "no fix published yet",
                  "unknown": "not in the apt index"}.get(r.get("status"), "?")
        L.append(f"- `{r['package']}` {r['installed']} - {r['count']} advisories, "
                 f"top CVSS {r['cvss'] or '?'} ({r.get('top', '')}), "
                 f"{EXPOSURE_TXT.get(r['exposure'])}, {status}")
        if r["count"] <= 4:
            L.append(f"  - {', '.join(r['cves'])}")
    L.append("")

    # ------------------------------------------------------------- footer
    L += at_a_glance(feed_doc, {i["vuln"].get("cve") for i in items},
                     {d["cve"] for d in dismissed},
                     {t.get("cve") for t in (ctx or {}).get("threats_not_applicable", [])},
                     {t.get("cve") for t in (ctx or {}).get("threats_uncheckable", [])},
                     inventory)

    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(L))
    print(f"OK: wrote {args.out} - {len(fixable)} update now, {len(exposed)} "
          f"exposed without fix, {len(nofix)} no fix published, "
          f"{len(dismissed)} refuted")


STOP_TOKENS = {"server", "servers", "software", "system", "systems", "version",
               "versions", "and", "for", "the", "before", "through", "linux",
               "windows", "vulnerability", "vulnerabilities", "security", "issue",
               "issues", "flaw", "flaws", "could", "allow", "attacker", "users",
               "user", "remote", "local", "unauthenticated", "authenticated",
               "improper", "missing", "use", "exploitation", "http", "https",
               "sql", "api", "apis", "web", "app", "application", "proxy",
               "dns", "mail", "ssh", "ssl", "tls", "tcp", "udp", "code",
               "command", "arbitrary", "service", "services", "package", "packages",
               "module", "modules", "function", "page", "pages", "plugin", "plugins",
               "component", "components", "product", "devices", "device", "element",
               "impact", "affected", "impacted", "attacker", "execution", "executes",
               "execute", "bypass", "restricted", "restrictions", "authorization",
               # generic English nouns that also appear in package names, so they
               # must never trigger a "you run this" verdict on their own
               "event", "events", "aggregator", "import", "portal", "internal",
               "captive", "management", "central", "gateway", "mirror", "client",
               "clients", "server", "agent", "agents", "manager", "admin",
               "interface", "editor", "viewer", "browser", "library", "tool",
               "tools", "utility", "utilities", "extension", "theme", "driver",
               "drivers", "kernel", "core", "base", "standard", "common", "data",
               "database", "systemd", "network", "files", "file", "input", "output",
               "protocol", "protocols", "memory", "cache", "session", "sessions",
               "account", "accounts", "group", "groups", "policy", "policies"}
ARTICLES = {"a", "an", "the", "this", "that", "these", "those", "in", "on", "of",
            "is", "was", "has", "have", "it", "its", "due", "via", "with", "by",
            "as", "at", "to", "from", "be", "been", "there"}


def inventory_tokens(catalog):
    """Every product-ish word the machine has, for a cheap 'do I run this?' test."""
    toks = set()
    if not catalog:
        return toks
    for c in catalog.get("components", []):
        name = (c.get("purl") or "").split("@")[0].split("/")[-1]
        for w in re.split(r"[^a-z0-9]+", name.lower()):
            if len(w) >= 4 and w not in STOP_TOKENS:
                toks.add(w)
    for s in catalog.get("services", []):
        for w in re.split(r"[^a-z0-9]+", (s.get("process") or "").lower()):
            if len(w) >= 4 and w not in STOP_TOKENS:
                toks.add(w)
    return toks


def product_names(summary):
    """(display names, tokens safe to check against the inventory).

    Descriptions open with prose, not product names ('An incorrect authorization
    in the remote service of Synology MailPlus Server'), so take the longest run
    of capitalised words that is not prose, and use only its distinctive tokens
    (>=5 chars, not generic tech words) for inventory matching - 'http' is a
    word in the catalog and must not make 'IBM Aspera HTTP Gateway' look local.
    """
    toks = re.findall(r"[A-Za-z][A-Za-z0-9._+-]*", summary or "")
    runs, cur = [], []
    for w in toks:
        lw = w.lower()
        if w[0].isupper() and lw not in ARTICLES and lw not in STOP_TOKENS:
            cur.append(w)
        elif cur:
            runs.append(cur)
            cur = []
    if cur:
        runs.append(cur)
    runs.sort(key=len, reverse=True)
    best = runs[0] if runs else []
    check = [w.lower() for w in best if len(w) >= 5 and w.lower() not in STOP_TOKENS]
    return [w for w in best][:3] or ([best[0]] if best else []), check


def at_a_glance(feed_doc, applicable, dismissed, not_applicable, uncheckable,
                inventory=()):
    """Footer: the emergency vulnerabilities announced today, world-wide, with a
    verdict on this machine. Same feeds as the advisory, filtered to `published`
    (CVE published) or `kev_date` (added to CISA KEV) matching today."""
    if not feed_doc:
        return ["## At a glance", "",
                "No feed file was given to this renderer, so today's announcements "
                "are not shown (pass `--threats data/threats.json`).", ""]
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    rows = [t for t in feed_doc.get("threats", [])
            if (t.get("published") or t.get("kev_date") or "")[:10] == today]
    rows.sort(key=lambda t: (not t.get("kev"), -(t.get("cvss_score") or 0)))
    L = [f"## At a glance - emergency vulnerabilities announced {today}", ""]
    if not rows:
        L += ["Nothing new was published today by the feeds in use "
              "(CISA KEV, NVD critical).",
              "",
              f"_The feeds in use cover KEV additions and NVD CVEs published in a "
              f"recent window; a quiet day here means no new KEV entry and no new "
              f"NVD critical in that window._", ""]
        return L
    kev = [t for t in rows if t.get("kev")]
    L.append(f"**{len(rows)}** new high-severity entries were published today "
             f"upstream; **{len(kev)}** of them are flagged as exploited in the "
             f"wild (CISA KEV).")
    L += ["", "| CVE | CVSS | What it hits | On this machine |", "|---|---|---|---|"]
    for t in rows[:25]:
        cve = t.get("cve") or t.get("id")
        summ = (t.get("summary") or "").strip()
        what = (summ[:88] + "…") if len(summ) > 88 else (summ or "-")
        hint = [w for w in (t.get("products") or []) if w][:3]
        check = [h.lower() for h in hint if len(h) >= 5]
        if not hint:
            hint, check = product_names(summ)
        if cve in applicable:
            verdict = "**applies - see the tables above**"
        elif cve in dismissed:
            verdict = "checked: does not apply"
        elif cve in not_applicable:
            verdict = "software not installed"
        elif not hint:
            verdict = "feed gives no product data"
        elif inventory and check and any(h in inventory for h in check):
            verdict = "**check by hand: product name is in your inventory**"
        else:
            verdict = "not in your inventory (" + ", ".join(hint) + ")"
        tag = " **[KEV]**" if t.get("kev") else ""
        L.append(f"| [{cve}]({t.get('source_url', '')}){tag} | "
                 f"{t.get('cvss_score') or '?'} | {what} | {verdict} |")
    if len(rows) > 25:
        L.append(f"| … | | | +{len(rows) - 25} more in the feed |")
    L += ["", "None of today's entries needs an emergency change on this machine "
          "unless marked **applies** above. `_not in your inventory_` is a "
          "product-name check against the catalog, not a version check.", ""]
    return L


def coverage_section(ctx):
    """What the advisory could and could not check - stated plainly."""
    if not ctx:
        return []
    feed = ctx.get("feed") or {}
    if not feed:
        return []
    lines = [f"- Threat feed built {feed.get('generated_at')}: "
             f"{feed.get('threats_scanned')} important vulnerabilities checked, "
             f"{feed.get('matched_threats')} matched a component here."]
    for name, st in (feed.get("sources") or {}).items():
        if st.get("ok"):
            detail = ", ".join(f"{k}={v}" for k, v in st.items()
                               if k not in ("ok", "count"))
            lines.append(f"- `{name}` feed: {st.get('count')} threats ({detail})")
        else:
            lines.append(f"- `{name}` feed FAILED: {st.get('error')}")
    lines.append(f"- {feed.get('threats_not_applicable')} threats name software this "
                 f"machine does not have; {feed.get('threats_uncheckable')} carry no "
                 "machine-readable affected data and were **not** disproved.")
    lines.append(f"- {feed.get('unmapped_total', len(ctx.get('unmapped', [])))} "
                 "components have no mechanical feed coverage (researched in Step 3).")
    for g in ctx.get("feed_gaps", []):
        lines.append(f"- {g}")
    for g in ctx.get("collection_gaps", []):
        lines.append(f"- inventory gap: {g.get('collector', '?')}: {g.get('reason', '?')}")
    stubs = ctx.get("stub_versions") or []
    if stubs:
        lines.append(f"- {len(stubs)} components ship as snap/alias stubs "
                     "(real version not in the catalog, so not checkable): "
                     + ", ".join(name_of(p) for p in stubs[:6])
                     + (" …" if len(stubs) > 6 else ""))
    return lines


if __name__ == "__main__":
    main()
