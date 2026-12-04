---
name: vuln-list
description: Pulls the important security vulnerabilities currently reported online (CISA KEV, NVD criticals, GitHub Security Advisories), then checks the system catalog from the system-catalog skill to see whether this machine is affected and an update is needed. Scores by network exposure and produces a prioritized update advisory. Use when the user asks what to update, what is vulnerable, security status, or patch gaps. Produces data/advisory.md
---

# Vulnerability Advisor

Starts from the outside: **what is being exploited right now**, then asks
*"does this machine need an update because of it?"*

The threat feed is fetched first (`fetch_threats.py`), then intersected with
`catalog.json` from the **system-catalog** skill (`match_threats.py`). Scripts
do the fetching, matching and scoring. Your job is the part scripts cannot do:
researching components no feed describes mechanically, and presenting the result.

## Rules

1. **Read-only.** Never install, update, restart, or change anything. This skill
   only produces an advisory. The user applies updates themselves.
2. **Network access is allowed only to:** the CISA KEV feed, `services.nvd.nist.gov`,
   `api.github.com` (advisories), `api.osv.dev` (Step 2b/3 verification), and the
   built-in web search tool (Step 3 only).
   **The scripts use plain HTTPS; they never touch pi-web-access.** Only Step 3
   spends search quota, and that quota is metered on the free tier: treat
   `web_search_budget` in `config/threat_feeds.json` (default 6) as a hard cap,
   and spend it only on things a bulk feed cannot answer.
   Spend order, cheapest first: (1) reuse the `source_url` the feed already
   returned, (2) targeted `api.osv.dev` package query - free, no search quota,
   (3) one `web_search`, (4) `fetch_content` of one authoritative advisory page.
   Never call `source_check` in this skill: it burns one search plus five page
   fetches for the same fact.
3. **Never invent a CVE, a version, or a fix.** Every advisory item must come from
   KEV, NVD, GitHub Advisories, OSV, or a web search where you recorded the
   `source_url`. No URL, no entry.
4. **No package contents leave this machine.** Package *names and versions* go to
   OSV (Step 2b) and the ecosystem list to GitHub (Step 1) - that is all.
5. **Match confidence is part of the fact.** `exact` = ecosystem, name and version
   range all confirmed by a feed. `cpe-*` / `name-only` = a product-name match that
   **you must verify in Step 3 before telling the user it applies**. Never present
   an unverified name match as a confirmed compromise risk.
6. If `data/catalog.json` (or the path the system-catalog skill printed) is missing
   or older than 7 days, run the **system-catalog** skill first.
7. If a script fails, report the exact error and stop. Do not fix JSON by hand.
   If a *feed* fails, the script records it in `feed_gaps` - carry that into Step 6.

## Steps

### Step 1: Check online for the important vulnerabilities

```bash
scripts/fetch_threats.py --out data/threats.json \
    --catalog ../system-catalog/data/catalog.json \
    --cache data/threats_cache.json --kev-cache data/kev_cache.json
```

Three feeds, normalized into one threat list, deduplicated by CVE:

| Feed | What it gives | Default window |
|------|---------------|----------------|
| **CISA KEV** | CVEs exploited in the wild (forced urgent) | 365 days |
| **NVD** | CRITICAL CVSS CVEs, with CPE product/version bounds | 14 days |
| **GitHub Advisories** | critical/high per package ecosystem, with real version ranges and first patched version | 30 days |

- GitHub ecosystems are derived from the purl types in the catalog, so an
  unauthenticated request budget is not burned on ecosystems you do not have.
  If it reports `skipped`, say so in Step 6.
- NVD without a key is rate limited (5 req/30s); `NVD_API_KEY` or `--nvd-key`
  removes that limit. Cache TTL is 6 h, so re-runs are cheap and `--offline` works.
- `--days N` widens all windows; `--kev-cache data/kev_cache.json` is consumed by
  Step 4, keep the path.

### Step 2: Ask the catalog whether an update is needed

```bash
scripts/match_threats.py ../system-catalog/data/catalog.json data/threats.json \
    --out data/vulns.raw.json --config config/threat_feeds.json
```

Offline and deterministic. Three tiers, each labelled (rule 5):

- **exact** – feed ecosystem + package name + installed version inside the
  vulnerable range. This is the only tier that is a confirmed fact.
- **cpe** – NVD CPE product matched to a component or listening service, with
  version bounds checked where the version spaces allow it.
- **name** – KEV `vendorProject`/`product` text matched to a component or
  service; flagged `needs_verification`, resolved in Step 3.

It also reports what the feed cannot speak about:

- `unmapped` – components no feed covers mechanically (distro packages,
  `pkg:generic/...`, kernel), sorted so internet-facing and listening services
  come first. These drive Step 3.
- `threats_not_applicable` – feed items naming software this machine lacks.
- `threats_uncheckable` – feed items with no machine-readable affected data.
  They are **not** disproved; they belong in Step 6.

When Step 2b/3 use OSV directly, query the **release-specific** ecosystem
(`Ubuntu:26.04`, `Debian:12`, `Alpine:v3.20`), not the bare distro name: the
generic `Ubuntu` database mixes every release, and one unfixed 14.04 range makes
a current package look vulnerable (measured on binutils: 287 vs 22 advisories).

### Step 2b (optional): full per-package OSV sweep

The feed is threat-driven, so distro advisories (Ubuntu/Debian/Alpine) are only
partly covered. For a complete inventory-driven sweep, run the per-package OSV
matcher and merge it in. It is slow (one OSV query per package, cached;
2000+ packages ≈ 25 min cold, seconds on a warm cache) but **it costs no search
quota** - OSV is a plain HTTPS API, so on a metered pi-web-access subscription
this sweep is cheaper per component than any Step 3 search: run it before
reaching for `web_search`.

```bash
scripts/match_vulns.py ../system-catalog/data/catalog.json \
    --out data/vulns.osv.json --cache data/osv_cache.json \
    --kev-cache data/kev_cache.json
scripts/merge_vulns.py data/vulns.raw.json data/vulns.osv.json \
    --out data/vulns.scoped.json
```

If Step 2b ran, use `data/vulns.scoped.json` as the input of Step 3.

### Step 3: Research what no feed covers

For **each** entry in `unmapped` (max 15 per run; the list is already sorted by
exposure and by whether a service listens on it), and for every
`needs_verification` hit from Step 2.

**Stay inside `web_search_budget` (config/threat_feeds.json, default 6 calls).**
Answer a component with the cheapest source that can settle it:

- a distro package (deb/rpm/apk) -> one targeted OSV query, free:
  ```bash
  scripts/osv_lookup.py Ubuntu linux 7.0.0-44.44 --kev-cache data/kev_cache.json
  ```
  (distro ecosystem, **source** package name, installed version; `--help`)
- a CVE already in `threats.json` -> read its `source_url`, do not re-search it
- only then `web_search`: `"<name> <version> CVE vulnerability <year>"`, one call

1. Confirm the installed version is inside the affected range from the advisory.
   If it is not, **record nothing** - a name match that the version refutes is
   not a finding.
2. For each finding you trust, append one object to `data/manual_vulns.json`
   (schema below). `source_url` is **required**.
3. Set `cvss_score` from the advisory; omit it if unknown (defaults to 5.0).
   Set `kev: true` only if the CVE is in CISA KEV.

Manual entry schema:

```json
[{"purl": "pkg:generic/gitea@1.21.4",
  "vulns": [{"cve": "CVE-2024-XXXX", "cvss_score": 8.8,
             "summary": "one line", "fixed": "1.21.5",
             "source_url": "https://github.com/.../advisories/GHSA-..."}]}]
```

Then merge (and record what you refuted, so the check is on the record):

```bash
scripts/merge_manual.py data/vulns.raw.json data/manual_vulns.json \
    --out data/vulns.merged.json --dismissed data/dismissed.json
```

A refuted feed hit (right product, wrong version / not installed) goes into
`data/dismissed.json`, one object per hit, and needs the same evidence as a
finding - no URL, no dismissal:

```json
[{"purl": "pkg:generic/gitea@1.21.4", "cve": "CVE-2024-XXXX",
  "reason": "fixed upstream in 1.21.5, shipped by distro in 1.21.6-1; installed 1.21.7",
  "source_url": "https://github.com/.../advisories/GHSA-..."}]
```

The report lists dismissed items under *Checked and refuted* with their reason:
"we verified this and it does not apply" is a result, not silence.

If `unmapped` is empty and nothing needs verification, skip this step and use
`data/vulns.raw.json` (or `data/vulns.scoped.json`) directly.

### Step 4: Prioritize

```bash
scripts/prioritize.py data/vulns.merged.json ../system-catalog/data/catalog.json \
    --config config/priorities.json --kev-cache data/kev_cache.json \
    --out data/vulns.prioritized.json
```

Scoring is deterministic and lives in the script:
`priority = cvss x exposure_weight`; KEV-listed → forced `urgent`.
Exposure per component comes from the service that uses it;
internet-facing beats LAN beats local.

### Step 5: Find the real update targets, then render the advisory

An advisory that only lists CVEs is not actionable. `apt-cache policy` is a local,
read-only query (no download, no network) and answers the question that decides
the user's next move: **is a fix actually published for this release?**

```bash
scripts/apt_targets.py data/vulns.merged.json --out data/update_targets.json
```

It labels every affected package `update-available` (installed -> candidate),
`up-to-date` (no fix published yet - mitigation is the only option),
`not-installed` (stale catalog entry) or `unknown` (kernel/snap/foreign arch).

```bash
scripts/render_report.py data/vulns.prioritized.json --out data/advisory.md \
    --context data/vulns.merged.json --targets data/update_targets.json \
    --threats data/threats.json --catalog ../system-catalog/data/catalog.json
```

The report is written for a person, in decision order:
**Bottom line** (what is at risk here) - **1. Update these** (package, installed,
target version, copy-paste `apt-get --only-upgrade` command) - **2. Reachable from
the network, no fix published** (mitigate) - **3. Known CVEs with no fix in this
release** - **Checked and not applicable** (refuted hits with evidence) -
**How far to trust this** - **Appendix** (every package, one line each) -
**At a glance** (footer).

`--context` supplies feed coverage, refutations and snap-stub gaps;
`--targets` supplies the install/update columns; `--threats` + `--catalog` feed
the **At a glance** footer - today's emergency announcements (CISA KEV additions
first, then critical CVEs published today), each with a verdict on this machine:
applies / checked-and-does-not-apply / not in your inventory. The inventory
verdict is a product-name check, not a version check - say so when quoting it.

Without these flags the report falls back to the bare CVE list, which is the
version nobody should have to read.

### Step 6: Report to the user

Read `data/advisory.md` and summarize in chat (max 15 lines):

- the bottom line first: is anything exploited in the wild applicable, and is
  anything reachable from outside the machine
- **section 1 verbatim**: the packages to update, installed -> target, plus the
  apt command (that is the answer the user asked for)
- the packages with **no fix published** that are network-reachable, with the
  mitigation (disable / bind to loopback) - updating cannot help those
- the **At a glance** footer: what was announced today and whether it touches
  this machine (0 entries today is a valid, reportable answer)
- what you **dismissed** in Step 3 and on what evidence ("all 10 KEV hits
  refuted: distro fixed the kernel in 7.0.0-22.22, host is on 7.0.0-44.44")
- feed coverage: threats checked, feeds that failed, components outside
  mechanical coverage
- collection gaps that limit trust in the advisory (e.g. container SBOM missing,
  snap stub versions unreadable)

Order matters: KEV items at the top, then internet-facing. Label anything that
came from a `name`/`cpe` tier and was not verified in Step 3 as *unverified*.
Point the user at `data/advisory.md` for the full list; do not paste the full
list in chat.

## Notes for small models

- Do not recompute scores by hand; the scripts are authoritative.
- Search quota is a real constraint, not a detail: if the budget is spent, say
  which components stay unresearched instead of burning more calls.
- The feed is the starting point, not the conclusion. A feed miss (a KEV CVE
  that matched no component) is reported as *not applicable* - if the user
  names software the catalog does not list, say the catalog is the limit.
- One web search per unmapped component is enough. If nothing is found,
  record nothing — absence of findings is not a finding.
- Quote CVE IDs exactly as given by the scripts or the source URL.
- Never write into the catalog, the feed, or the cache files by hand.
