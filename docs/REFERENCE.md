# Reference

The decisions behind the pipeline, the knobs, and the limits. The data flow, the
catalog schema and the scoring math are in
[`ARCHITECTURE.md`](ARCHITECTURE.md); this file is the rest.

## Why it is built this way

The pipeline starts **outside-in**: it pulls the threat feeds (CISA KEV, NVD
criticals, GitHub Advisories, OSV), then asks *"does this machine need an update
because of it?"* — not *"list every CVE that has ever been filed against
installed packages"*.

- **Exposure is the ranking axis.** `priority = cvss × exposure_weight`, and the
  exposure of a package comes from the *service that uses it*: a critical CVE in
  an internet-facing `sshd` is not the same event as a critical CVE in a
  print-server library. A KEV entry is forced to `urgent` regardless.
- **Match confidence is part of the fact.** Three tiers, kept separate all the
  way into the report:

  | tier | meaning | how the report treats it |
  |---|---|---|
  | `exact` | ecosystem + package + installed version inside the vulnerable range | stated as fact |
  | `cpe-*` | NVD CPE product matched to a component, version bounds checked where the version spaces allow | fact only if bounds checked |
  | `name-only` | KEV `vendorProject`/`product` text matched to a component | `needs_verification` — the agent must verify before telling you it applies |

  A product-name match is never presented as a confirmed risk.
- **Absence of evidence is recorded, not silently dropped.** Components no feed
  covers land in `unmapped` (sorted by exposure); feed items with no
  machine-readable affected data land in `threats_uncheckable` and are reported
  as *not disproved*; refuted hits land in `data/dismissed.json` with a
  `source_url` and a reason.
- **A fix that does not exist is a different answer.** `apt_targets.py` labels
  each affected package `update-available`, `up-to-date` (no fix published —
  mitigate), `not-installed` (stale catalog entry) or `unknown` (kernel, snap
  stub, foreign arch). Local `apt-cache policy` only: no download, no network.
- **Scripts are authoritative; the model is not allowed to do arithmetic.**
  Scores, tiers and counts come from the scripts. The skills forbid hand-editing
  JSON, hand-computing CVSS, and inventing a CVE, a version, a fix. Every entry
  in the advisory carries a `source_url`: *no URL, no entry*.

## Running a single stage by hand

Each stage is a standalone script; the skills only sequence them. The mechanical
stages are reproducible by hand. Three judgement steps have no script, and a hand
run has to supply them itself, in the small JSON file the applying script reads:

| Judgement | File the agent normally writes | Applied by | Cost of skipping it |
|---|---|---|---|
| Name a component the collectors could not identify (from the evidence `list_unknowns.py` prints) | `identifications.json` | `apply_identifications.py` | it stays `unmapped` - no feed can check it |
| Classify a service's exposure from the real firewall evidence (four ordered rules) | `data/exposure_decisions.json` | `set_exposure.py` | exposure stays unset; scoring falls back to the worst case |
| Verify a `name-only` / `cpe-name` hit against the installed version, within `web_search_budget` | `data/manual_vulns.json` | `merge_manual.py` | it is reported as `needs_verification`, never as a confirmed risk |

**Catalog only:**

```bash
system-catalog/scripts/collect.sh --out system-catalog/data/catalog.raw.json
system-catalog/scripts/validate.py system-catalog/data/catalog.raw.json \
    system-catalog/schema/catalog.schema.json
```

**Threat feed only** (an NVD API key removes the 5 req / 30 s limit):

```bash
export NVD_API_KEY=...
vuln-list/scripts/fetch_threats.py --out vuln-list/data/threats.json \
    --catalog system-catalog/data/catalog.json \
    --cache vuln-list/data/threats_cache.json --kev-cache vuln-list/data/kev_cache.json
vuln-list/scripts/match_threats.py system-catalog/data/catalog.json \
    vuln-list/data/threats.json --out vuln-list/data/vulns.raw.json \
    --config vuln-list/config/threat_feeds.json
```

**Full per-package OSV sweep** (inventory-driven, slower, costs no search quota):

```bash
vuln-list/scripts/match_vulns.py system-catalog/data/catalog.json \
    --out vuln-list/data/vulns.osv.json --cache vuln-list/data/osv_cache.json
vuln-list/scripts/merge_vulns.py vuln-list/data/vulns.raw.json \
    vuln-list/data/vulns.osv.json --out vuln-list/data/vulns.scoped.json
```

**Prioritize and render:**

```bash
vuln-list/scripts/prioritize.py vuln-list/data/vulns.merged.json \
    system-catalog/data/catalog.json \
    --config vuln-list/config/priorities.json \
    --kev-cache vuln-list/data/kev_cache.json \
    --out vuln-list/data/vulns.prioritized.json
vuln-list/scripts/apt_targets.py vuln-list/data/vulns.merged.json \
    --out vuln-list/data/update_targets.json
vuln-list/scripts/render_report.py vuln-list/data/vulns.prioritized.json \
    --out vuln-list/data/advisory.md \
    --context vuln-list/data/vulns.merged.json \
    --targets vuln-list/data/update_targets.json \
    --threats vuln-list/data/threats.json \
    --catalog system-catalog/data/catalog.json
```

## Configuration

| File | Knobs |
|---|---|
| `vuln-list/config/threat_feeds.json` | feed windows (KEV 365 d, NVD 14 d, GHSA 30 d), severities, rate limits, cache TTL, `web_search_budget`, match limits (`max_name_matches`, `min_name_len`) |
| `vuln-list/config/priorities.json` | `exposure_weights` (internet 1.5 / lan 1.2 / local 0.8), `level_thresholds` (urgent 9.5, high 7.0, medium 4.0), report size cap |
| `system-catalog/config/app_paths.yaml` | paths scanned for language dependencies and custom apps |
| `system-catalog/config/manual_assets.yaml` | routers, NAS boxes, firmware versions, **router port forwards** — the assets no scanner can see, and the input that makes a service `internet` facing |

## Security-relevant behaviour

- **Read-only.** Neither skill installs, updates, restarts, or reconfigures
  anything. `vuln-list` produces an advisory; you apply updates.
- **Allow-listed network.** CISA KEV, `services.nvd.nist.gov`, `api.github.com`,
  `api.osv.dev`, plus the agent's search tool in one step. Collectors: none.
- **No shell from the model.** `system-catalog` forbids running commands outside
  the scripts it names; identity data (sudoers, sshd config, interfaces) may not
  be pasted into the report beyond what a finding needs.
- **Failures stay visible.** A collector that fails becomes a `collection_gaps`
  entry; a feed that fails becomes a `feed_gaps` entry; the report quotes both.
  "Needs root" is only believable when `root_evidence.json` shows the probe
  failing.

## Tests

`make test` (== `tests/smoke.sh`) runs offline, with no root and no network: the
fixtures in `tests/fixtures/` run the real pipeline end-to-end and assert the
behaviours that matter — the three match tiers are labelled, a product this
machine does not have is reported as *not applicable* rather than dropped, KEV
hits sort first, exposure is inherited from the service, and the report contains
the sections it promises. The fixture CVE IDs (`CVE-2099-*`, `GHSA-DEMO*`) are
synthetic; no real advisory data is shipped.

## Layout

```
system-catalog/     SKILL.md, scripts/ (15 collectors & merge tools), schema/, config/
vuln-list/          SKILL.md, scripts/ (12 fetch/match/score/render tools), config/
docs/               ARCHITECTURE.md, REFERENCE.md, PRIVACY.md, SAMPLE_ADVISORY.md
tests/              smoke.sh + synthetic fixtures (offline)
```

`SKILL.md` is the contract the agent follows; each step names the script that
does the work, so every mechanical stage is reproducible by hand (the judgement
steps in the table above are the exception).

## Limitations (stated plainly)

- A feed window is not the world: NVD is queried for recent criticals, not the
  full history. The OSV sweep (`match_vulns.py`) is the inventory-driven
  complement.
- Distro packages are only partly covered by the threat feeds; the OSV queries
  must use the **release-specific** ecosystem (`Ubuntu:26.04`, `Debian:12`,
  `Alpine:v3.20`) — the generic distro database mixes every release and turns one
  unfixed ancient range into a false positive on a current package (measured on
  binutils: 287 vs 22 advisories).
- The catalog is the boundary of the advisory: software the catalog does not
  list cannot be checked.
- Snap-stub versions, container images without a readable SBOM, and packages not
  in the apt index surface as gaps, not as "safe".
- Version spaces are not always comparable (CPE versions vs dpkg versions). The
  tool says so instead of guessing.
