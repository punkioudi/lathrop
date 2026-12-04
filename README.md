# L.A.T.H.R.O.P. - LLM Advisor To Harden Repositories On Premise

A security advisor using local LLMs on low end GPUs. The advisor warns you about security updates you should apply to your home setup and/or repositories.

Two [Pi](https://pi.dev) agent skills ([skills docs](https://github.com/earendil-works/pi/blob/main/docs/skills.md)) that work as a pipeline:

| Skill | Question it answers | Output |
|---|---|---|
| **`system-catalog`** | *What is installed on this machine, and what is reachable from the network?* | `data/catalog.json` |
| **`vuln-list`** | *Which of the vulnerabilities being reported online applies here, and what do I update?* | `data/advisory.md` |

The pipeline starts **outside-in**: it pulls the threat feeds (CISA KEV, NVD
criticals, GitHub Advisories, OSV), then asks *"does this machine need an update
because of it?"* — not *"list every CVE that has ever been filed against
installed packages"*.

```
sudo system-catalog/scripts/collect_as_root.sh --verify   # once, by the user
        │
        ├─ collect_os / packages / containers / apps / exposure / hardening
        ├─ merge_root_evidence.py   (firewall, sudoers, sshd -T, socket→process)
        └─ validate.py → catalog.json
                        │
vuln-list/scripts ──────┤
  fetch_threats.py      │  CISA KEV + NVD CRITICAL + GitHub Advisories  (HTTPS)
  match_threats.py ◄────┘  catalog × feed, in three labelled tiers
  match_vulns.py (opt)  │  full per-package OSV sweep (no search quota, no feed)
  prioritize.py         │  priority = CVSS × exposure weight, KEV → urgent
  apt_targets.py        │  is a fix actually published for this release?
  render_report.py      └─► advisory.md
```

The script layer does everything mechanical: fetching, matching, version-range
comparison, scoring, rendering. The agent does the part scripts cannot: reading
the evidence for components no feed describes (a `pkg:generic/gitea` binary in
`/usr/local/bin`), verifying unverified name matches, and writing the summary.

## The advisory you get

`docs/SAMPLE_ADVISORY.md` is a full run against the test fixture. In short, the
report is ordered by *decision*, not by CVE ID:

1. **Bottom line** — is anything exploited in the wild applicable here, and is
   anything reachable from outside the machine.
2. **Update these** — package, installed, target version, and a copy-paste
   `apt-get --only-upgrade` command.
3. **Reachable from the network, no fix published** — mitigation, because
   updating cannot help those.
4. **Known CVEs with no fix in this release** — with counts, so 147 packages do
   not read like 147 emergencies.
5. **Checked and not applicable** — feed hits that were refuted, *with the
   evidence*. "We checked this and it does not apply" is a result, not silence.
6. **How far to trust this** — feed coverage, collection gaps, unverified tiers.
7. **Appendix** — every affected package, one line each.

## Why it is built this way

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

## Privacy

- **Inventory never leaves the machine.** The catalog is written locally; the
  collectors run with no network access at all.
- The only outbound data is: package **names and versions** → OSV, and the
  **ecosystem list** → GitHub Advisories. Nothing about file contents, users,
  SSH config, sudoers, hostnames, IP addresses or interfaces is ever sent.
- The privileged root pass reads firewall ruleset, `/etc/sudoers`, the effective
  sshd config and `/proc/<pid>/exe`, and keeps them **on disk, mode 0600**,
  inside `data/` (which this repo gitignores).
- Web search is budgeted (default 6 calls/run, `web_search_budget`) and spent
  last, after the free OSV API.
- Details in [`docs/PRIVACY.md`](docs/PRIVACY.md).

## Install

Requires Python 3.9+ (stdlib only — `jsonschema` and `PyYAML` are used when
present, and both have fallbacks), a POSIX shell, and optionally
[Syft](https://github.com/anchore/syft) for container SBOMs.

```bash
git clone https://github.com/<you>/security-skills.git
cd security-skills
make install            # symlinks both skills into ~/.agents/skills
```

> `make install` replaces any existing `~/.agents/skills/system-catalog` and
> `~/.agents/skills/vuln-list` with symlinks into this checkout, so a local copy
> you have edited should be committed or backed up first. Your run artifacts
> (`data/`) stay where they are; the symlinked skill writes them into the repo
> working tree, which git ignores.

Manual install, if you prefer:

```bash
mkdir -p ~/.agents/skills
ln -s "$PWD/system-catalog" ~/.agents/skills/system-catalog
ln -s "$PWD/vuln-list"      ~/.agents/skills/vuln-list
```

Then, in pi:

> *"Build a catalog of this server and tell me what I need to update."*

The agent runs `system-catalog`, asks you to run the one privileged command, then
runs `vuln-list` and hands you `vuln-list/data/advisory.md`.

## Usage

**Privileged collection (once, by you, as root):**

```bash
sudo system-catalog/scripts/collect_as_root.sh --verify
```

It runs the whole collection pipeline, merges the privileged evidence, validates,
and hands the artifacts back to your user (`0600`). `--verify` runs it twice and
fails if the normalized digest differs — the run is deterministic.

**Catalog only:**

```bash
system-catalog/scripts/collect.sh --out system-catalog/data/catalog.raw.json
system-catalog/scripts/validate.py system-catalog/data/catalog.raw.json \
    system-catalog/schema/catalog.schema.json
```

**Threat feed only** (needs an NVD API key for full rate limits):

```bash
export NVD_API_KEY=...      # optional: removes the 5 req / 30 s limit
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

## Tests

```bash
make test       # == tests/smoke.sh
```

Offline, no root, no network: the fixtures in `tests/fixtures/` run the real
pipeline end-to-end and assert the behaviours that matter — the three match
tiers are labelled, a product this machine does not have is reported as *not
applicable* rather than dropped, KEV hits sort first, exposure is inherited from
the service, and the report contains the sections it promises. The fixture CVE
IDs (`CVE-2099-*`, `GHSA-DEMO*`) are synthetic; no real advisory data is shipped.

## Layout

```
system-catalog/     SKILL.md, scripts/ (15 collectors & merge tools), schema/, config/
vuln-list/          SKILL.md, scripts/ (12 fetch/match/score/render tools), config/
docs/               ARCHITECTURE.md, PRIVACY.md, SAMPLE_ADVISORY.md
tests/              smoke.sh + synthetic fixtures (offline)
```

`SKILL.md` is the contract the agent follows; each step names the script that
does the work, so the same run is reproducible by hand.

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

See [SECURITY.md](SECURITY.md) to report a vulnerability in these skills.

## Configuration

| File | Knobs |
|---|---|
| `vuln-list/config/threat_feeds.json` | feed windows (KEV 365 d, NVD 14 d, GHSA 30 d), severities, rate limits, cache TTL, `web_search_budget`, match limits (`max_name_matches`, `min_name_len`) |
| `vuln-list/config/priorities.json` | `exposure_weights` (internet 1.5 / lan 1.2 / local 0.8), `level_thresholds` (urgent 9.5, high 7.0, medium 4.0), report size cap |
| `system-catalog/config/app_paths.yaml` | paths scanned for language dependencies and custom apps |
| `system-catalog/config/manual_assets.yaml` | routers, NAS boxes, firmware versions, **router port forwards** — the assets no scanner can see, and the input that makes a service `internet` facing |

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

## License

[MIT](LICENSE).
