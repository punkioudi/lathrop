# Architecture

## Two skills, one contract between them

`system-catalog` writes `data/catalog.json`. `vuln-list` reads it and writes
`data/advisory.md`. That file is the only interface: the catalog schema is
versioned (`system-catalog/schema/catalog.schema.json`) and validated on every
run, so the advisory skill never has to guess what the inventory skill produced.

```
             ┌── system-catalog (no network) ──────────────────────────┐
user: sudo collect_as_root.sh --verify                                  │
             │  collect_os / packages / containers / apps /            │
             │  exposure / hardening        → $WORK/*.json             │
             ├─ merge_raw.py (+ config/manual_assets.yaml) → catalog.raw.json
             ├─ merge_root_evidence.py (firewall, sudoers, sshd -T, socket→process)
             ├─ validate.py (schema)                                   │
             ├─ list_unknowns.py → model identifies from evidence ─────┘
             ├─ apply_identifications.py
             ├─ set_exposure.py   (model classifies from firewall rules)
             └─ finalize.py → data/catalog.json + catalog.diff.json

             ┌── vuln-list (allow-listed HTTPS) ───────────────────────┐
             ├─ fetch_threats.py   CISA KEV + NVD + GitHub Advisories → threats.json
             ├─ match_threats.py   catalog × threats  → vulns.raw.json
             ├─ match_vulns.py     per-package OSV sweep → vulns.osv.json (optional)
             ├─ merge_vulns.py                        → vulns.scoped.json
             ├─ osv_lookup.py + web_search (budgeted) → manual_vulns.json
             ├─ merge_manual.py                       → vulns.merged.json (+ dismissed.json)
             ├─ prioritize.py                         → vulns.prioritized.json
             ├─ apt_targets.py                        → update_targets.json
             └─ render_report.py                      → advisory.md
```

## Design rules

| Rule | Consequence in the code |
|---|---|
| Scripts are deterministic; the model judges | Fetching, parsing, version comparison, scoring, counting, rendering: scripts. Evidence reading, gap-filling, exposure judgement, verification: model, from evidence the script hands it. |
| Nothing is invented | Version `null` + `collection_gaps` entry. Finding without `source_url` is not recorded. `list_unknowns.py` prints the evidence and the model must quote it in `evidence`. |
| Confidence is data | `match_confidence` and `needs_verification` are fields on every vuln, carried into scoring and into the rendered report. |
| Negative results are kept | `unmapped`, `threats_not_applicable`, `threats_uncheckable`, `feed_gaps`, `collection_gaps`, `dismissed.json`. A filter that drops something must say where it went. |
| Privilege is a human action | `collect_as_root.sh` runs as root only when the user runs it, writes `0600` artifacts, and hands them back. `merge_root_evidence.py` is idempotent and re-applies itself to prove it. |
| Re-runs are cheap and auditable | HTTP caches with TTL (`--offline` works), `catalog.prev.json` + `catalog.diff.json`, `data/sweep.log`, `--verify` double-run in the root collector. |

## The catalog (`system-catalog`)

`host`, `collected_at`, `os`, `components[]`, `services[]`, `hardening`,
`evidence_sources`, `router`, `unknowns`, `collection_gaps` — all required by the
schema.

- **Components are purls.** `pkg:deb/ubuntu/openssh-server@1:9.6p1-2deb12u3?distro=debian-12`,
  `pkg:npm/undici@6.21.1`, `pkg:generic/gitea@1.21.4`. The distro qualifier is
  what lets an OSV query target the release-specific database.
- **Services carry exposure.** `bind`, `port`, `proto`, `exposure`,
  `exposure_reason`, and `component` — the purl of the package that owns the
  socket, resolved from `/proc/<pid>/exe` + `dpkg -S` under root. This link is
  what turns "CVE in library X" into "CVE in the thing listening on port 22".
- **Hardening comes from the effective config**, not the file on disk:
  `sshd -T`, the real ruleset (`nft -j list ruleset`, else `ufw status`, else
  `iptables -S`), `/etc/sudoers` + `sudoers.d`, `ip -j addr`, `net.ipv4.ip_forward`.
- **`collection_gaps` is a first-class output.** A collector that fails records
  `{collector, reason}` and the run continues. `--verify` proves the run is
  reproducible; a "needs root" gap is only credible when `root_evidence.json`
  shows the probe failing.

### Exposure classification (model, four ordered rules)

| Result | Condition |
|---|---|
| `internet` | router port-forward for the port, or a UPnP mapping exists |
| `lan` | bound to `0.0.0.0`/`::` and the firewall allows the port (`default_policy == accept`, port in `allowed_ports`, or `filtering == "none"`) |
| `local` | bound to loopback, or the firewall blocks the port |
| `lan` (default) | undetermined — assume worse, add a note |

The firewall input only exists after a root run; without it every decision falls
back to the worst case, and the report says so.

## The threat pipeline (`vuln-list`)

### Feeds

| Feed | Window (default) | What it contributes |
|---|---|---|
| CISA KEV | 365 d | exploited-in-the-wild; forces `urgent`; product names only, so matches land in the `name` tier |
| NVD (CRITICAL) | 14 d | CVSS + CPE product/version bounds |
| GitHub Advisories | 30 d | per-ecosystem package names, real version ranges, first patched version — the `exact` tier |
| OSV | on demand | per-package, release-specific distro databases; inventory-driven rather than threat-driven; free and cacheable |

Ecosystems requested from GitHub are derived from the purl types in the catalog,
so an unauthenticated request budget is not spent on ecosystems the machine does
not have. NVD without a key is rate-limited (`NVD_API_KEY` removes it). Caches
have a 6 h TTL, so re-runs and `--offline` work.

### Matching tiers

| tier | mechanism | truth status |
|---|---|---|
| `exact` | ecosystem + package + installed version inside the feed range | confirmed |
| `ecosystem-unranged` | ecosystem + package, feed gave no usable range | package matches, version unproven |
| `cpe-versioned` | NVD CPE product → component, version bounds checked | confirmed |
| `cpe-name` | CPE product matched, version spaces not comparable | needs verification |
| `name-only` | KEV `vendorProject`/`product` text → component/service | needs verification |

Version comparison is per-style (`lib_versions.py`: `dpkg` for deb/apk/rpm,
`semver` for npm/go/cargo/nuget/rubygems/golang, `loose` for pypi/maven/hackage),
because `1:9.6p1-3ubuntu13.4` and `9.7p1` are not the same grammar. When the
comparison is not sound, the result is recorded as unverified — not as
"not affected".

### Scoring

`priority = cvss × exposure_weight` (`internet 1.5`, `lan 1.2`, `local 0.8`,
`unknown 1.0`; thresholds `urgent 9.5 / high 7.0 / medium 4.0`), KEV-listed CVEs
forced to `urgent` and sorted first inside their level. A component's exposure is
the widest exposure among the services that use it, so a library used by an
internet-facing daemon is scored as internet-facing.

### Actionability

`apt_targets.py` runs one local `apt-cache policy` for all affected packages and
labels each: `update-available` (installed → candidate), `up-to-date` (no fix
published — mitigation is the only option), `not-installed` (stale catalog
entry), `unknown` (kernel, snap stub, foreign arch). `render_report.py` turns
that into a table with the copy-paste upgrade command, and into the
"reachable from the network, no fix published" section.

## Data flow invariants

- `catalog.json` is never modified by `vuln-list`; it is opened read-only.
- Merge scripts write to `--out`; pass it explicitly (`merge_root_evidence.py`
defaults to rewriting its input, which is what the root pipeline wants because the
merge is proven idempotent by re-applying itself to a byte-identical result).
- Caches are keyed by URL and hold response bodies; they are gitignored.
- `data/` is gitignored at repo level. The one durable, shareable artifact is the
  report text, which is forbidden from quoting sudoers rules, sshd config, or
  interface addresses beyond a specific finding.

## Extension points

| Want to… | Touch |
|---|---|
| add a feed | `fetch_threats.py` → one fetch function + one normalizer emitting `affected[{kind,…}]` |
| support a new package format | `collect_packages.sh` (emit purls) + `lib_purl.py` + `lib_versions.py` (version style) |
| add a privileged probe | `collect_as_root.sh` (`probe <name> …`) + `merge_root_evidence.py` (map output → catalog field) + schema |
| change ranking | `config/priorities.json` only, for weights/thresholds; `prioritize.py` for ordering rules |
| change report shape | `render_report.py`, and the assertions in `tests/smoke.sh` |
| teach the agent a new judgement | `SKILL.md` step + the script that hands it the evidence |
