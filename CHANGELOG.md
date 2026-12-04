# Changelog

## v0.1.0 — initial release

Two skills, shipped as one pipeline.

### `system-catalog` — read-only inventory

- Collectors: OS/kernel and reboot state, distro packages (dpkg/rpm/apk/pacman)
  as purls with distro qualifiers, running containers with image digests and
  Syft SBOMs, language dependencies (pip/npm/Go/jar) under configured paths,
  listening sockets, and security-relevant configuration.
- `collect_as_root.sh`: the single privileged pass — firewall ruleset
  (`nft`/`ufw`/`iptables`), `/etc/sudoers*`, effective sshd config (`sshd -T`),
  `ss -tulpn` + `/proc/<pid>/exe` + `dpkg -S` socket→component attribution,
  interfaces, `net.ipv4.ip_forward`, reboot-required, auto-update state. Artifacts
  are `0600` and handed back to the invoking user; `--verify` runs the pipeline
  twice and fails if the normalized digest differs.
- `merge_root_evidence.py` folds privileged evidence into the catalog:
  evidence-only, deterministic, idempotent, with provenance
  (`evidence_sources.root_evidence`, `hardening.root_evidence_resolved`) and a
  recorded gap quoting the exit code when a probe fails even as root.
- JSON Schema validation, unknown-component identification from evidence only
  (name/version/confidence/evidence), exposure classification
  (`internet`/`lan`/`local`) from the real firewall ruleset and router
  port-forwards, catalog diffing against the previous run.
- A failed collector becomes a `collection_gaps` entry, never an abort, and never
  a guessed version (`null` + gap).

### `vuln-list` — advisory generator

- Feeds: CISA KEV (365 d, exploited in the wild), NVD CRITICAL (14 d, CPE bounds),
  GitHub Advisories (30 d, critical/high, real version ranges and first patched
  version), OSV on demand. Caches with TTL, `--offline`, `NVD_API_KEY` support;
  GitHub ecosystems are derived from the catalog's purl types.
- `match_threats.py`: three labelled tiers (`exact`, `cpe-*`, `name-only`) plus
  `unmapped`, `threats_not_applicable`, `threats_uncheckable` and `feed_gaps`, so
  what the feed cannot speak about stays visible.
- `match_vulns.py` + `merge_vulns.py`: optional inventory-driven per-package OSV
  sweep (release-specific ecosystems; the generic distro database produces false
  positives) — free of any search quota.
- `osv_lookup.py` + budgeted web research (default 6 searches) for components
  outside mechanical coverage, with `manual_vulns.json` (findings) and
  `dismissed.json` (refutations) — both require a `source_url`.
- `prioritize.py`: `cvss × exposure_weight`, exposure inherited from the service
  that uses the component, KEV forced to `urgent` and sorted first.
- `apt_targets.py`: local `apt-cache policy` labels each affected package
  `update-available` / `up-to-date` (no fix published) / `not-installed` /
  `unknown`.
- `render_report.py`: decision-ordered report — bottom line, update list with a
  copy-paste command, network-reachable-without-fix (mitigate), known-CVEs-without-fix,
  checked-and-refuted with evidence, coverage caveats, appendix, and an
  "at a glance" footer of today's emergency announcements with a verdict per item.

### Fixed

- `match_threats.py`: `threat_eco()` accepted only an affected-entry dict, so
  building the feed-coverage set crashed whenever the GitHub feed returned
  results (`AttributeError: 'str' object has no attribute 'get'`). It now accepts
  a dict or a bare ecosystem label. Covered by `tests/smoke.sh`.

### Tests

- `tests/smoke.sh`: offline, unprivileged end-to-end run of the pipeline on
  synthetic fixtures, asserting tier labelling, refuted-product reporting, KEV
  ordering, exposure inheritance from services, and the report sections.
- CI runs the pipeline on Python 3.9 and 3.12, lints, and fails if any file under
  `data/` (inventory, catalog, caches, advisory) is tracked by git.
