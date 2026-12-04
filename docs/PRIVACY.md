# Privacy

The inventory of a machine is sensitive: installed versions, listening ports,
users, firewall posture, sudo rules. This pipeline is designed so that inventory
**stays on the machine**, and so the outbound requests it does make reveal as
little as possible.

## What leaves the machine

| Request | Data sent | Why |
|---|---|---|
| CISA KEV (`cisa.gov`) | nothing | download of the exploited-in-the-wild catalog |
| `services.nvd.nist.gov` | severity + publication window only (`cvssV3Severity`, `pubStartDate`, `pubEndDate`) | recent critical CVEs — the request carries nothing about this machine |
| `api.github.com` (advisories) | the **list of ecosystems** present in the catalog (npm, pypi, deb, …) | per-ecosystem advisories; ecosystems are derived from the catalog's purl types so nothing extra is asked for |
| `api.osv.dev` | **package name + version + ecosystem**, one query per package (targeted lookup, and the optional full sweep) | exact per-package advisories |
| agent web search (one step, budgeted) | a query string you can see in the transcript, e.g. `"gitea 1.21.4 CVE vulnerability 2026"` | components no feed covers mechanically |

Not sent, in any request: hostname, usernames, IP addresses, interfaces, file
paths, listening ports, service list, sshd config, sudoers, firewall rules,
package **contents**, config files, home-directory layout.

Note the honest limit: sending `pkg:deb/ubuntu/openssl@3.0.13-1ubuntu2.4` to OSV
is sending the fact that this version is installed somewhere. The request carries
no identifier of which machine. If that is unacceptable for a given host, run
`vuln-list` with the OSV step disabled and accept a feed-only advisory.

## What never leaves the machine

- **`system-catalog` makes no network requests at all.** No collector contacts a
  host; `collect.sh` and `collect_as_root.sh` read local state only. The one
  outbound-capable collector feature (`upnpc` listing UPnP mappings) queries the
  local network's own gateway, and it is a read, not a mapping change.
- **`root_evidence.json`** — firewall ruleset, `/etc/sudoers`, effective sshd
  config (`sshd -T`), socket→process map, interfaces. Written locally, mode
  `0600`, chowned back to the invoking user.
- **Everything under `data/` is gitignored**, including `catalog.json`,
  `advisory.md`, all caches, and logs. The repo ships no machine data — the
  fixtures use `demo-server` and synthetic IDs (`CVE-2099-*`, `GHSA-DEMO*`).

## Report hygiene

The report is meant to be pasted into a chat, so the skills forbid quoting
identity-bearing material into it beyond what a finding needs: no sudoers rules,
no sshd config blocks, no interface addresses. The hostname appears in the
header (that is the report's own subject); redact it before publishing.

## Privilege

One command runs as root, and only because the user runs it:

```bash
sudo system-catalog/scripts/collect_as_root.sh --verify
```

Reads only: `nft list ruleset` / `ufw status` / `iptables -S`, `/etc/sudoers*`,
`sshd -T`, `ss -tulpn`, `/proc/<pid>/exe`, `dpkg -S`, `ip -j addr`,
`sysctl net.ipv4.ip_forward`, `/var/run/reboot-required`. It writes only into its
`data/` artifacts, `chmod 0600`, chowned to the invoking user. It does not cache
credentials, does not require a persistent sudo rule, and `--verify` runs the
whole pipeline twice to prove the result is deterministic.

## Network allow-list

CISA KEV, `services.nvd.nist.gov`, `api.github.com`, `api.osv.dev`, and — in the
research step only — the agent's web-search tool. That is the whole list, enforced
by `vuln-list/SKILL.md` rule 2 and by the fact that no other script opens a
socket. Search calls are capped by `web_search_budget` (default 6) and are spent
last, after the free OSV API.

`NVD_API_KEY` is read from the environment or `--nvd-key`, sent only to
`services.nvd.nist.gov`, and never written to a file.

## Before publishing anything from a run

1. `advisory.md` — contains the hostname, package names, versions, ports, and CVE
   IDs. Publishing it discloses what runs here and which CVEs are unpatched.
   Redact the hostname and the port table, or share only section 1.
2. `catalog.json` — never publish. It contains interfaces, users, firewall and
   hardening state.
3. `root_evidence.json` — never publish. It contains sudoers and sshd config.
4. Caches (`*.json` under `data/`) — feed data, harmless in isolation, but tied
   to your query set; keep them local.
