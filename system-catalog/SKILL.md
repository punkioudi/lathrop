---
name: system-catalog
description: Builds a catalog of a home server, covering the OS, kernel, installed packages, containers, language dependencies, listening services, and security-relevant configuration. Use when the user asks what is installed or exposed on a server, or before any vulnerability check. Produces catalog.json
--- 

# System Inventory

Builds a read-only catalog of one server. Later steps match this catalog against
vulnerability data, so it must be **accurate and complete**. It does not need to be pretty.

Scripts do the collecting. Your job is to run them, check the result, and fill
in gaps **using evidence only**.

## Rules

1. **Read-only.** Never install, update, restart, or change anything on the system.
2. **Run only the scripts listed in this file.** Do not make up other shell commands.
3. **No network access.** The catalog never leaves this machine.
4. **Never guess versions.** If a version is unknown, write `null` and add the
   component to `collection_gaps`.
5. If a collector fails or a tool is missing, keep going. Record the failure in
   `collection_gaps` instead of stopping.

## Steps

### Step 0: Privileged collection (once, run by the user)

Some collectors lose data without root: `ss -tulpn` process names,
`/proc/<pid>/exe`, the firewall ruleset (`nft`/`ufw`/`iptables`), the effective
sshd config, `/etc/sudoers`, and the container daemon. The agent cannot run
privileged commands, so ask the user to run this and then read what it wrote:

```bash
sudo scripts/collect_as_root.sh --verify
```

It runs `collect.sh` -> `merge_root_evidence.py` -> `validate.py` as root,
read-only, and writes:

| File | Contents |
|------|----------|
| `data/catalog.raw.json` | raw catalog, **with root evidence merged in**, arrays sorted, digest computed |
| `data/root_evidence.json` | privileged probe output: firewall ruleset, sudoers, sshd config, socket→process map, interfaces. Volatile fields (pids, counters) stripped so the content digest is stable. |
| `data/collect_root.log` | every probe with exit codes, plus the full unstripped output |
| `data/.collect_root.journal` | start/finish marker; `status=running` = the run was interrupted |

Artifacts are chowned back to the invoking user (mode 0600), so steps 2-5 run
unprivileged. `--verify` runs the pipeline twice and fails (exit 3) if the
normalized digest differs, proving the run is deterministic. If the journal
says a previous run was interrupted, the next run reports it, sweeps stale
scratch dirs, and re-owns root-owned leftovers.

A gap that says *"needs root"* is only believable if `root_evidence.json`
shows the probe failing. If the evidence shows the tool is simply **not
installed** (e.g. `syft`, `upnpc`, no container runtime) say so in the report;
never install anything to work around it. If root evidence contradicts a gap,
report the contradiction, do not hand-edit the JSON.

### Step 1: Run the collectors

```bash
scripts/collect.sh --out data/catalog.raw.json
```

This runs, in order:

| Collector              | Collects                                                            |
|------------------------|---------------------------------------------------------------------|
| `collect_os.sh`        | `/etc/os-release`, kernel version, pending reboot, auto-updates     |
| `collect_packages.sh`  | dpkg / rpm / apk / pacman packages, as purls with distro qualifier  |
| `collect_containers.sh`| running containers, image names and digests, SBOM per image (syft)  |
| `collect_apps.sh`      | language dependencies (pip, npm, Go, jar) in paths from `config/app_paths.yaml` |
| `collect_exposure.py`  | listening sockets (`ss -tulpn`), firewall rules, UPnP, reverse proxy |
| `collect_hardening.sh` | sshd config, sudoers, users with shell                              |

It also merges `config/manual_assets.yaml` (router, NAS, firmware, and other
things that cannot be scanned).

### Step 1.5: Fold in the privileged evidence

If Step 0 ran, `collect_as_root.sh` has already done this. Do it by hand only
when the collectors were run **without** root and `data/root_evidence.json`
exists:

```bash
scripts/merge_root_evidence.py data/catalog.raw.json data/root_evidence.json
```

Evidence-only, deterministic, idempotent (it re-applies itself to prove the
result is a byte-identical no-op). It fills in what the collectors could not:

| Catalog field | Source probe (root only) |
|---------------|--------------------------|
| `hardening.firewall.state` / `.default_policy` / `.allowed_ports` / `.chains` | `nft -j list ruleset`, else `ufw status`, else `iptables -S` |
| `hardening.sudoers_lines` | `/etc/sudoers` + `/etc/sudoers.d/*` |
| `hardening.ssh_root_login` / `.ssh_password_auth` / `.ssh_ports` | `sshd -T` (effective config), or `sshd_installed=false` |
| `services[].process` / `.exe` / `.component` | `ss -tulpn` + `/proc/<pid>/exe` + `dpkg -S` |
| `hardening.network_interfaces`, `hardening.ip_forward` | `ip -j addr`, `sysctl net.ipv4.ip_forward` |
| `os.reboot_required`, `os.auto_updates` | `/var/run/reboot-required`, `20auto-upgrades` |

It retires the matching *"needs root"* gaps, records a gap quoting the exit
code when a probe failed even as root, and stamps provenance into
`evidence_sources.root_evidence` (probe names + sha256 of each output) and
`hardening.root_evidence_resolved` (one note per category: sshd, sudoers, firewall,
socket_processes, reboot_required, auto_updates). Re-running the merge replaces a
category note and recomputes its own gaps, so an unprivileged catalog can be
upgraded by a later root run without leaving stale notes. Run `validate.py` after it.

### Step 2: Validate

```bash
scripts/validate.py data/catalog.raw.json schema/catalog.schema.json
```

If validation fails, report the error to the user and stop. Do not fix the JSON by hand.

### Step 3: Identify unknown components

List the items the collectors could not identify:

```bash
scripts/list_unknowns.py data/catalog.raw.json
```

For each item, look only at the evidence the script gives you (path,
`--version` output, file header). Then output one JSON object per item:

```json
{"id": "unk-3", "name": "gitea", "version": "1.21.4",
 "purl": "pkg:generic/gitea@1.21.4", "confidence": "high",
 "evidence": "/usr/local/bin/gitea --version → 'Gitea version 1.21.4'"}
```

- `confidence` must be `high`, `medium`, or `low`.
- If the evidence is not enough, set `name`/`version` to `null` and `confidence` to `low`.

Apply your answers with:

```bash
scripts/apply_identifications.py data/catalog.raw.json identifications.json
```

### Step 4: Classify exposure

For each listening service, the collector already sets `bind` and `port`.
Read `hardening.firewall` (`default_policy`, `allowed_ports`, `state`) and
`hardening.network_interfaces` from the catalog — after Step 1.5 these come
from the real ruleset. Without a root run there is no firewall evidence and
every decision falls back to the worst-case rule. Set `exposure` using these
rules **in order**:

1. Port is forwarded on the router (from `manual_assets.yaml`), or UPnP mapping exists → `internet`
2. Bind is `0.0.0.0` / `::` and the firewall allows the port
   (`hardening.firewall.default_policy == "accept"`, the port is in
   `hardening.firewall.allowed_ports`, or `hardening.firewall.filtering ==
   "none"` meaning the host does no packet filtering at all) → `lan`
3. Bind is `127.0.0.1` / `::1` (also check `hardening.network_interfaces`) or
   the firewall blocks the port (`default_policy == "drop"`/`"deny"` and the
   port is not in `allowed_ports`) → `local`
4. Not sure → `lan` (assume the worse case and add a note)

`hardening.ip_forward` and `hardening.sudoers_lines` are context for the
report, not exposure inputs.

Write your decisions to `data/exposure_decisions.json` and apply them:

```bash
scripts/set_exposure.py data/catalog.raw.json data/exposure_decisions.json
```

### Step 5: Finalize

```bash
scripts/finalize.py data/catalog.raw.json --out data/catalog.json --diff data/catalog.prev.json
```

This writes the final catalog and a `catalog.diff.json` showing what changed
since the last run.

## Output format (shortened)

```json
{
  "host": "homelab-01",
  "collected_at": "2026-12-02T10:00:00Z",
  "os": {"id": "debian", "version": "12", "kernel": "6.1.0-28-amd64",
         "reboot_required": false, "auto_updates": true},
  "components": [
    {"purl": "pkg:deb/debian/openssh-server@1:9.2p1-2+deb12u3?distro=debian-12",
     "source": "dpkg", "location": "host"}
  ],
  "services": [
    {"process": "sshd", "component": "pkg:deb/debian/openssh-server@...",
     "exe": "/usr/sbin/sshd", "port": 22, "proto": "tcp", "bind": "0.0.0.0",
     "exposure": "internet", "evidence": "root_evidence.json:socket_processes"}
  ],
  "hardening": {
    "ssh_root_login": false, "ssh_password_auth": true,
    "ssh_ports": [22], "ssh_config_source": "sshd -T (effective config, as root)",
    "sudoers_lines": ["root ALL=(ALL:ALL) ALL"],
    "ip_forward": 0,
    "network_interfaces": [{"ifname": "eth0", "addresses": ["192.168.1.10"]}],
    "firewall": {"state": "nft", "default_policy": "drop",
                 "allowed_ports": [22, 443], "parse": "nft -j list ruleset (as root)"},
    "root_evidence_resolved": {"sudoers": "read as root (6 rules)",
                              "firewall": "ruleset read as root (policy=drop, 2 accepted ports)"}
  },
  "evidence_sources": {
    "root_evidence": {"file": "root_evidence.json", "host": "homelab-01",
                      "probes": [{"name": "sudoers", "rc": 0, "sha256": "9f2c..."}]}},
  "collection_gaps": [
    {"collector": "collect_containers.sh", "reason": "docker not installed"}
  ]
}
```

## Report to the user

When finished, give a short summary (max 10 lines):
- number of components per source (host / containers / apps / manual)
- every service with `exposure: internet`
- hardening issues (e.g. SSH password auth on an internet-facing port), citing
  `hardening.sudoers_lines` and the firewall default policy as evidence
- privileged coverage: what Step 0/1.5 merged (`hardening.root_evidence_resolved`)
  and what stayed unprivileged (e.g. "firewall unreadable even as root")
- anything in `collection_gaps`

Do **not** list all packages. Never paste sudoers rules, sshd config, or
interface addresses into the report beyond what a finding needs.
