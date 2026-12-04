#!/usr/bin/env python3
"""Merge root-privileged evidence (data/root_evidence.json, written by
scripts/collect_as_root.sh) into the raw catalog.

Why: the collectors run unprivileged, so firewall rules, sudoers, the effective
sshd config, /proc/<pid>/exe attribution and reboot-required stay as `null`
plus a "needs root" gap. That evidence exists in root_evidence.json after a
`sudo ... collect_as_root.sh` run; this script folds it into catalog.raw.json
so steps 4 and 5 read real data from the catalog, not from a side file.

Evidence-only. It never invents a value: a field is written only when the root
probe succeeded and its output parsed. A probe that failed as root becomes a
gap that quotes the exit code.

Deterministic and idempotent: same evidence in -> same catalog out (arrays
sorted, keys sorted, no timestamps). Re-applying changes nothing.

Usage:
  merge_root_evidence.py data/catalog.raw.json data/root_evidence.json [--out F]
  merge_root_evidence.py data/catalog.raw.json data/root_evidence.json --check
"""
import argparse
import hashlib
import json
import os
import re
import sys

EVIDENCE_REF = "root_evidence.json"

# PRIV describes the privilege that COLLECTED the evidence, not the process
# reading it: the merge normally runs unprivileged over evidence a root run
# wrote. Set from evidence metadata in main(); never claimed blindly.
PRIV = "unspecified privilege"
PRIV_BASIS = "not determined"
ROOT_ONLY_PROBES = ("sudoers", "nft_ruleset_json", "iptables_rules", "ufw_status")


def privilege_label(ev_doc, probes):
    """Short label used inside notes; the basis is recorded once, in
    evidence_sources, so notes stay readable."""
    uid = ev_doc.get("collected_uid")
    if uid == 0:
        return "root", "collected_uid=0"
    if isinstance(uid, int):
        return f"uid {uid} (not root)", f"collected_uid={uid}"
    won = sorted(n for n in ROOT_ONLY_PROBES if (probes.get(n) or {}).get("rc") == 0)
    if won:
        return "root (inferred)", "root-only probes readable: " + ", ".join(won)
    return (f"uid {os.geteuid()} (unverified)",
            "evidence has no collected_uid; label taken from the merge process")

# gap texts produced by the unprivileged collectors, mapped to the evidence
# that can retire them. Matched on substring; retired only if resolved.
RETIRED_BY = {
    "firewall state unreadable": "firewall",
    "firewall unreadable even as": "firewall",
    "sshd_config not readable": "sshd",
    "no sshd evidence": "sshd",            # merge's own gap: retire once resolved
    "/etc/sudoers not readable": "sudoers",
    "cannot read /proc/": "socket_processes",
    "auto-update state undetectable": "auto_upgrades",
}


def load_evidence(path):
    doc = json.load(open(path))
    probes = {}
    for p in doc.get("probes", []):
        probes[p["name"]] = p
    return doc, probes


def ok(probes, name):
    p = probes.get(name)
    return bool(p) and p.get("rc") == 0 and p.get("text") not in (None, "", [])


def text_of(probes, name):
    p = probes.get(name)
    return "" if not p else (p.get("text") if isinstance(p.get("text"), str) else "")


def json_of(probes, name):
    p = probes.get(name)
    if not p:
        return None
    t = p.get("text")
    if isinstance(t, (list, dict)):
        return t
    if isinstance(t, str) and t.strip():
        try:
            return json.loads(t)
        except ValueError:
            return None
    return None


def note_resolution(doc, key, what):
    """One note per category: a later merge with better evidence replaces the
    older note instead of piling up next to a contradiction."""
    notes = doc["hardening"].setdefault("root_evidence_resolved", {})
    if not isinstance(notes, dict):          # migrate the old list form
        notes = {}
    notes[key] = what
    doc["hardening"]["root_evidence_resolved"] = notes


def add_gap(doc, collector, reason, replace_prefix=None):
    """Gaps are a set: re-applying the same evidence must not duplicate them.
    replace_prefix: drop this collector's older gaps starting with that text,
    so a recomputed finding replaces the stale one instead of stacking."""
    if replace_prefix:
        doc["collection_gaps"] = [
            g for g in doc["collection_gaps"]
            if not (g.get("collector") == collector
                    and str(g.get("reason", "")).startswith(replace_prefix))]
    gap = {"collector": collector, "reason": reason}
    if gap not in doc["collection_gaps"]:
        doc["collection_gaps"].append(gap)


# ---------------------------------------------------------------- sshd ------
def merge_sshd(doc, probes):
    """Returns an evidence key when root evidence resolved the sshd state."""
    h = doc["hardening"]
    if ok(probes, "sshd_effective_config"):
        cfg = text_of(probes, "sshd_effective_config")
        vals = {}
        for line in cfg.splitlines():
            m = re.match(r"^\s*([A-Za-z]+)\s+(.*)$", line)
            if m and "#" not in line[: line.find(m.group(1))]:
                vals[m.group(1).lower()] = m.group(2).strip()  # last wins
        if "permitrootlogin" in vals:
            h["ssh_root_login"] = vals["permitrootlogin"].lower() in (
                "yes", "yes.compromisedpasswords", "without-password")
            h["ssh_permit_root_login"] = vals["permitrootlogin"]
        if "passwordauthentication" in vals:
            h["ssh_password_auth"] = vals["passwordauthentication"].lower() == "yes"
        if "port" in vals:
            ports = [int(x) for x in re.findall(r"\d+", vals["port"])[:4]]
            if ports:
                h["ssh_ports"] = ports
        if "permitrootlogin" in vals or "passwordauthentication" in vals:
            h["ssh_config_source"] = f"sshd -T (effective config, as {PRIV})"
            note_resolution(doc, "sshd", "effective config from `sshd -T`")
            return "sshd"
        return None
    p = probes.get("sshd_installed")
    if p and str(p.get("text", "")).strip().lower() == "false":
        # no ssh server at all: the ssh hardening keys mean "nothing to expose"
        h["ssh_server_installed"] = False
        h["ssh_root_login"] = False
        h["ssh_password_auth"] = None
        h["ssh_config_source"] = "no sshd installed"
        note_resolution(doc, "sshd", "sshd not installed (openssh-server absent) -> "
                            "ssh keys reflect 'no ssh server', not a config read")
        return "sshd"
    if p is None and "sshd_effective_config" not in probes:
        add_gap(doc, "merge_root_evidence.py",
                "no sshd evidence; run scripts/collect_as_root.sh with sudo",
                replace_prefix="no sshd evidence")
    return None


# -------------------------------------------------------------- sudoers -----
def merge_sudoers(doc, probes):
    h = doc["hardening"]
    lines = []
    for name in ("sudoers", "sudoers_d"):
        raw = text_of(probes, name)
        if ok(probes, name):
            for line in raw.splitlines():
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if s.startswith("### "):        # file marker from the probe
                    continue
                lines.append(s)
    if lines:
        seen, uniq = set(), []
        for l in lines:
            if l not in seen:
                seen.add(l)
                uniq.append(l)
        h["sudoers_lines"] = uniq
        h["sudoers_source"] = f"/etc/sudoers + /etc/sudoers.d (as {PRIV})"
        note_resolution(doc, "sudoers", f"read as {PRIV} ({len(uniq)} rules)")
        return "sudoers"
    if ok(probes, "sudoers"):
        h["sudoers_lines"] = []
        note_resolution(doc, "sudoers", f"read as {PRIV} (no non-comment rules)")
        return "sudoers"
    return None


# ------------------------------------------------------------- firewall -----
def parse_nft(nft):
    """Conservative read of `nft -j list ruleset`: base-chain policies for the
    input/forward hooks, and the ports explicitly accepted there."""
    policies, accepts, chains = [], [], []
    for e in (nft or {}).get("nftables", []):
        chain = e.get("chain")
        if not chain:
            continue
        hook_obj = chain.get("hook") or {}
        hook = hook_obj.get("hook")
        if hook not in ("input", "forward"):
            continue
        pol = hook_obj.get("policy")
        policies.append(pol)
        chains.append({"family": chain.get("family"), "table": chain.get("table"),
                       "chain": chain.get("name"), "hook": hook, "policy": pol})
        for rule in chain.get("rules", []) or []:
            verdict, ports = None, []
            for stmt in rule if isinstance(rule, list) else [rule]:
                if not isinstance(stmt, dict):
                    continue
                if "verdict" in stmt:
                    verdict = stmt["verdict"]
                m = stmt.get("match") if isinstance(stmt.get("match"), dict) else None
                if m and m.get("op") in ("tcp", "udp", "sctp", "dccp"):
                    expr = m.get("expr") or {}
                    for key in ("dport", "sport"):
                        v = expr.get(key)
                        if isinstance(v, int):
                            ports.append(v)
                        elif isinstance(v, dict):
                            for s in (v.get("set") or []):
                                if isinstance(s, int):
                                    ports.append(s)
                                elif isinstance(s, list) and len(s) == 2:
                                    ports.extend(range(s[0], min(s[1], s[0] + 1024) + 1))
            if verdict == "accept" and ports:
                accepts.append(sorted(set(ports)))
    if not policies:
        return None
    if any(p == "accept" for p in policies):
        default = "accept"
    elif all(p == "drop" for p in policies):
        default = "drop"
    else:
        default = "unknown"
    ports = sorted({p for group in accepts for p in group})
    return {"default_policy": default,
            "chains": sorted(chains, key=lambda c: (str(c["family"]), str(c["table"]),
                                                    str(c["chain"]), str(c["hook"]))),
            "accepted_ports": ports[:256]}


def parse_ufw(text):
    """`ufw status numbered`: count ALLOW rules and collect their ports."""
    ports, actions = [], 0
    for line in (text or "").splitlines():
        line = re.sub(r"^\s*\[\s*\d+\]\s*", "", line).strip()
        parts = line.split()
        if len(parts) < 2:
            continue
        proto, action = parts[0], parts[1].upper()
        if action != "ALLOW" and "/" not in proto:
            continue
        m = re.match(r"^(\d+)(?:/(tcp|udp))?$", proto)
        if m:
            ports.append(int(m.group(1)))
            actions += 1
    active = "Status: active" in (text or "")
    m = re.search(r"Default:\s*(?:incoming:\s*)?incoming\s+(ACCEPT|DENY|REJECT)", text or "")
    if not m:
        m = re.search(r"Default:\s*(?:incoming:\s*)?(ACCEPT|DENY|REJECT)", text or "")
    default = m.group(1).lower() if m else "unknown"
    return {"default_policy": default, "accepted_ports": sorted(set(ports))[:256],
            "active": active, "allow_rules": actions}


def parse_iptables(text):
    """`iptables -S`: chain policies and explicitly accepted dports."""
    policies, ports = {}, []
    for line in (text or "").splitlines():
        line = line.strip()
        m = re.match(r"^-P\s+(\S+)\s+(ACCEPT|DROP)$", line)
        if m:
            policies[m.group(1)] = m.group(2)
            continue
        m = re.search(r"--dport\s+(\d+)(?::\d+)?\b.*?-j\s+(ACCEPT|DROP|REJECT)", line)
        if m and m.group(1) and m.group(2) == "ACCEPT":
            ports.append(int(m.group(1)))
    filtered = {k: v for k, v in policies.items() if k in ("INPUT", "FORWARD")}
    if filtered and all(v == "ACCEPT" for v in filtered.values()):
        default = "accept"
    elif filtered and all(v == "DROP" for v in filtered.values()):
        default = "drop"
    else:
        default = "unknown"
    return {"default_policy": default, "accepted_ports": sorted(set(ports))[:256],
            "policies": policies}


def merge_firewall(doc, probes):
    """Writes hardening.firewall; returns 'firewall' when root evidence won.

    Reads every available source (nft, ufw, iptables) and reports them all, so
    an *absent* firewall is stated as a finding instead of looking like a gap.
    """
    h = doc["hardening"]
    fw = dict(h.get("firewall") or {})
    # every key below is derived from the probes: drop the previous values so a
    # re-merge can never report a finding that the current evidence contradicts
    for k in ("state", "sources", "default_policy", "accepted_ports",
              "allowed_ports", "chains", "parse", "filtering"):
        fw.pop(k, None)
    sources = {}

    nft = json_of(probes, "nft_ruleset_json")
    if nft is not None:
        fw["state"] = "nft"
        fw["ruleset_sha256"] = probes["nft_ruleset_json"].get("sha256")
        parsed = parse_nft(nft)
        sources["nft"] = parsed if parsed else {
            "default_policy": "accept", "accepted_ports": [],
            "note": "ruleset has no input/forward chains -> no packet filtering"}

    if ok(probes, "ufw_status"):
        sources["ufw"] = parse_ufw(text_of(probes, "ufw_status"))

    for name in ("iptables_rules", "ip6tables_rules"):
        if ok(probes, name):
            sources[name] = parse_iptables(text_of(probes, name))

    if not sources:
        h["firewall"] = fw
        fails = [f"{n} (rc={probes[n]['rc']})" for n in
                 ("nft_ruleset_json", "ufw_status", "iptables_rules")
                 if n in probes and probes[n].get("rc") != 0]
        if fails:
            add_gap(doc, "merge_root_evidence.py",
                    "firewall unreadable even as " + PRIV + ": " +
                    ", ".join(sorted(fails)),
                    replace_prefix="firewall unreadable even as")
        return None

    fw["sources"] = {k: sources[k] for k in sorted(sources)}
    if sources.get("nft", {}).get("chains"):
        primary, fw["parse"] = sources["nft"], f"nft -j list ruleset (as {PRIV})"
    elif sources.get("ufw", {}).get("active"):
        primary, fw["parse"] = sources["ufw"], f"ufw status numbered (as {PRIV})"
    elif "iptables_rules" in sources:
        primary, fw["parse"] = sources["iptables_rules"], f"iptables -S (as {PRIV})"
    else:
        primary = next(iter(sources.values()))
        fw["parse"] = f"{min(sources)} (as {PRIV})"
    fw["state"] = ("ufw" if sources.get("ufw", {}).get("active")
                   else "nft" if "nft" in sources
                   else "iptables" if "iptables_rules" in sources else "unknown")
    fw["default_policy"] = primary.get("default_policy", "unknown")
    fw["accepted_ports"] = primary.get("accepted_ports", [])
    fw["allowed_ports"] = fw["accepted_ports"]
    if "chains" in primary:
        fw["chains"] = primary["chains"]

    nft_empty = sources.get("nft", {}).get("note", "").endswith("no packet filtering")
    ufw_off = sources.get("ufw", {}).get("active") is False
    ipt_accept = sources.get("iptables_rules", {}).get("default_policy") == "accept"
    if nft_empty and ufw_off and ipt_accept:
        fw["filtering"] = "none"
        note_resolution(doc, "firewall",
                        "no packet filtering on this host: nft ruleset has no "
                        "input/forward chains, ufw inactive, iptables INPUT and "
                        f"FORWARD policies ACCEPT (read as {PRIV})")
    else:
        fw.pop("filtering", None)
        note_resolution(doc, "firewall",
                        "ruleset read as " + PRIV + ": " + ", ".join(
                            f"{k}={sources[k].get('default_policy', '?')}"
                            for k in sorted(sources)))
    h["firewall"] = fw
    return "firewall"


# ------------------------------------------------- socket process owners ----
def merge_sockets(doc, probes):
    rows = json_of(probes, "socket_processes")
    if not isinstance(rows, list) or not rows:
        return None
    dpkg = {c["purl"]: c for c in doc["components"] if c.get("source") == "dpkg"}

    def purl_for(pkg):
        if not pkg:
            return None
        hit = next((p for p in dpkg if f"/{pkg}@" in p), None)
        return hit

    filled = 0
    by_key = {}
    for r in rows:
        by_key.setdefault((r.get("proto"), r.get("port"), r.get("bind")), r)
    for svc in doc.get("services", []):
        r = by_key.get((svc.get("proto"), svc.get("port"), svc.get("bind")))
        if not r:
            continue
        changed = False
        if svc.get("process") in (None, "") and r.get("process"):
            svc["process"] = r["process"]
            changed = True
        if r.get("exe"):
            svc["exe"] = r["exe"]
            changed = True
        if svc.get("component") in (None, ""):
            p = purl_for(r.get("dpkg_package"))
            if p:
                svc["component"] = p
                svc["component_source"] = f"dpkg -S {r.get('exe')}"
                changed = True
            elif r.get("dpkg_package"):
                svc["dpkg_package"] = r["dpkg_package"]
                changed = True
        if changed:
            svc["evidence"] = f"{EVIDENCE_REF}:socket_processes"
            filled += 1
    if filled:
        note_resolution(doc, "socket_processes", f"attribution filled for "
                            f"{filled} listening services ({PRIV} /proc reads)")
    unresolved = [f"{s['proto']}/{s['port']}@{s['bind']}"
                  for s in doc.get("services", []) if not s.get("process")]
    if unresolved:
        add_gap(doc, "merge_root_evidence.py",
                "no process owner for " + ", ".join(sorted(unresolved)) +
                " (kernel-owned socket or probe gap)",
                replace_prefix="no process owner for")
    return "socket_processes" if filled else None


# ------------------------------------------------------------ interfaces ----
def merge_network(doc, probes):
    h = doc["hardening"]
    ifaces = json_of(probes, "ip_addr")
    if isinstance(ifaces, list):
        h["network_interfaces"] = [
            {"ifname": i.get("ifname"),
             "addresses": sorted({a.get("local") for a in (i.get("addrs") or [])
                                  if a.get("local")})}
            for i in ifaces]
        h["network_interfaces_sha256"] = probes["ip_addr"]["sha256"]
    if ok(probes, "ip_forward"):
        v = text_of(probes, "ip_forward").strip()
        if v in ("0", "1"):
            h["ip_forward"] = int(v)


# ------------------------------------------------------------------ misc ----
def merge_misc(doc, probes):
    hits = []
    h = doc["hardening"]
    if "reboot_required" in probes:
        p = probes["reboot_required"]
        t = (p.get("text") or "").strip()
        if p.get("rc") == 0 and t:
            doc["os"]["reboot_required"] = True
            note_resolution(doc, "reboot_required", "flag present")
            hits.append("reboot_required")
        elif p.get("rc") != 0:
            # as root, `cat` failing on this path means the file is absent
            doc["os"]["reboot_required"] = False
            note_resolution(doc, "reboot_required", f"no /var/run/reboot-required (confirmed as {PRIV})")
            hits.append("reboot_required")
    if ok(probes, "auto_upgrades"):
        txt = text_of(probes, "auto_upgrades")
        if "Unattended-Upgrade" in txt:
            doc["os"]["auto_updates"] = 'Unattended-Upgrade "1"' in txt
            note_resolution(doc, "auto_updates", "state read from 20auto-upgrades")
            hits.append("auto_upgrades")
    p = probes.get("rt_docker_info")
    if p and p.get("rc") not in (0, 127):
        add_gap(doc, "merge_root_evidence.py",
                f"container runtime present but unreachable as {PRIV} "
                f"(docker info rc={p['rc']})")
    return hits


def retire_gaps(doc, resolved):
    kept, retired = [], 0
    for g in doc.get("collection_gaps", []):
        reason = g.get("reason", "")
        hit = next((key for key, ev in RETIRED_BY.items()
                    if key in reason and ev in resolved), None)
        if hit:
            retired += 1
            continue
        kept.append(g)
    doc["collection_gaps"] = kept
    return retired


def canonical(doc):
    doc["components"] = sorted(
        doc.get("components", []),
        key=lambda c: (str(c.get("source")), str(c.get("location")), str(c.get("purl"))))
    doc["services"] = sorted(
        doc.get("services", []),
        key=lambda s: (str(s.get("proto")), int(s.get("port") or 0),
                       str(s.get("bind")), str(s.get("process"))))
    doc["collection_gaps"] = sorted(
        doc.get("collection_gaps", []),
        key=lambda g: (str(g.get("collector")), str(g.get("reason"))))


def digest(doc):
    stable = {k: v for k, v in doc.items() if k != "collected_at"}
    return hashlib.sha256(json.dumps(stable, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("raw")
    ap.add_argument("evidence")
    ap.add_argument("--out", default=None)
    ap.add_argument("--check", action="store_true",
                    help="report the effect and exit without writing")
    a = ap.parse_args()

    if not os.path.exists(a.evidence):
        sys.exit(f"FATAL: {a.evidence} not found. Run: "
                 f"sudo scripts/collect_as_root.sh (read-only, writes the evidence)")

    doc = json.load(open(a.raw))
    doc.setdefault("hardening", {})
    doc.setdefault("collection_gaps", [])
    ev_doc, probes = load_evidence(a.evidence)

    global PRIV, PRIV_BASIS
    PRIV, PRIV_BASIS = privilege_label(ev_doc, probes)

    before_gaps = len(doc["collection_gaps"])
    resolved_keys = set()
    for key in (merge_sshd(doc, probes), merge_sudoers(doc, probes),
                merge_firewall(doc, probes), merge_sockets(doc, probes)):
        if key:
            resolved_keys.add(key)
    merge_network(doc, probes)
    for key in merge_misc(doc, probes):
        resolved_keys.add(key)

    note_resolution(doc, "provenance", "probe digests in evidence_sources.root_evidence")
    retired = retire_gaps(doc, resolved_keys)
    canonical(doc)

    doc["evidence_sources"] = {
        "root_evidence": {
            "file": os.path.basename(a.evidence),
            "host": ev_doc.get("host"),
            "privilege": PRIV,
            "privilege_basis": PRIV_BASIS,
            "probes": sorted([{"name": p["name"], "rc": p["rc"], "sha256": p["sha256"]}
                              for p in ev_doc.get("probes", [])],
                             key=lambda p: p["name"]),
        }}
    d1 = digest(doc)

    if a.check:
        print(f"CHECK only (nothing written): {doc['evidence_sources']['root_evidence']['probes'].__len__()} probes, "
              f"gaps {before_gaps} -> {len(doc['collection_gaps'])}, digest {d1}")
        return 0

    out = a.out or a.raw
    json.dump(doc, open(out, "w"), indent=1, sort_keys=True)

    # idempotency: re-applying the same evidence must be a no-op
    again = json.load(open(out))
    rk = set()
    for key in (merge_sshd(again, probes), merge_sudoers(again, probes),
                merge_firewall(again, probes), merge_sockets(again, probes)):
        if key:
            rk.add(key)
    merge_network(again, probes)
    for key in merge_misc(again, probes):
        rk.add(key)
    retire_gaps(again, rk)
    canonical(again)
    idem = digest(again) == d1

    print(f"OK: root evidence merged into {out}")
    print(f"    probes used: {len(probes)}  "
          f"gaps: {before_gaps} -> {len(doc['collection_gaps'])} ({retired} retired as resolved)")
    notes = doc["hardening"].get("root_evidence_resolved") or {}
    if isinstance(notes, dict):
        print("    resolved:")
        for k in sorted(notes):
            print(f"      {k}: {notes[k]}")
    else:
        print(f"    resolved: {notes}")
    fw = doc["hardening"].get("firewall") or {}
    print(f"    firewall: state={fw.get('state')} default={fw.get('default_policy')} "
          f"accepted={len(fw.get('accepted_ports') or [])}")
    print(f"    ssh: root_login={doc['hardening'].get('ssh_root_login')} "
          f"password_auth={doc['hardening'].get('ssh_password_auth')} "
          f"(source: {doc['hardening'].get('ssh_config_source', 'n/a')})")
    print(f"    idempotent: {'yes' if idem else 'NO -- merge is not stable'}")
    return 0 if idem else 3


if __name__ == "__main__":
    sys.exit(main())
