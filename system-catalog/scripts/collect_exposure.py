#!/usr/bin/env python3
"""Writes $WORK/exposure.json: listening sockets + firewall/UPnP state.
Read-only. Process names require privileges; missing data -> gaps."""
import json, os, re, subprocess, sys

WORK = sys.argv[1]
GAPS = []


def sh(cmd, timeout=15):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout, r.returncode
    except FileNotFoundError:
        return "", 127
    except Exception:
        return "", 1


def gap(reason):
    GAPS.append({"collector": "collect_exposure.py", "reason": reason})


# --- listening sockets -------------------------------------------------
services = []
out, rc = sh(["ss", "-tulpn"])
if rc != 0:
    gap("`ss -tulpn` failed")
else:
    seen = set()
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 5:
            continue
        proto, local = parts[0], parts[4]
        m = re.search(r'^(.*):(\d+)$', local)
        if not m:
            continue
        bind, port = m.group(1).strip("[]"), int(m.group(2))
        if port == 0:
            continue
        proc, pid = None, None
        pm = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
        if pm:
            proc, pid = pm.group(1), int(pm.group(2))
        key = (proto, port, bind, proc)
        if key in seen:
            continue
        seen.add(key)
        svc = {"process": proc, "component": None, "port": port,
               "proto": proto, "bind": bind, "exposure": None}
        # map process exe -> dpkg package when possible
        if pid:
            try:
                exe = os.readlink(f"/proc/{pid}/exe")
                svc["exe"] = exe
                o, r2 = sh(["dpkg", "-S", exe], timeout=5)
                m2 = re.match(r'^([^:]+): ', o)
                if r2 == 0 and m2:
                    pkg = m2.group(1)
                    svc["process"] = svc["process"] or pkg
                    svc["component"] = f"__dpkg__{pkg}"  # resolved in merge_raw
            except OSError:
                gap(f"cannot read /proc/{pid}/exe for port {port} "
                    "(needs root); process unidentified")
        services.append(svc)

# --- firewall ----------------------------------------------------------
firewall = {"state": "unknown", "allowed_ports": []}
out, rc = sh(["nft", "-j", "list", "ruleset"])
if rc == 0 and out.strip():
    firewall["state"] = "nft"
    firewall["nft_ruleset"] = out  # raw json kept for the exposure step
else:
    out, rc = sh(["ufw", "status", "numbered"])
    if rc == 0:
        firewall["state"] = "ufw"
        firewall["ufw_status"] = out
    else:
        out, rc = sh(["iptables", "-S"])
        if rc == 0:
            firewall["state"] = "iptables"
            firewall["iptables_rules"] = out
        else:
            gap("firewall state unreadable (nft/ufw/iptables need root)")

# --- UPnP mappings -----------------------------------------------------
upnp = []
out, rc = sh(["upnpc", "-l"])
if rc == 0:
    for m in re.finditer(r'\d+.*?(\d+)\s+(?:TCP|UDP)\s+(.*?)\((\d+)\)', out):
        upnp.append({"external_port": int(m.group(1)),
                     "desc": m.group(2), "internal_port": int(m.group(3))})
else:
    gap("UPnP mappings not enumerable (upnpc not installed)")

json.dump({"services": services, "firewall": firewall, "upnp": upnp,
           "gaps": GAPS}, open(os.path.join(WORK, "exposure.json"), "w"), indent=1)
print(f"exposure: {len(services)} listening sockets", file=sys.stderr)
