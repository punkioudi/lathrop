#!/usr/bin/env python3
"""Merges collector fragments + config/manual_assets.yaml into catalog.raw.json."""
import json, os, socket, sys, time
try:
    import yaml
except ImportError:
    yaml = None

WORK, MANUAL, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
frag_names = ["os", "packages", "containers", "apps", "exposure", "hardening"]

host = socket.gethostname()
os_block = {"id": "unknown", "version": "unknown", "kernel": "unknown",
            "reboot_required": False, "auto_updates": None}
components, services, unknowns, hardening, gaps = [], [], [], {}, []
router = {"port_forwards": []}

for name in frag_names:
    p = os.path.join(WORK, f"{name}.json")
    if not os.path.exists(p):
        gaps.append({"collector": f"{name}.json", "reason": "fragment missing"})
        continue
    try:
        f = json.load(open(p))
    except Exception as e:
        gaps.append({"collector": f"{name}.json", "reason": f"unparseable: {e}"})
        continue
    os_block.update(f.get("os", {}))
    components += f.get("components", [])
    services += f.get("services", [])
    unknowns += f.get("unknowns", [])
    hardening.update(f.get("hardening", {}))
    gaps += f.get("gaps", [])
    if "firewall" in f:
        hardening["firewall"] = f["firewall"]
    if "upnp" in f:
        hardening["upnp_mappings"] = f["upnp"]

# dpkg component placeholders -> real purls using distro qualifier from os block
distro = f"{os_block['id']}-{os_block['version']}".lower()
def resolve(svc):
    c = svc.get("component")
    if isinstance(c, str) and c.startswith("__dpkg__"):
        pkg = c[len("__dpkg__"):]
        match = next((x["purl"] for x in components
                      if x.get("source") == "dpkg"
                      and f"/{pkg}@" in x["purl"]), None)
        svc["component"] = match
resolve_services = [resolve(s) for s in services]

# manual assets (router, NAS, firmware...)
if MANUAL and os.path.exists(MANUAL):
    if yaml is None:
        gaps.append({"collector": "manual_assets", "reason": "pyyaml not installed"})
    else:
        try:
            m = yaml.safe_load(open(MANUAL)) or {}
            for a in m.get("assets", []):
                name = str(a.get("name", "unknown")).lower().replace(" ", "-")
                fw = str(a.get("firmware", "unknown"))
                components.append({"purl": f"pkg:firmware/{name}@{fw}",
                                   "source": "manual", "location": "network",
                                   "type": a.get("type", "device")})
            router["port_forwards"] = m.get("port_forwards", [])
            router["notes"] = m.get("notes", "")
        except Exception as e:
            gaps.append({"collector": "manual_assets", "reason": f"parse error: {e}"})

# dedupe components by purl
seen, deduped = set(), []
for c in components:
    k = c.get("purl")
    if k and k not in seen:
        seen.add(k)
        deduped.append(c)

raw = {"host": host, "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
       "os": os_block, "components": deduped, "services": services,
       "hardening": hardening, "router": router, "unknowns": unknowns,
       "collection_gaps": gaps}
os.makedirs(os.path.dirname(os.path.abspath(OUT)), exist_ok=True)
json.dump(raw, open(OUT, "w"), indent=1)
print(f"OK: raw catalog -> {OUT} "
      f"({len(deduped)} components, {len(services)} services, "
      f"{len(unknowns)} unknowns, {len(gaps)} gaps)")
