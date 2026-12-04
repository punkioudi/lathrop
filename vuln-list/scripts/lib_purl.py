#!/usr/bin/env python3
"""Minimal purl parsing + purl -> OSV ecosystem mapping."""
from urllib.parse import unquote


def parse_purl(purl):
    """Return dict(type, namespace, name, version, qualifiers) or None."""
    if not purl or not purl.startswith("pkg:"):
        return None
    rest = purl[4:].split("#")[0]
    qualifiers = {}
    if "?" in rest:
        rest, q = rest.split("?", 1)
        for pair in q.split("&"):
            if "=" in pair:
                k, v = pair.split("=", 1)
                qualifiers[k] = unquote(v)
    if "/" not in rest:
        return None
    ptype, rest = rest.split("/", 1)
    version = None
    if "@" in rest:
        rest, version = rest.split("@", 1)
    parts = [unquote(p) for p in rest.split("/") if p]
    if not parts:
        return None
    namespace = "/".join(parts[:-1]) or None
    name = parts[-1]
    return {"type": ptype.lower(), "namespace": namespace, "name": name,
            "version": version, "qualifiers": qualifiers}


# deb ecosystems OSV knows; rpm-based distros are not (fully) covered.
DEB_ECOSYSTEMS = {"debian": "Debian", "ubuntu": "Ubuntu", "ubuntu-pro": "Ubuntu"}

def base_ecosystem(eco):
    """'Ubuntu:26.04' -> 'Ubuntu'; OSV keeps a per-release database per line."""
    return (eco or "").split(":")[0]

def osv_query(purl):
    """Map a purl to an OSV package query.
    Returns (query_dict, ecosystem_label) or (None, reason).

    The release-specific ecosystem (Ubuntu:26.04, Debian:12, Alpine:v3.20) is
    used when the catalog recorded a distro: the generic 'Ubuntu' ecosystem
    mixes every release, so one ancient unfixed range makes a current package
    look vulnerable (measured: binutils on 26.04, 287 vs 22 advisories).
    """
    p = parse_purl(purl)
    if not p or not p["version"]:
        return None, "unparseable or no version"
    t, name, ver, qual = p["type"], p["name"], p["version"], p["qualifiers"]

    if t == "deb":
        distro = (p["namespace"] or qual.get("distro", "")).lower()
        base = DEB_ECOSYSTEMS.get(distro.split("-")[0])
        if not base:
            return None, f"unsupported deb distro: {p['namespace']}"
        rel = distro.split("-", 1)[1] if "-" in distro else ""
        eco = f"{base}:{rel}" if base and rel else base
        # OSV Debian lists source package names; strip a epoch from version.
        ver = ver.split(":", 1)[-1]
        return {"package": {"name": name, "ecosystem": eco, "version": ver}}, eco
    if t == "apk":
        rel = (qual.get("distro", "") or "").replace("alpine-", "").replace("v", "")
        eco = f"Alpine:v{rel}" if rel else "Alpine"
        return {"package": {"name": name, "ecosystem": eco,
                            "version": ver.split("-")[0]}}, eco
    if t in ("npm", "pypi", "gem", "cargo", "hex", "hackage"):
        eco = {"npm": "npm", "pypi": "PyPI", "gem": "RubyGems", "cargo": "crates.io",
               "hex": "Hex", "hackage": "Hackage"}[t]
        return {"package": {"name": name, "ecosystem": eco, "version": ver}}, eco
    if t == "golang":
        full = f"{p['namespace']}/{name}" if p["namespace"] else name
        return {"package": {"name": full, "ecosystem": "Go", "version": ver}}, "Go"
    if t == "maven":
        full = f"{p['namespace']}:{name}" if p["namespace"] else name
        return {"package": {"name": full, "ecosystem": "Maven", "version": ver}}, "Maven"
    if t == "docker":
        # OSV "Pack" ecosystem matches image@digest SBOM entries.
        if "@" not in ver:
            return None, "docker image without digest"
        return {"package": {"name": f"{name}@{ver}", "ecosystem": "Pack", "version": ""}}, "Pack"
    return None, f"unsupported purl type: {t}"
