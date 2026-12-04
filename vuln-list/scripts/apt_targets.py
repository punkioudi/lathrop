#!/usr/bin/env python3
"""Turn advisory items into "update X to Y" - read-only, no network.

Usage: apt_targets.py data/vulns.merged.json --out data/update_targets.json

`apt-cache policy <pkg>` is a local query against the package index (no
downloads, no changes): it answers the one question an advisory leaves open,
"is a fix actually available for this release?"

  update-available  candidate is newer than installed  -> the update fixes it
  up-to-date        candidate == installed             -> no fix published yet
                                                   (mitigate, or accept)
  unknown           package not in apt (kernel, snap stub, foreign arch)
"""
import argparse, json, pathlib, re, subprocess, sys
from datetime import datetime, timezone

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from lib_purl import parse_purl                        # noqa: E402
from lib_versions import dpkg_cmp                      # noqa: E402


def apt_policy(packages):
    """One `apt-cache policy` call for many packages (local, read-only)."""
    out = {}
    if not packages:
        return out
    try:
        r = subprocess.run(["apt-cache", "policy"] + packages,
                           capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as e:
        print(f"warning: apt-cache policy unavailable: {e}", file=sys.stderr)
        return out
    current = None
    for line in (r.stdout or "").splitlines():
        m = re.match(r"^(\S+):$", line)
        if m:
            current = m.group(1)
            out[current] = {}
            continue
        if current is None:
            continue
        m = re.match(r"^\s+Installed:\s+(.*)$", line)
        if m:
            out[current]["installed"] = m.group(1).strip()
            continue
        m = re.match(r"^\s+Candidate:\s+(.*)$", line)
        if m:
            out[current]["candidate"] = m.group(1).strip()
            continue
        m = re.match(r"^\s+\d+\s+(\S+)", line)
        if m and "origin" not in out[current] and "security" in m.group(1):
            out[current]["origin"] = m.group(1)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("vulns")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    data = json.loads(pathlib.Path(args.vulns).read_text())
    comps = {}
    for m in data.get("matches", []):
        p = parse_purl(m.get("purl") or "")
        if not p:
            continue
        name, ver = p["name"], p["version"]
        cur = comps.get(name)
        rank = {"internet": 3, "lan": 2, "unknown": 1, "local": 0}
        if cur is None or rank.get(m.get("exposure"), 1) > rank.get(cur[2], 1):
            comps[name] = (m["purl"], ver, m.get("exposure"))

    names = sorted(comps)
    policy = {}
    for i in range(0, len(names), 60):
        policy.update(apt_policy(names[i:i + 60]))

    checks, available, uptodate, unknown, gone = [], [], [], [], []
    for name in names:
        purl, ver, exposure = comps[name]
        info = policy.get(name, {})
        cand = info.get("candidate", "")
        inst = info.get("installed") or ver
        if not inst or inst.startswith("(none)"):
            # the catalog lists it, apt says it is not installed: stale inventory
            status, target, inst = "not-installed", None, inst
        elif not cand or cand == "(none)":
            status, target = "unknown", None
        else:
            try:
                newer = dpkg_cmp(cand, inst) > 0
            except Exception:
                newer = cand != inst
            status, target = ("update-available", cand) if newer else ("up-to-date", None)
        rec = {"purl": purl, "package": name, "installed": inst,
               "candidate": cand or None, "target": target, "status": status,
               "exposure": exposure,
               "security_pocket": bool(info.get("origin", "").startswith(
                   ("http://security.", "https://security.")))}
        checks.append(rec)
        (available if status == "update-available" else
         uptodate if status == "up-to-date" else
         gone if status == "not-installed" else unknown).append(rec)

    result = {"generated_at": datetime.now(timezone.utc)
              .isoformat(timespec="seconds"),
              "method": "apt-cache policy (local package index, read-only, no network)",
              "checked": len(checks),
              "update_available": len(available),
              "no_fix_published": len(uptodate),
              "not_in_apt": len(unknown),
              "not_installed": len(gone),
              "packages": {c["package"]: c for c in checks}}
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2))
    print(f"OK: {len(available)} packages have a fix in the archive, "
          f"{len(uptodate)} have no fix published yet, {len(gone)} no longer "
          f"installed (stale catalog), {len(unknown)} not in apt -> {args.out}")


if __name__ == "__main__":
    main()
