#!/usr/bin/env bash
# Writes $WORK/apps.json: language deps + unidentified binaries (as unknowns).
set -u
WORK="$1"
SKILL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
python3 - "$WORK" "$SKILL_DIR/config/app_paths.yaml" <<'PYEOF'
import json, os, re, subprocess, sys, pathlib
try:
    import yaml
    cfg = yaml.safe_load(open(sys.argv[2])) or {}
except Exception as e:
    cfg = {"paths": ["/opt", "/srv", "/usr/local"]}
    print(f"warning: app_paths.yaml unreadable ({e}); using defaults", file=sys.stderr)

paths = [p for p in cfg.get("paths", []) if os.path.isdir(p)]
max_unknowns = int(cfg.get("max_unknowns", 25))
comps, gaps, unknowns = [], [], []

def run(cmd, timeout=10):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout
    except Exception:
        return ""

# 1) virtualenvs / venv pips under configured paths
pythons = set()
for base in paths:
    for root, dirs, _ in os.walk(base):
        if root.endswith("/bin"):
            for d in list(dirs):
                pass
        for name in dirs + []:
            pass
# simpler: glob for */bin/python* and bin/python* in venv markers
for base in paths:
    for pat in ("*/bin/python3", "*/bin/python", "*/*/bin/python3", "bin/python3"):
        for py in pathlib.Path(base).glob(pat):
            if (py.parent.parent / "pyvenv.cfg").exists() or "venv" in str(py) or str(py.parent.parent) == base:
                pythons.add(str(py))
for py in sorted(pythons):
    out = run([py, "-m", "pip", "list", "--format=json"])
    if not out.strip():
        gaps.append({"collector": "collect_apps.sh",
                     "reason": f"pip list failed/empty for {py} (pip missing?)"})
        continue
    try:
        for pkg in json.loads(out):
            comps.append({"purl": f"pkg:pypi/{pkg['name']}@{pkg['version']}",
                          "source": f"pip:{py}", "location": "host"})
    except Exception:
        gaps.append({"collector": "collect_apps.sh", "reason": f"unparseable pip output for {py}"})

# 2) npm global packages
if shutil_which := __import__("shutil").which("npm"):
    out = run([shutil_which, "ls", "-g", "--depth=0", "--json"], timeout=60)
    try:
        deps = json.loads(out).get("dependencies", {})
        for name, info in deps.items():
            v = info.get("version", "")
            if v:
                comps.append({"purl": f"pkg:npm/{name}@{v}",
                              "source": "npm-global", "location": "host"})
    except Exception:
        gaps.append({"collector": "collect_apps.sh", "reason": "npm global list unparseable"})

# 3) jars/wars under configured paths -> unknowns (no java to introspect safely)
for base in paths:
    for ext in ("*.jar", "*.war"):
        for f in pathlib.Path(base).glob(f"**/{ext}"):
            if len(unknowns) >= max_unknowns:
                break
            head = ""
            try:
                import zipfile
                with zipfile.ZipFile(f) as z:
                    for cand in ("META-INF/MANIFEST.MF",):
                        if cand in z.namelist():
                            head = z.read(cand).decode("utf-8", "replace")[:400]
                            break
            except Exception:
                pass
            unknowns.append({"id": f"unk-{len(unknowns)}", "kind": "jar",
                             "path": str(f), "evidence": head})

# 4) unversioned executables in /usr/local/bin -> unknowns candidates
for bindir in ("/usr/local/bin", "/usr/local/sbin", "/opt/bin"):
    if not os.path.isdir(bindir):
        continue
    for f in sorted(os.listdir(bindir)):
        full = os.path.join(bindir, f)
        if not os.path.isfile(full) or not os.access(full, os.X_OK) or f.endswith(".py"):
            continue
        owned = run(["dpkg", "-S", full], timeout=5)
        # owned => first line like "coreutils: /usr/bin/foo"
        if re.match(r'^[a-z0-9.+-]+: /', owned):
            continue  # owned by a package
        if len(unknowns) >= max_unknowns:
            break
        unknowns.append({"id": f"unk-{len(unknowns)}", "kind": "binary",
                         "path": full, "evidence": ""})

json.dump({"components": comps, "unknowns": unknowns, "gaps": gaps},
          open(os.path.join(sys.argv[1], "apps.json"), "w"), indent=1)
print(f"apps: {len(comps)} components, {len(unknowns)} unknowns", file=sys.stderr)
PYEOF
