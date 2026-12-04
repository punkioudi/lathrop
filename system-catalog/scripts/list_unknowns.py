#!/usr/bin/env python3
"""Print unknown components with collected evidence for the model to identify.
Evidence = the paths/binaries found; runs `--version` style probes read-only."""
import json, os, subprocess, sys

doc = json.load(open(sys.argv[1]))
unknowns = doc.get("unknowns", [])
if not unknowns:
    print("no unknowns")
    sys.exit(0)

def probe(path):
    """Best-effort, read-only version probes. First matching output wins."""
    for args in (["--version"], ["-v"], ["version"]):
        try:
            r = subprocess.run([path, *args], capture_output=True, text=True,
                               timeout=5)
            out = (r.stdout + "\n" + r.stderr).strip()
            if out:
                return f"{path} {' '.join(args)} -> {out.splitlines()[0][:120]}"
        except Exception:
            pass
    return ""

print(f"{len(unknowns)} unknowns. For each, write one JSON object into "
      f"identifications.json (see SKILL.md step 3):\n")
for u in unknowns:
    ev = u.get("evidence", "")
    if u.get("kind") == "binary" and os.access(u.get("path", ""), os.X_OK):
        ev = probe(u["path"])
    print(json.dumps({"id": u["id"], "kind": u.get("kind"),
                      "path": u.get("path"), "evidence": ev[:300]}))
