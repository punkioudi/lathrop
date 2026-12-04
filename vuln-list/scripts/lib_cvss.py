#!/usr/bin/env python3
"""CVSS v3.x base score from a vector string (enough to rank advisories)."""
import math

AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
AC = {"L": 0.77, "H": 0.44}
UI = {"N": 0.85, "R": 0.62}
CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

def _pr(scopec, pr):
    if pr == "N":
        return 0.85
    if pr == "L":
        return 0.68 if scopec else 0.62
    if pr == "H":
        return 0.50 if scopec else 0.27
    return 0.85

def _roundup(x):
    return math.ceil(x * 10) / 10.0

def score_v3(vector):
    """vector like 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' -> float or None."""
    try:
        m = {}
        for part in vector.split("/"):
            if ":" in part:
                k, v = part.split(":", 1)
                m[k] = v
        scope_changed = m["S"] == "C"
        av, ac, ui = AV[m["AV"]], AC[m["AC"]], UI[m["UI"]]
        pr = _pr(scope_changed, m["PR"])
        c, i, a = CIA[m["C"]], CIA[m["I"]], CIA[m["A"]]
        iss = 1.0 - (1 - c) * (1 - i) * (1 - a)
        if iss <= 0:
            return 0.0
        impact = (7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15) if scope_changed \
            else 6.42 * iss
        expl = 8.22 * av * ac * pr * ui
        return _roundup(min(impact + expl, 10.0)) if impact > 0 else 0.0
    except (KeyError, ValueError, ZeroDivisionError):
        return None

def score_from_osv_severity(severity_list):
    """Pick the best severity entry. Returns (score, vector).
    CVSS:4 vectors are not computed; treated as 9.0 (conservative)."""
    best = (None, None)
    for sev in severity_list or []:
        vec = sev.get("score", "")
        if vec.startswith("CVSS:3"):
            s = score_v3(vec)
            if s is not None and (best[0] is None or s > best[0]):
                best = (s, vec)
        elif vec.startswith("CVSS:4"):
            if best[0] is None or 9.0 > best[0]:
                best = (9.0, vec)
    return best
