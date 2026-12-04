#!/usr/bin/env python3
"""Version comparison + vulnerable-range evaluation.

Three comparison styles, chosen by ecosystem:
  dpkg    - deb/alpine-ish version strings (epoch, upstream, revision)
  semver  - npm / go / cargo / maven / nuget / rubygems
  loose   - anything else: natural (numeric aware) token comparison

Ranges are the human-readable form used by GHSA and OSV:
  "< 4.2.1", ">= 1.0.0, < 1.2.0", "= 1.2.3", "*", "1.2.4" (fixed version only)
"""

OPS = ("<=", ">=", "<", ">", "=", "!=")


# ---------------------------------------------------------------- dpkg

def _order(ch):
    """dpkg order(): end-of-string lowest, '~' below everything, else ord+1."""
    if ch == "":
        return 0
    if ch == "~":
        return 1
    return ord(ch) + 2


def dpkg_cmp(a, b):
    """Compare two Debian version strings. -1 / 0 / 1."""
    def norm(v):
        v = v.strip()
        if ":" in v:                       # epoch
            ep, v = v.split(":", 1)
            v = v.lstrip()
        if "-" in v[::-1] and "-" in v:    # split upstream-revision (last '-')
            pass
        return v
    a, b = norm(a), norm(b)
    i = j = 0
    while i < len(a) or j < len(b):
        while (i < len(a) or j < len(b)) and not _is_digit(_at(a, i)) \
                and not _is_digit(_at(b, j)):
            c = _order(_at(a, i)) - _order(_at(b, j))
            if c:
                return -1 if c < 0 else 1
            i += 1
            j += 1
        while _at(a, i) == "0":
            i += 1
        while _at(b, j) == "0":
            j += 1
        if _is_digit(_at(a, i)) and _is_digit(_at(b, j)):
            si, sj = i, j
            while _is_digit(_at(a, si)):
                si += 1
            while _is_digit(_at(b, sj)):
                sj += 1
            if (si - i) != (sj - j):
                return -1 if (si - i) < (sj - j) else 1
            seg_a, seg_b = a[i:si], b[j:sj]
            if seg_a != seg_b:
                return -1 if seg_a < seg_b else 1
            i, j = si, sj
            continue
        if _is_digit(_at(a, i)) or _is_digit(_at(b, j)):
            return 1 if _is_digit(_at(a, i)) else -1
    return 0


def _at(s, i):
    return s[i] if i < len(s) else ""


def _is_digit(c):
    return c.isdigit()


# --------------------------------------------------------------- loose

def loose_key(v):
    """Natural sort key: digits compare numerically, letters lexically."""
    out, num, txt = [], "", ""
    for ch in v:
        if ch.isdigit():
            if txt:
                out.append((0, txt, 0))
                txt = ""
            num += ch
        elif ch.isalnum() or ch in "+-.~":
            if num:
                out.append((1, "", int(num)))
                num = ""
            txt += ch
        else:
            if num:
                out.append((1, "", int(num)))
                num = ""
            if txt:
                out.append((0, txt, 0))
                txt = ""
    if num:
        out.append((1, "", int(num)))
    if txt:
        out.append((0, txt, 0))
    return out


def loose_cmp(a, b):
    ka, kb = loose_key(a), loose_key(b)
    for x, y in zip(ka, kb):
        if x != y:
            return -1 if (x[0], x[1], x[2]) < (y[0], y[1], y[2]) else 1
    if ka == kb:
        return 0
    return -1 if len(ka) < len(kb) else 1


def semver_cmp(a, b):
    """Compare with a leading 'v' stripped; falls back to loose_cmp."""
    return loose_cmp(a.lstrip("v"), b.lstrip("v"))


STYLES = {"dpkg": dpkg_cmp, "semver": semver_cmp, "loose": loose_cmp}


def compare(a, b, style="loose"):
    fn = STYLES.get(style, loose_cmp)
    try:
        return fn(a, b)
    except Exception:
        return loose_cmp(a, b)


# --------------------------------------------------------------- ranges

def parse_range(text):
    """'< 4.2.1' / '>= 1.0, < 2.0' / '*' / '1.2.3' -> list of (op, version)."""
    if not text:
        return []
    conds = []
    for chunk in text.split(","):
        c = chunk.strip()
        if not c or c in ("*", "all", "All"):
            continue
        for op in OPS:
            if c.startswith(op):
                conds.append((op, c[len(op):].strip().lstrip("v")))
                break
        else:
            conds.append(("=", c.lstrip("v")))
    return conds


def range_contains(version, text, style="loose"):
    """True if `version` satisfies every condition in the range."""
    conds = parse_range(text)
    if not conds:
        return None                       # range unknown: caller must not guess
    if not version:
        return None
    v = version.split(":", 1)[-1] if style == "dpkg" else version.lstrip("v")
    for op, ver in conds:
        c = compare(v, ver, style)
        ok = {"<": c < 0, "<=": c <= 0, ">": c > 0, ">=": c >= 0,
              "=": c == 0, "!=": c != 0}[op]
        if not ok:
            return False
    return True


def events_contains(version, events, style="loose"):
    """OSV event semantics: introduced <= v < fixed (last_affected is inclusive)."""
    if not version:
        return None
    introduced = last_fixed = last_affected = None
    for ev in events:
        if "introduced" in ev:
            introduced = ev["introduced"]
        if "fixed" in ev:
            last_fixed = ev["fixed"]
        if "last_affected" in ev:
            last_affected = ev["last_affected"]
    if introduced is None:
        return None
    v = version.split(":", 1)[-1] if style == "dpkg" else version.lstrip("v")
    if compare(v, introduced, style) < 0:
        return False
    if last_fixed and compare(v, last_fixed, style) >= 0:
        return False
    if last_affected and compare(v, last_affected, style) > 0:
        return False
    return True


def at_or_above_newest_fix(version, fixed_versions, style="dpkg"):
    """True if the installed version is at/above every fix the advisory publishes.

    OSV distro advisories carry one range per pocket/release line, and some
    ranges have an `introduced` event with no `fixed`, so 'inside some range'
    alone over-reports: cups 2.4.16-1ubuntu1.3 matched an advisory whose newest
    published fix is 2.4.16-1ubuntu1.2. If the installed version is newer than
    the newest fix published for this ecosystem, the distro shipped it.
    """
    fx = [f for f in (fixed_versions or []) if f and f not in ("0", "*")]
    if not fx or not version:
        return False
    newest = fx[0]
    for f in fx[1:]:
        if compare(f, newest, style) > 0:
            newest = f
    return compare(version, newest, style) >= 0


def cpe_range_check(version, start_incl=None, start_excl=None,
                    end_incl=None, end_excl=None, style="loose"):
    """CPE match constraints from NVD cpeMatch objects."""
    if not version:
        return None
    tests = [(">=", start_incl), (">", start_excl), ("<=", end_incl), ("<", end_excl)]
    for op, bound in tests:
        if not bound or bound == "*":
            continue
        c = compare(version, bound, style)
        ok = {">=": c >= 0, ">": c > 0, "<=": c <= 0, "<": c < 0}[op]
        if not ok:
            return False
    return True


# ecosystem label -> (comparison style, purl type it corresponds to)
ECOSYSTEM_STYLE = {
    "debian": "dpkg", "ubuntu": "dpkg", "alpine": "dpkg", "redhat": "dpkg",
    "deb": "dpkg", "apk": "dpkg",
    "npm": "semver", "go": "semver", "crates.io": "semver", "cargo": "semver",
    "maven": "loose", "nuget": "semver", "rubygems": "semver",
    "hex": "loose", "packagist": "loose", "composer": "loose",
    "pypi": "loose", "pyup": "loose", "hackage": "loose", "golang": "semver",
}


def style_for(ecosystem):
    """Ubuntu:26.04 and deb both compare like Debian versions."""
    e = (ecosystem or "").lower()
    if e.split(":")[0] in ("debian", "ubuntu", "alpine", "redhat", "deb", "apk"):
        return "dpkg"
    return ECOSYSTEM_STYLE.get(e, "loose")
