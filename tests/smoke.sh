#!/usr/bin/env bash
# Offline smoke test: runs the full advisory pipeline on synthetic fixtures.
# No network, no root, no package manager access.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CAT="$ROOT/system-catalog"
VL="$ROOT/vuln-list"
FIX="$ROOT/tests/fixtures"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

pass() { printf 'ok   %s\n' "$1"; }
fail() { printf 'FAIL %s\n' "$1" >&2; exit 1; }
want() { grep -q -- "$2" "$1" || fail "$3 (expected to find '$2' in $(basename "$1"))"; pass "$3"; }

step() { printf '\n== %s\n' "$1"; }

step "python syntax"
python3 -m compileall -q "$CAT/scripts" "$VL/scripts" >/dev/null && pass "all scripts compile"

step "schema validation (system-catalog/scripts/validate.py)"
python3 "$CAT/scripts/validate.py" "$FIX/catalog.sample.json" "$CAT/schema/catalog.schema.json"

step "feed x catalog (vuln-list/scripts/match_threats.py)"
python3 "$VL/scripts/match_threats.py" "$FIX/catalog.sample.json" "$FIX/threats.sample.json" \
  --out "$WORK/vulns.raw.json" --config "$VL/config/threat_feeds.json"

step "prioritize (vuln-list/scripts/prioritize.py)"
python3 "$VL/scripts/prioritize.py" "$WORK/vulns.raw.json" "$FIX/catalog.sample.json" \
  --config "$VL/config/priorities.json" --kev-cache "$FIX/kev_cache.sample.json" \
  --out "$WORK/vulns.prioritized.json"

step "render advisory (vuln-list/scripts/render_report.py)"
python3 "$VL/scripts/render_report.py" "$WORK/vulns.prioritized.json" \
  --out "$WORK/advisory.md" --context "$WORK/vulns.raw.json" \
  --threats "$FIX/threats.sample.json" --catalog "$FIX/catalog.sample.json"

step "assertions on the matched data"
python3 - "$WORK/vulns.raw.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
by_cve = {v["cve"]: v for m in d["matches"] for v in m["vulns"]}
assert by_cve["CVE-2099-0001"]["match_confidence"] == "exact", by_cve["CVE-2099-0001"]
assert by_cve["CVE-2099-0002"]["match_confidence"] == "name-only", by_cve["CVE-2099-0002"]
assert by_cve["CVE-2099-0002"].get("needs_verification"), "KEV name hit must be flagged"
assert by_cve["CVE-2099-0003"]["match_confidence"].startswith("cpe"), by_cve["CVE-2099-0003"]
na = {t["cve"] for t in d["threats_not_applicable"]}
assert "CVE-2099-0004" in na, "Appliance is not installed: must be reported as not applicable"
unmapped = {u["purl"] for u in d["unmapped"]}
assert any("linux-kernel" in p for p in unmapped), "kernel is outside mechanical feed coverage"
assert "pkg:pypi/requests@2.31.0" in unmapped, "ecosystem with no feed entry -> unmapped"
print("ok   tiers: exact / cpe / name-only labelled, non-installed product refuted")
PY

step "assertions on prioritization"
python3 - "$WORK/vulns.prioritized.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
items = d["items"]
assert items, "no items produced"
assert items[0]["vuln"].get("kev"), "KEV hits must sort first"
ssh = [i for i in items if "openssh" in i["purl"]]
assert ssh and all(i["exposure"] == "internet" for i in ssh), ssh
print(f"ok   {len(items)} items, counts={d['counts']}, exposure inherited from services")
PY

step "assertions on the rendered report"
want "$WORK/advisory.md" "## Bottom line" "report opens with the bottom line"
want "$WORK/advisory.md" "CVE-2099-0001" "report lists the exact-match package"
want "$WORK/advisory.md" "Exploited in the wild (CISA KEV)" "KEV findings are called out separately"
want "$WORK/advisory.md" "Reachable from the network, no fix published" \
  "internet-facing findings with no published fix get their own section"
want "$WORK/advisory.md" "does not have" "feed items ruled out are reported, not dropped"
want "$WORK/advisory.md" "How far to trust this" "report states its own coverage limits"

step "apt target lookup (needs apt-cache; skipped when absent)"
if command -v apt-cache >/dev/null; then
  python3 "$VL/scripts/apt_targets.py" "$WORK/vulns.raw.json" --out "$WORK/update_targets.json"
  want "$WORK/update_targets.json" "openssh-server" "apt target lookup saw the affected deb package"
else
  printf 'skip apt_targets.py (apt-cache not installed)\n'
fi

printf '\nSMOKE TEST PASSED\n'
