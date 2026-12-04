#!/usr/bin/env bash
# Orchestrates all collectors into one raw catalog. Read-only.
set -u
SKILL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    *) echo "usage: collect.sh --out <file>" >&2; exit 2 ;;
  esac
done
[[ -z "$OUT" ]] && { echo "usage: collect.sh --out <file>" >&2; exit 2; }

WORK="$(mktemp -d /tmp/syscat.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

run() {
  local name="$1"
  if ! bash "$SKILL_DIR/scripts/$name" "$WORK" 2>>"$WORK/stderr.log"; then
    printf '{"collector":"%s","reason":"collector exited non-zero (see stderr)"}' \
      "$name" > "$WORK/gap.$name.json"
  fi
}

run collect_os.sh
run collect_packages.sh
run collect_containers.sh
run collect_apps.sh
python3 "$SKILL_DIR/scripts/collect_exposure.py" "$WORK" 2>>"$WORK/stderr.log" || \
  printf '{"collector":"collect_exposure.py","reason":"exited non-zero"}' > "$WORK/gap.exposure.json"
run collect_hardening.sh

python3 "$SKILL_DIR/scripts/merge_raw.py" "$WORK" "$SKILL_DIR/config/manual_assets.yaml" "$OUT"
