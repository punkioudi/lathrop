#!/usr/bin/env bash
#
# collect_as_root.sh -- run the system-catalog collectors with root, once,
# deterministically, and leave every command output in files the agent can read.
#
# Why this exists:
#   Several collectors in this skill silently lose data when unprivileged:
#     - collect_exposure.py  : `ss -tulpn` process names, /proc/<pid>/exe,
#                              nft/ufw/iptables ruleset
#     - collect_hardening.sh : effective sshd config (`sshd -T`), /etc/sudoers
#     - collect_containers.sh: container daemon reachable only by root
#   The agent runs unprivileged and must not run privileged commands
#   interactively, so a human runs this script with sudo and the agent reads
#   the captured outputs afterwards.
#
# Guarantees:
#   READ-ONLY      -- no install, update, removal, restart, or config change.
#                     The only writes are into this skill's data dir (mode 0600)
#                     and a scratch dir under it. Nothing leaves the machine.
#   DETERMINISTIC  -- fixed locale (LC_ALL=C), fixed TZ (UTC), fixed probe
#                     order, volatile noise stripped (PIDs, socket queue
#                     counters, interface packet counters, run durations),
#                     arrays sorted. A normalized digest is printed.
#                     --verify runs the pipeline twice and proves byte-stability.
#   CRASH-SAFE     -- a journal records start/finish. If the machine dies
#                     mid-run, the next run detects the stale journal, sweeps
#                     leftover scratch dirs, and re-owns root-owned files so
#                     the unprivileged agent can continue in place.
#   OWNERSHIP      -- every artifact is chowned back to the invoking user
#                     (SUDO_UID) with mode 0600: the agent can read sudoers /
#                     sshd output, other users on the box cannot.
#
# Usage:
#   sudo scripts/collect_as_root.sh              # full privileged run
#   sudo scripts/collect_as_root.sh --verify      # + prove run-to-run stability
#   sudo scripts/collect_as_root.sh --probe-only  # privileged evidence only
#   scripts/collect_as_root.sh --dry-run          # run unprivileged (self-test):
#                                                 # collectors run, root probes fail
#
set -Eeuo pipefail

# ---- determinism: same locale, timezone, and creation mask every run -------
export LC_ALL=C LANG=C TZ=UTC
umask 077

VERSION="1.0.0"
SKILL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$SKILL_DIR/data"
SCHEMA="$SKILL_DIR/schema/catalog.schema.json"
PROBE_TIMEOUT=25
COLLECT_TIMEOUT=1200
VERIFY=0 DRY=0 PROBE_ONLY=0 KEEP_WORK=0

die()  { printf 'FATAL: %s\n' "$*" >&2; exit 2; }
LOG_FILE=""
# every line goes to stdout AND to the log, so the agent can read the whole run
note() { printf '%s\n' "$*"; if [[ -n "$LOG_FILE" ]]; then printf '%s\n' "$*" >> "$LOG_FILE"; fi; }
sha()  { python3 -c 'import sys,hashlib;sys.stdout.write(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())'; }

usage() { sed -n '3,44p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

RAW_OUT="$OUT_DIR/catalog.raw.json"
EVIDENCE="$OUT_DIR/root_evidence.json"
LOG="$OUT_DIR/collect_root.log"
JOURNAL="$OUT_DIR/.collect_root.journal"
set_paths() {
  RAW_OUT="$OUT_DIR/catalog.raw.json"
  EVIDENCE="$OUT_DIR/root_evidence.json"
  LOG="$OUT_DIR/collect_root.log"
  JOURNAL="$OUT_DIR/.collect_root.journal"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir)    OUT_DIR="$(realpath -m "${2:?--out-dir needs a path}")"; set_paths; shift 2 ;;
    --verify)     VERIFY=1; shift ;;
    --probe-only) PROBE_ONLY=1; shift ;;
    --dry-run)    DRY=1; shift ;;
    --keep-work)  KEEP_WORK=1; shift ;;
    --timeout)    PROBE_TIMEOUT="${2:?--timeout needs seconds}"; shift 2 ;;
    --collect-timeout) COLLECT_TIMEOUT="${2:?--collect-timeout needs seconds}"; shift 2 ;;
    -h|--help)    usage; exit 0 ;;
    *)            die "unknown argument: $1 (see --help)" ;;
  esac
done

# ---- caller identity: artifacts must be usable by the unprivileged agent ---
RUN_UID="${SUDO_UID:-}"; RUN_GID="${SUDO_GID:-}"; RUN_USER="${SUDO_USER:-}"
if [[ -z "$RUN_UID" && $EUID -eq 0 ]]; then
  RUN_UID=0; RUN_GID=0; RUN_USER=root
fi
if [[ -z "$RUN_UID" && "$DRY" -eq 1 ]]; then
  RUN_UID="$UID"; RUN_GID="$(id -g)"; RUN_USER="$(id -un)"
fi
if [[ -z "$RUN_UID" ]]; then
  die "must be run via sudo (SUDO_UID unset). Run: sudo $0"
fi
if [[ "$DRY" -eq 0 && $EUID -ne 0 ]]; then
  die "not root (euid=$EUID). Run: sudo $0"
fi
if [[ "$DRY" -eq 1 && $EUID -ne 0 ]]; then
  note "note: --dry-run as uid $UID; privileged probes are expected to fail"
fi
if [[ ! -f "$SCHEMA" ]]; then
  die "schema not found: $SCHEMA"
fi

mkdir -p "$OUT_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
WORK="$OUT_DIR/.work/run-$STAMP"
mkdir -p "$WORK/probes"
PROBE_JSON=()
LOG_FILE="$LOG"
: > "$LOG_FILE"

# ---------------------------------------------------------------------------
# journal: makes an interrupted run detectable, and its debris recoverable
# ---------------------------------------------------------------------------
if [[ -f "$JOURNAL" ]]; then
  cp -f "$JOURNAL" "$WORK/journal.prev"
  if grep -qx 'status=running' "$JOURNAL"; then
    note "LEFTOVERS: a previous run did not finish (journal says status=running):"
    sed -n '1,12p' "$JOURNAL" | sed 's/^/    /'
  fi
fi
printf 'version=%s\nstarted=%s\nstatus=running\nrun_user=%s uid=%s gid=%s\nout_dir=%s\n' \
  "$VERSION" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$RUN_USER" "$RUN_UID" "$RUN_GID" "$OUT_DIR" \
  > "$JOURNAL"

cleanup() {
  local rc=$?
  local status="done"
  [[ $rc -eq 0 ]] || status="failed"
  printf 'finished=%s\nstatus=%s\nexit=%s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    "$status" "$rc" >> "$JOURNAL"

  # hand everything back to the invoking user: steps 2-5 (validate, identify,
  # set_exposure, finalize) run unprivileged and rewrite these files in place.
  local f
  if [[ $EUID -eq 0 ]]; then
    for f in "$RAW_OUT" "$EVIDENCE" "$LOG" "$JOURNAL" "$OUT_DIR/.work"; do
      if [[ -e "$f" ]]; then chown -R "$RUN_UID:$RUN_GID" "$f" 2>/dev/null || true; fi
    done
    for f in "$RAW_OUT" "$EVIDENCE" "$LOG" "$JOURNAL"; do
      if [[ -e "$f" ]]; then chmod 0600 "$f" 2>/dev/null || true; fi
    done
    if [[ -d "$OUT_DIR/.work" ]]; then chmod 0700 "$OUT_DIR/.work" 2>/dev/null || true; fi
  fi
  if [[ "$KEEP_WORK" -eq 0 ]]; then rm -rf -- "$WORK"; fi
  if [[ -d "$OUT_DIR/.work" && -z "$(ls -A "$OUT_DIR/.work" 2>/dev/null)" ]]; then
    rmdir "$OUT_DIR/.work" 2>/dev/null || true
  fi
  return $rc
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# sweep_leftovers: clean debris from a run that was killed by a power loss
# ---------------------------------------------------------------------------
sweep_leftovers() {
  shopt -s nullglob
  local n=0 d f
  note "== leftover sweep =="
  for d in "$OUT_DIR/.work"/*; do
    if [[ -d "$d" && "$d" != "$WORK" ]]; then
      note "    removing stale scratch: $d"
      rm -rf -- "$d"; n=$((n+1))
    fi
  done
  # /tmp/syscat.XXXXXX dirs left by collect.sh's mktemp when a run died.
  # Restricted to that exact pattern, owned by the run user, older than 1 hour.
  for d in /tmp/syscat.??????; do
    if [[ ! -d "$d" ]]; then continue; fi
    if [[ "$(stat -c %u "$d" 2>/dev/null || echo x)" != "$RUN_UID" ]]; then
      note "    skip $d (owned by another uid)"
      continue
    fi
    if [[ -z "$(find "$d" -maxdepth 0 -mmin +60 2>/dev/null)" ]]; then
      note "    skip $d (<60 min old, may be a live run)"
      continue
    fi
    note "    removing stale collector workdir: $d"
    rm -rf -- "$d"; n=$((n+1))
  done
  local stragglers
  stragglers="$(find "$OUT_DIR" -maxdepth 1 -user root 2>/dev/null || true)"
  if [[ -n "$stragglers" ]]; then
    note "    root-owned files in $OUT_DIR from an interrupted run -> re-owning to uid $RUN_UID:"
    while IFS= read -r f; do
      if [[ -n "$f" ]]; then
        note "      $f"
        if [[ $EUID -eq 0 ]]; then
          chown "$RUN_UID:$RUN_GID" "$f" && chmod 0600 "$f"
        fi
      fi
    done <<< "$stragglers"
  fi
  note "    removed ${n} stale dir(s)"
  shopt -u nullglob
}

# ---------------------------------------------------------------------------
# probe: run one read-only command, capture stdout/stderr/rc, record in manifest
# ---------------------------------------------------------------------------
probe() {
  local name="$1"; shift
  local cmd=("$@")
  local out="$WORK/probes/$name.out" err="$WORK/probes/$name.err"
  : > "$out"; : > "$err"
  local rc=0
  if ! command -v "${cmd[0]}" >/dev/null 2>&1; then
    rc=127
    printf 'command not found: %s\n' "${cmd[0]}" > "$err"
  else
    timeout -s KILL "$PROBE_TIMEOUT" "${cmd[@]}" >"$out" 2>"$err" || rc=$?
  fi
  printf '%-24s rc=%-3s %s\n' "$name" "$rc" "${cmd[*]}" >> "$WORK/probes/manifest.txt"
  if [[ $rc -ne 0 && -s "$err" ]]; then
    sed 's/^/       /' "$err" >> "$WORK/probes/manifest.txt"
  fi
  PROBE_JSON+=("$name|$rc|$out|$err")
}

# ss text, stripped of volatile fields (queue counters, pids) and sorted
norm_ss() {
  sed -E 's/ users:\(.*$//' \
    | awk 'NR>1 {print $1, $2, $5, $6}' \
    | sort -u
}

# interfaces as stable JSON (ip addr embeds packet counters -> not stable)
probe_ip_addr() {
  local name="ip_addr"
  local out="$WORK/probes/$name.out" err="$WORK/probes/$name.err"
  : > "$out"; : > "$err"
  local rc=0
  if command -v ip >/dev/null 2>&1; then
    ip -j addr > "$WORK/ip.json" 2>"$err" || rc=$?
    if [[ $rc -eq 0 ]]; then
      jq -S -c '[ .[]
                  | {ifname: .ifname, family: .family,
                     addrs: ((.addr_info // [])
                             | map({family, local, prefixlen, scope, label})
                             | sort_by(.local, .prefixlen))} ]
                  | sort_by(.ifname)' "$WORK/ip.json" > "$out" || rc=$?
    fi
  else
    rc=127; printf 'command not found: ip\n' > "$err"
  fi
  printf '%-24s rc=%-3s %s\n' "$name" "$rc" "ip -j addr (packet counters stripped)" \
    >> "$WORK/probes/manifest.txt"
  PROBE_JSON+=("$name|$rc|$out|$err")
}

# process attribution for every listening socket: needs root for /proc/<pid>/exe
probe_sock_pids() {
  local name="socket_processes"
  local out="$WORK/probes/$name.out" err="$WORK/probes/$name.err"
  : > "$out"; : > "$err"
  local rc=0
  if command -v ss >/dev/null 2>&1; then
    ss -tulpn > "$WORK/ss.raw.txt" 2>"$err" || rc=$?
    python3 - "$WORK/ss.raw.txt" "$out" <<'PY' 2>>"$err" || rc=$?
import json, os, re, subprocess, sys
raw, out = sys.argv[1], sys.argv[2]
rows, seen = [], set()
for line in open(raw).read().splitlines()[1:]:
    um = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
    pm = re.search(r'^(tcp|udp)\s+\S+\s+\S+\s+\S+\s+(\S+)', line)
    if not pm:
        continue
    proto, local = pm.group(1), pm.group(2)
    mm = re.search(r'^(.*):(\d+)$', local)
    if not mm:
        continue
    bind, port = mm.group(1).strip("[]"), int(mm.group(2))
    if port == 0:
        continue
    proc = pid = exe = pkg = None
    if um:
        proc, pid = um.group(1), int(um.group(2))
        try:
            exe = os.readlink(f"/proc/{pid}/exe")        # needs root
        except OSError:
            pass
        if exe:
            try:
                r = subprocess.run(["dpkg", "-S", exe], capture_output=True,
                                   text=True, timeout=10)
                pk = re.match(r'^([^:]+): ', r.stdout)
                if r.returncode == 0 and pk:
                    pkg = pk.group(1)
            except Exception:
                pass
    k = (proto, port, bind, proc, exe)
    if k in seen:
        continue
    seen.add(k)
    # pids are deliberately excluded: they change every boot, breaking the digest
    rows.append({"proto": proto, "port": port, "bind": bind,
                 "process": proc, "exe": exe, "dpkg_package": pkg})
rows.sort(key=lambda r: (r["proto"], r["port"], r["bind"], str(r["process"])))
json.dump(rows, open(out, "w"), indent=1)
PY
  else
    rc=127; printf 'command not found: ss\n' > "$err"
  fi
  printf '%-24s rc=%-3s %s\n' "$name" "$rc" "ss -tulpn + /proc/<pid>/exe + dpkg -S" \
    >> "$WORK/probes/manifest.txt"
  PROBE_JSON+=("$name|$rc|$out|$err")
}

static_probe() {  # a fixed, synthetic observation (no command to run)
  local name="$1" body="$2"
  printf '%-24s rc=0   %s\n' "$name" "$3" >> "$WORK/probes/manifest.txt"
  printf '%s\n' "$body" > "$WORK/probes/$name.out"
  : > "$WORK/probes/$name.err"
  PROBE_JSON+=("$name|0|$WORK/probes/$name.out|$WORK/probes/$name.err")
}

collect_evidence() {
  note "== privileged probes (read-only) =="
  : > "$WORK/probes/manifest.txt"

  probe ss_tulpn ss -tulpn
  probe nft_ruleset_json nft -j list ruleset
  probe nft_ruleset_text nft list ruleset
  probe ufw_status ufw status numbered
  probe iptables_rules iptables -S
  probe ip6tables_rules ip6tables -S
  probe ip_forward sysctl -b net.ipv4.ip_forward
  probe_ip_addr
  probe_sock_pids

  # `sshd -T` prints the *effective* config (includes resolved); root only.
  if [[ -x /usr/sbin/sshd ]] || command -v sshd >/dev/null 2>&1; then
    probe sshd_test_config sshd -t
    probe sshd_effective_config sshd -T
  else
    static_probe sshd_installed "false" "openssh-server not installed -> no sshd"
  fi

  probe sudoers cat /etc/sudoers
  if compgen -G "/etc/sudoers.d/*" > /dev/null 2>&1; then
    probe sudoers_d sh -c 'for f in /etc/sudoers.d/*; do if [ -f "$f" ]; then echo "### $f"; cat "$f"; fi; done'
  else
    static_probe sudoers_d "" "no /etc/sudoers.d entries"
  fi

  probe reboot_required cat /var/run/reboot-required
  probe reboot_required_pkgs cat /var/run/reboot-required.pkgs
  probe auto_upgrades cat /etc/apt/apt.conf.d/20auto-upgrades

  local rt
  for rt in docker podman; do
    if command -v "$rt" > /dev/null 2>&1; then
      probe "rt_${rt}_ps"   "$rt" ps --no-trunc --format '{{.ID}} {{.Image}}'
      probe "rt_${rt}_info" "$rt" info
    fi
  done

  if ! command -v syft > /dev/null 2>&1; then
    note "    syft  : not installed -> no in-container SBOM (root cannot help; installing is out of scope)"
  fi
  if ! command -v upnpc > /dev/null 2>&1; then
    note "    upnpc : not installed -> UPnP mappings not enumerable; fill config/manual_assets.yaml port_forwards"
  fi

  # assemble: stable fields only -- no durations, no pids, no packet counters
  local parts=() entry name rc out err body dig
  for entry in ${PROBE_JSON[@]+"${PROBE_JSON[@]}"}; do
    IFS='|' read -r name rc out err <<< "$entry"
    case "$name" in
      ss_tulpn) body="$(norm_ss < "$out" | jq -Rs .)" ;;
      ip_addr|socket_processes) body="$(jq -c . "$out" 2>/dev/null || jq -Rs . "$out")" ;;
      *) body="$(jq -Rs . "$out")" ;;
    esac
    dig="$(printf '%s' "$body" | sha)"
    parts+=("$(jq -nc --arg name "$name" --argjson rc "$rc" --arg sha "$dig" \
                    --argjson text "$body" \
                    '{name:$name, rc:$rc, sha256:$sha, text:$text}')")
  done
  local probes_json="[]"
  if ((${#parts[@]})); then
    probes_json="$(printf '%s\n' "${parts[@]}" | jq -s 'sort_by(.name)')"
  fi
  local host; host="$(python3 -c 'import socket;print(socket.gethostname())')"
  jq -S -n --arg host "$host" --argjson uid "$EUID" --arg user "$RUN_USER" \
        --argjson probes "$probes_json" '
    {schema_version: "1", host: $host,
     collected_uid: $uid, collected_by: $user,
     note: "Read-only privileged evidence. Volatile fields (pids, socket queues, interface counters, durations) are stripped so the content digest is stable across runs. Raw text with all columns is in collect_root.log.",
     probes: $probes}' \
    > "$EVIDENCE.tmp"
  mv -f "$EVIDENCE.tmp" "$EVIDENCE"
  note "    evidence -> $EVIDENCE ($(wc -c < "$EVIDENCE") bytes, $(jq '.probes|length' "$EVIDENCE") probes)"
  note "    probe manifest:"
  sed 's/^/      /' "$WORK/probes/manifest.txt"
  dump_raw_probes
}

# The agent cannot run these commands, so the full, unstripped output (with
# pids, queue counters, packet counters) is kept in the log for it to read.
dump_raw_probes() {
  printf '\n===== RAW PROBE OUTPUT (unstripped; includes volatile pids/counters) =====\n' >> "$LOG_FILE"
  local entry name rc out err
  for entry in ${PROBE_JSON[@]+"${PROBE_JSON[@]}"}; do
    IFS='|' read -r name rc out err <<< "$entry"
    printf '\n--- probe: %s (rc=%s) ---\n' "$name" "$rc" >> "$LOG_FILE"
    if [[ -s "$out" ]]; then sed 's/^/    /' "$out" >> "$LOG_FILE"; else printf '    (no stdout)\n' >> "$LOG_FILE"; fi
    if [[ -s "$err" ]]; then printf '    [stderr]\n' >> "$LOG_FILE"; sed 's/^/    /' "$err" >> "$LOG_FILE"; fi
  done
  printf '\n===== end raw probe output =====\n' >> "$LOG_FILE"
}

# ---------------------------------------------------------------------------
# normalize_raw: sort arrays + stamp a digest, so runs are comparable
# ---------------------------------------------------------------------------
normalize_raw() {
  python3 - "$1" "${2:-}" <<'PY'
import hashlib, json, sys
doc = json.load(open(sys.argv[1]))

key = lambda c: (str(c.get("source")), str(c.get("location")), str(c.get("purl")))
doc["components"] = sorted(doc.get("components", []), key=key)
doc["services"] = sorted(
    doc.get("services", []),
    key=lambda s: (str(s.get("proto")), int(s.get("port") or 0),
                   str(s.get("bind")), str(s.get("process"))))
doc["collection_gaps"] = sorted(
    doc.get("collection_gaps", []),
    key=lambda g: (str(g.get("collector")), str(g.get("reason"))))
doc["unknowns"] = sorted(doc.get("unknowns", []),
                         key=lambda u: (str(u.get("kind")), str(u.get("path"))))

stable = {k: v for k, v in doc.items() if k not in ("collected_at",)}
digest = hashlib.sha256(
    json.dumps(stable, sort_keys=True, separators=(",", ":")).encode()).hexdigest()

json.dump(doc, open(sys.argv[1], "w"), indent=1)
if len(sys.argv) > 2 and sys.argv[2]:
    json.dump(stable, open(sys.argv[2], "w"), indent=1, sort_keys=True)
print(digest)
PY
}

# ---------------------------------------------------------------------------
# pipeline: the skill's own collectors, then validation, then digest
# ---------------------------------------------------------------------------
run_pipeline() {
  local raw="$1" tag="$2" rc=0
  note "== collectors (uid $EUID) =="
  timeout -s KILL "$COLLECT_TIMEOUT" bash "$SKILL_DIR/scripts/collect.sh" \
      --out "$raw" 2>> "$WORK/$tag.collect.stderr" || rc=$?
  printf 'collect.sh rc=%s\n' "$rc" >> "$WORK/steps.txt"
  if [[ $rc -ne 0 ]]; then
    note "    collect.sh exited rc=$rc; collector stderr:"
    sed 's/^/      /' "$WORK/$tag.collect.stderr" | tail -20
  fi
  if [[ ! -s "$raw" ]]; then
    note "    no raw catalog produced at $raw"
    return 1
  fi
  if [[ -f "$EVIDENCE" ]]; then
    note "== merge root evidence into the catalog =="
    rc=0
    python3 "$SKILL_DIR/scripts/merge_root_evidence.py" "$raw" "$EVIDENCE" \
        2>&1 | tee -a "$WORK/steps.txt" || rc=$?
    if [[ $rc -ne 0 ]]; then
      note "    merge_root_evidence.py exited rc=$rc (merge not idempotent)"
      return 1
    fi
  else
    note "    no $EVIDENCE -> catalog keeps unprivileged gaps (firewall, sudoers, sshd)"
  fi
  local digest
  digest="$(normalize_raw "$raw" "$WORK/$tag.stable.json")"
  printf 'digest(normalized)=%s\n' "$digest" >> "$WORK/steps.txt"
  note "    raw -> $raw"
  note "    digest: $digest"

  note "== validate =="
  rc=0
  python3 "$SKILL_DIR/scripts/validate.py" "$raw" "$SCHEMA" 2>&1 | tee -a "$WORK/steps.txt" || rc=$?
  if [[ $rc -ne 0 ]]; then
    note "    VALIDATION FAILED (rc=$rc) -- fix the collector, not the JSON"
    return 1
  fi
  return 0
}

report() {
  local digest="$1"
  note ""
  note "== done =="
  note "artifacts (mode 0600, owner uid $RUN_UID):"
  note "  $RAW_OUT"
  note "  $EVIDENCE"
  note "  $LOG"
  note "normalized digest: $digest"
  local fw su pw
  fw="$(jq -r '.hardening.firewall.state // "unknown"' "$RAW_OUT" 2>/dev/null)"
  su="$(jq -r '(.hardening.sudoers_lines // []) | length' "$RAW_OUT" 2>/dev/null)"
  pw="$(jq -r '.hardening.ssh_password_auth | tostring' "$RAW_OUT" 2>/dev/null)"
  note "root data in catalog: firewall=$fw, sudoers=${su} rules, ssh_password_auth=$pw"
  note ""
  note "next (unprivileged, by the agent):"
  note "  read $EVIDENCE (firewall ruleset, sudoers, socket->process map)"
  note "  tail -f $LOG   (full unstripped probe output, incl. pids/counters)"
  note "  scripts/validate.py data/catalog.raw.json schema/catalog.schema.json"
  note "  scripts/list_unknowns.py data/catalog.raw.json"
  note "  scripts/set_exposure.py data/catalog.raw.json data/exposure_decisions.json"
  note "  scripts/finalize.py data/catalog.raw.json --out data/catalog.json --diff data/catalog.prev.json"
}

main() {
  local digest="n/a"
  note "collect_as_root.sh v$VERSION  host=$(python3 -c 'import socket;print(socket.gethostname())')  uid=$EUID  run_user=$RUN_USER"
  sweep_leftovers

  collect_evidence

  if [[ "$PROBE_ONLY" -eq 1 ]]; then
    note ""
    note "== done (probe-only: collectors not run) =="
    note "  $EVIDENCE"
    return 0
  fi

  run_pipeline "$RAW_OUT" "run" || die "pipeline failed"
  digest="$(awk -F= '/^digest\(normalized\)/{print $2}' "$WORK/steps.txt" | tail -1)"
  digest="${digest:-n/a}"

  if [[ "$VERIFY" -eq 1 ]]; then
    note ""
    note "== determinism verification (second pass) =="
    local d2
    run_pipeline "$WORK/raw.verify.json" "verify" || die "verification pass failed"
    d2="$(awk -F= '/^digest\(normalized\)/{print $2}' "$WORK/steps.txt" | tail -1)"
    if [[ "$d2" == "$digest" ]]; then
      note "    STABLE: two independent runs produced byte-identical normalized catalogs"
    else
      note "    DRIFT: run-to-run output differs"
      note "      pass1=$digest"
      note "      pass2=$d2"
      note "      first differences:"
      diff -u "$WORK/run.stable.json" "$WORK/verify.stable.json" 2>/dev/null | head -40 | sed 's/^/      /'
      return 3
    fi
  fi

  if [[ "$DRY" -eq 1 ]]; then
    note ""
    note "== dry-run: this catalog was built WITHOUT root. Expect privileged gaps"
    note "   (firewall rules, /etc/sudoers, sshd config, other users' socket processes)."
    note "   Real run:  sudo $0 --verify"
  fi

  report "$digest"
}

main "$@"
