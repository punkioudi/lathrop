#!/usr/bin/env bash
# Writes $WORK/os.json: OS info, kernel component, reboot/auto-update state.
set -u
WORK="$1"
ID=$(. /etc/os-release 2>/dev/null && echo "${ID:-unknown}")
VER=$(. /etc/os-release 2>/dev/null && echo "${VERSION_ID:-unknown}")
PRETTY=$(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-unknown}")
KERNEL=$(uname -r)
REBOOT=false; [[ -f /var/run/reboot-required ]] && REBOOT=true
AUTO=null
if [[ -f /etc/apt/apt.conf.d/20auto-upgrades ]]; then AUTO=true
elif [[ -f /etc/apt/apt.conf.d/20auto-upgrades-disabled ]]; then AUTO=false
fi

GAPS=()
if [[ "$ID" == "unknown" ]]; then
  GAPS+=('{"collector":"collect_os.sh","reason":"/etc/os-release not readable"}')
fi
[[ "$AUTO" == "null" ]] && \
  GAPS+=('{"collector":"collect_os.sh","reason":"auto-update state undetectable (apt config not readable)"}')

gap_json="[]"; ((${#GAPS[@]})) && gap_json="[$(IFS=,; echo "${GAPS[*]}")]"

jq -n --arg id "$ID" --arg ver "$VER" --arg pretty "$PRETTY" --arg k "$KERNEL" \
      --argjson reboot "$REBOOT" --argjson auto "$AUTO" --argjson gaps "$gap_json" \
'{
  os: {id: $id, version: $ver, pretty_name: $pretty, kernel: $k,
       reboot_required: $reboot, auto_updates: $auto},
  components: [{purl: ("pkg:generic/linux-kernel@" + $k),
                source: "os", location: "host"}],
  gaps: $gaps
}' > "$WORK/os.json"
