#!/usr/bin/env bash
# Writes $WORK/hardening.json: sshd config, sudoers access, login users.
set -u
WORK="$1"
GAPS=()

# sshd effective config (root) falling back to plain reads (best effort)
SSHD_ROOT=false; SSHD_PASS=null
CFG=""
if command -v sudo >/dev/null 2>&1 && sudo -n sshd -t 2>/dev/null; then
  CFG=$(sudo -n sshd -T 2>/dev/null)
elif [[ -r /etc/ssh/sshd_config ]]; then
  CFG=$(cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null)
fi
if [[ -n "$CFG" ]]; then
  SSHD_ROOT=$(grep -Ei '^\s*PermitRootLogin\s' <<<"$CFG" | tail -1 |
              grep -qiE '\byes\b' && echo true || echo false)
  SSHD_PASS=$(grep -Ei '^\s*PasswordAuthentication\s' <<<"$CFG" | tail -1 |
              grep -qiE '\byes\b' && echo true || echo false)
else
  GAPS+=('{"collector":"collect_hardening.sh","reason":"sshd_config not readable (needs root)"}')
fi

# users with login shells
USERS=$(getent passwd 2>/dev/null | awk -F: '$7!="" && $7!~/nologin|false/ {print $1}' |
        jq -R -s 'split("\n") | map(select(length>0))')
[[ -z "$USERS" ]] && USERS='[]'

# sudoers
SUDOERS='null'
if [[ -r /etc/sudoers ]]; then
  SUDOERS=$(grep -vE '^\s*#|^\s*$' /etc/sudoers 2>/dev/null | jq -R -s 'split("\n") | map(select(length>0))')
else
  GAPS+=('{"collector":"collect_hardening.sh","reason":"/etc/sudoers not readable (needs root)"}')
fi

gap_json="[]"; ((${#GAPS[@]})) && gap_json="[$(IFS=,; echo "${GAPS[*]}")]"
jq -n --argjson root "$SSHD_ROOT" --argjson pass "${SSHD_PASS:-null}" \
      --argjson users "$USERS" --argjson sudoers "$SUDOERS" --argjson gaps "$gap_json" \
'{hardening: {ssh_root_login: $root, ssh_password_auth: $pass,
              users_with_shell: $users, sudoers_lines: $sudoers},
  gaps: $gaps}' > "$WORK/hardening.json"
