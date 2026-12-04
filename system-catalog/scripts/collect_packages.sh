#!/usr/bin/env bash
# Writes $WORK/packages.json: installed packages as purls.
set -u
WORK="$1"
. /etc/os-release 2>/dev/null
DISTRO=$(echo "${ID:-unknown}" | tr '[:upper:]' '[:lower:]')
DISTRO_VER="${VERSION_ID:-0}"
: > "$WORK/.pkgs.list"; GAPS='[]'

add_gap() { GAPS=$(jq -c --arg c "collect_packages.sh" --arg r "$2" \
  '. + [{collector:$c, reason:$r}]' <<<"$GAPS"); }

if command -v dpkg-query >/dev/null 2>&1; then
  dpkg-query -W -f='${Package}\t${Version}\n' 2>/dev/null |
    jq -R -c --arg d "$DISTRO" --arg dv "$DISTRO_VER" '
      select(length > 0) | split("\t") |
      {purl: ("pkg:deb/\($d)/\(.[0])@\(.[1])?distro=\($d)-\($dv)"),
       source: "dpkg", location: "host"}' >> "$WORK/.pkgs.list"
else
  add_gap "collect_packages.sh" "dpkg-query not available"
fi

if command -v rpm >/dev/null 2>&1; then
  rpm -qa --queryformat '%{NAME}\t%{VERSION}-%{RELEASE}\n' 2>/dev/null |
    jq -R -c 'select(length > 0) | split("\t") |
      {purl: ("pkg:rpm/" + .[0] + "@" + .[1]), source: "rpm", location: "host"}' \
    >> "$WORK/.pkgs.list"
fi

if command -v apk >/dev/null 2>&1; then
  apk info -v 2>/dev/null |
    jq -R -c 'select(length > 0) | split(" ") | .[0] |
      {purl: ("pkg:alpine/" + .), source: "apk", location: "host"}' \
    >> "$WORK/.pkgs.list"
fi

if command -v pacman >/dev/null 2>&1; then
  pacman -Q 2>/dev/null |
    jq -R -c 'select(length > 0) | split(" ") |
      {purl: ("pkg:arch/" + .[0] + "@" + .[1]), source: "pacman", location: "host"}' \
    >> "$WORK/.pkgs.list"
fi

jq -n --slurpfile list <(jq -s '.' "$WORK/.pkgs.list") --argjson g "$GAPS" \
  '{components: ($list[0] // []), gaps: $g}' > "$WORK/packages.json"
rm -f "$WORK/.pkgs.list"
echo "packages: $(jq '.components | length' "$WORK/packages.json")" >&2
