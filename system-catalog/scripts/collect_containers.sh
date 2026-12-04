#!/usr/bin/env bash
# Writes $WORK/containers.json: running containers, image digests, syft SBOMs.
set -u
WORK="$1"
COMPS='[]'
GAPS='[]'
add_gap() { GAPS=$(jq -c --arg c "collect_containers.sh" --arg r "$1" \
  '. + [{collector:$c, reason:$r}]' <<<"$GAPS"); }

RUNTIME=""
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then RUNTIME=docker
elif command -v podman >/dev/null 2>&1; then RUNTIME=podman
fi

if [[ -z "$RUNTIME" ]]; then
  add_gap "no container runtime (docker/podman) available or daemon unreachable"
  jq -n --argjson c "$COMPS" --argjson g "$GAPS" '{components:$c, gaps:$g}' \
    > "$WORK/containers.json"
  exit 0
fi

IDS=$($RUNTIME ps --format '{{.ID}} {{.Image}}' 2>/dev/null)
if [[ -z "$IDS" ]]; then
  add_gap "container runtime present but no running containers found"
fi

while read -r id image; do
  [[ -z "${id:-}" ]] && continue
  digest=$($RUNTIME inspect -f '{{range .RepoDigests}}{{.}} {{end}}' "$id" 2>/dev/null |
           awk '{print $1}')
  sha=""
  [[ -n "${digest:-}" && "$digest" == *"@"* ]] && sha="${digest##*@}"
  if [[ -n "$sha" ]]; then
    C=$(jq -n --arg n "$image" --arg s "$sha" \
      '{purl: ("pkg:docker/" + $n + "@" + $s), source: "container", location: ("container:" + $n)}')
    COMPS=$(jq -c --argjson c "$COMPS" --argjson n "$C" '$c + [$n]' <<<"$COMPS")
  else
    add_gap "image '$image' has no digest; cannot identify precisely"
  fi
  if command -v syft >/dev/null 2>&1; then
    SBOM="$WORK/sbom.$id.json"
    if syft -o json "$RUNTIME:$id" > "$SBOM" 2>/dev/null; then
      J=$(jq -c --arg loc "container:$image" '[.artifacts[] |
          {purl: (.purl // ("pkg:generic/" + .name + "@" + (.version // "unknown"))),
           source: "syft", location: $loc}]' "$SBOM")
      COMPS=$(jq -c --argjson c "$COMPS" --argjson b "$J" '$c + $b' <<<"$COMPS")
      rm -f "$SBOM"
    else
      add_gap "syft failed for container $id ($image)"
    fi
  else
    add_gap "syft not installed: no in-image package SBOM for $image"
  fi
done <<< "$IDS"

jq -n --argjson c "$COMPS" --argjson g "$GAPS" '{components:$c, gaps:$g}' \
  > "$WORK/containers.json"
echo "containers: $(jq '.components | length' "$WORK/containers.json")" >&2
