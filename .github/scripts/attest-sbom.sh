#!/usr/bin/env bash
# Attest an SPDX SBOM (syft, cosign attest) for every platform image of an
# index. The maintainer addresses that distribution package metadata carries
# are removed first: a published SBOM holds no e-mail address.
# Usage: attest-sbom.sh REGISTRY/NAME sha256:<index digest>
set -euo pipefail
image="${1:?image}" digest="${2:?index digest}"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
address='[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}'

docker buildx imagetools inspect --raw "${image}@${digest}" |
  jq -r '.manifests[] | select(.platform.os != "unknown")
    | "\(.platform.os)/\(.platform.architecture) \(.digest)"' >"$tmp/platforms"
[ -s "$tmp/platforms" ] || { echo "::error::${image}@${digest}: no platform image"; exit 1; }

while read -r platform child; do
  syft "registry:${image}@${child}" --platform "$platform" -q -o "spdx-json=$tmp/raw.json"
  jq --arg re "$address" 'walk(if type == "string" then gsub($re; "address-removed") else . end)' \
    "$tmp/raw.json" >"$tmp/sbom.json"
  if grep -qE "$address" "$tmp/sbom.json"; then
    echo "::error::${image}@${child}: the SBOM still holds an e-mail address"
    exit 1
  fi
  cosign attest --yes --type spdxjson --predicate "$tmp/sbom.json" "${image}@${child}" </dev/null
done <"$tmp/platforms"
