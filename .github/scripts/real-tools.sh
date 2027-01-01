#!/usr/bin/env bash
# Downloads the trivy, betterleaks and nuclei-templates release the images
# ship (version and checksum from the Dockerfile) into a directory, for the
# tests that use the real ones (OPENCTEM_REAL_TOOLS). linux/amd64.
#
#   real-tools.sh <dir>
set -euo pipefail

dir="${1:?usage: real-tools.sh <dir>}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
arg() {
  local v
  v="$(sed -nE "s/^ARG $1=([A-Za-z0-9._-]+)$/\1/p" "$root/Dockerfile" | head -n 1)"
  [ -n "$v" ] || { echo "real-tools: no $1 in the Dockerfile" >&2; exit 1; }
  printf '%s' "$v"
}
get() { # <tool> <url> <sha256>
  curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o "$dir/$1.tar.gz" "$2"
  echo "$3  $dir/$1.tar.gz" | sha256sum -c -
  tar -xzf "$dir/$1.tar.gz" -C "$dir" "$1"
  rm -f "$dir/$1.tar.gz"
}
mkdir -p "$dir"
trivy="$(arg TRIVY_VERSION)"
trivy_sum="$(arg TRIVY_SHA256_AMD64)"
leaks="$(arg BETTERLEAKS_VERSION)"
leaks_sum="$(arg BETTERLEAKS_SHA256_AMD64)"
get trivy "https://github.com/aquasecurity/trivy/releases/download/v${trivy}/trivy_${trivy}_Linux-64bit.tar.gz" "$trivy_sum"
get betterleaks "https://github.com/betterleaks/betterleaks/releases/download/v${leaks}/betterleaks_${leaks}_linux_x64.tar.gz" "$leaks_sum"
templates="$(arg NUCLEI_TEMPLATES_VERSION)"
templates_sum="$(arg NUCLEI_TEMPLATES_SHA256)"
curl -fsSL --retry 5 --retry-all-errors --retry-delay 5 -o "$dir/nuclei-templates.tar.gz" \
  "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v${templates}.tar.gz"
echo "$templates_sum  $dir/nuclei-templates.tar.gz" | sha256sum -c -
mkdir -p "$dir/nuclei-templates"
tar -xzf "$dir/nuclei-templates.tar.gz" -C "$dir/nuclei-templates" --strip-components=1
rm -f "$dir/nuclei-templates.tar.gz"
"$dir/trivy" --version | head -n 1
"$dir/betterleaks" version
