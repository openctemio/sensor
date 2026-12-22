#!/usr/bin/env bash
# One cosign version, named wherever this repository installs or runs it.
#
# cosign decides whether a signature is accepted, so its version is chosen
# here and never by a default: sigstore/cosign-installer without
# `cosign-release` installs the version that action happened to ship with.
# Fails when an installer step names none, or when two places name different
# versions (the installer, the cosign image, `go install`).
set -euo pipefail
cd "${1:-$(dirname "$0")/../..}"

files=$(git ls-files '*.yml' '*.yaml' '*.sh' '*.go' 'Dockerfile*' '*/Dockerfile*' | grep -v '/testdata/' || true)
[ -n "$files" ] || { echo "no files to check" >&2; exit 1; }
bad=0

# A step ends at the next list item of the same or a lower indent.
missing=$(printf '%s\n' "$files" | grep -E '\.ya?ml$' | while read -r f; do
  awk -v f="$f" '
    function done() { if (at && !named) print f ":" at ": sigstore/cosign-installer without cosign-release" }
    { match($0, /^ */); ind = RLENGTH }
    /^ *- / && ind <= step { done(); at = 0 }
    /^ *- / && !at { step = ind; named = 0 }
    /uses: *sigstore\/cosign-installer@/ { at = NR }
    /^ *cosign-release: *["\047]?v[0-9]+\.[0-9]+\.[0-9]+["\047]? *(#.*)?$/ { named = 1 }
    END { done() }' "$f"
done)
if [ -n "$missing" ]; then
  echo "::error::Name the cosign version (with: cosign-release: vX.Y.Z):"; echo "$missing"; bad=1
fi

pins=$(printf '%s\n' "$files" | tr '\n' '\0' | xargs -0 grep -noE \
  'cosign-release: *["'\'']?v[0-9]+\.[0-9]+\.[0-9]+|cosign/cosign:v[0-9]+\.[0-9]+\.[0-9]+|cmd/cosign@v[0-9]+\.[0-9]+\.[0-9]+' /dev/null || true)
versions=$(printf '%s\n' "$pins" | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+$' | sort -u)
if [ "$(printf '%s\n' "$versions" | grep -c .)" -gt 1 ]; then
  echo "::error::cosign is pinned to more than one version:"; echo "$pins"; bad=1
fi
[ "$bad" -eq 0 ] && echo "cosign: one named version ($versions)"
exit "$bad"
