#!/usr/bin/env bash
# move-latest.sh VERSION LATEST: point the latest tags of every image variant
# at VERSION. LATEST is "latest", or "staging-latest" for a staging build.
#
# It runs after publish-gate.sh published the release, so every version tag is
# there and signed. All version tags are read before the first latest tag
# moves. "latest" follows the GitHub release marked "Latest": a re-run of an
# older version and a prerelease move nothing.
#
# Environment (defaults in brackets):
#   IMAGE      image repository [ghcr.io/openctemio/sensor]
#   REPO       GitHub repository [$GITHUB_REPOSITORY, else openctemio/sensor]
#   VARIANTS   image variants [as publish-gate.sh]
#   TRIES, POLL_SECONDS  how often to ask which release is the latest [6, 10]
set -euo pipefail

VERSION="${1:-}" LATEST="${2:-}"
if [[ ! "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || [[ "$LATEST" != latest && "$LATEST" != staging-latest ]]; then
  echo "usage: move-latest.sh vX.Y.Z[-suffix] latest|staging-latest" >&2
  exit 2
fi
IMAGE="${IMAGE:-ghcr.io/openctemio/sensor}"
REPO="${REPO:-${GITHUB_REPOSITORY:-openctemio/sensor}}"
VARIANTS="${VARIANTS:-default passive relay outbox full browser semgrep opengrep trivy nuclei betterleaks}"

if [[ "$LATEST" == latest ]]; then
  newest=""
  for ((i = 0; i < ${TRIES:-6}; i++)); do
    ((i == 0)) || sleep "${POLL_SECONDS:-10}"
    newest="$(gh release view --repo "$REPO" --json tagName --jq .tagName 2>/dev/null || true)"
    [[ "$newest" == "$VERSION" ]] && break
  done
  if [[ -z "$newest" ]]; then
    echo "::error::cannot read which release of ${REPO} is the latest; no latest tag was moved" >&2
    exit 1
  fi
  if [[ "$newest" != "$VERSION" ]]; then
    echo "::notice::The latest release is ${newest}, not ${VERSION}: the latest tags stay."
    exit 0
  fi
fi

digest_of() { # TAG
  docker buildx imagetools inspect "${IMAGE}:$1" --format '{{json .Manifest}}' 2>/dev/null | jq -r '.digest // empty'
}

declare -A digest
for variant in $VARIANTS; do
  d="$(digest_of "${VERSION}-${variant}" || true)"
  if [[ ! "$d" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "::error::${IMAGE}:${VERSION}-${variant} is not published; no latest tag was moved" >&2
    exit 1
  fi
  digest[$variant]="$d"
done

for variant in $VARIANTS; do
  tags="${LATEST}-${variant}"
  # The default image is also the plain tag and the standard profile.
  [[ "$variant" != default ]] || tags="$tags ${LATEST} ${LATEST}-standard"
  for tag in $tags; do
    docker buildx imagetools create -t "${IMAGE}:${tag}" "${IMAGE}@${digest[$variant]}"
    got="$(digest_of "$tag" || true)"
    if [[ "$got" != "${digest[$variant]}" ]]; then
      echo "::error::${tag} points at ${got:-nothing}, expected ${digest[$variant]}" >&2
      exit 1
    fi
  done
done
echo "The ${LATEST} tags point at ${VERSION}."
