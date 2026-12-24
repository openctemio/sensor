#!/usr/bin/env bash
# The one-line install command of the console, on real Docker daemons:
#
#   docker run --rm <image>@sha256:… install <platform address> | sh
#
#   scripts/install-command-test.sh <image> [<case>...]
#
# A case is <Docker version>/<image store>: 28/classic, 29/classic,
# 29/containerd (default: all three). The two stores list an image that was
# pulled by digest, and so has no tag, in different ways, and so do the
# versions; a stand-in for docker cannot show that.
#
# Every case runs in a Docker daemon of its own, inside a throwaway container:
# this machine's daemon and its images are not touched, and its socket is not
# shared. The platform is a stand-in that answers the first question of the
# install command and nothing else, so the sensor starts and then says it
# cannot pair. That is the end of this test.
set -euo pipefail

image="${1:?usage: install-command-test.sh <image> [<Docker version>/<classic|containerd>...]}"
shift
[ "$#" -gt 0 ] || set -- 28/classic 29/classic 29/containerd
REGISTRY_IMAGE="${REGISTRY_IMAGE:-registry:2}"
WEB_IMAGE="${WEB_IMAGE:-busybox:1.37}"
prefix="${INSTALL_TEST_PREFIX:-sensor-install-test}-$$"

made=()
work="$(mktemp -d)"
# shellcheck disable=SC2329 # called by the trap
finish() {
  for c in ${made[@]+"${made[@]}"}; do docker rm -fv "$c" >/dev/null 2>&1 || true; done
  rm -f "$work/images.tar" "$work/out"
  rmdir "$work" 2>/dev/null || true
}
trap finish EXIT

pull() { # an image from a registry; an outage of a minute does not fail the test
  for wait in 0 10 30 60; do
    sleep "$wait"
    docker pull -q "$1" >/dev/null && return 0
  done
  return 1
}
for i in "$REGISTRY_IMAGE" "$WEB_IMAGE"; do
  docker image inspect "$i" >/dev/null 2>&1 || pull "$i"
done
docker save -o "$work/images.tar" "$image" "$REGISTRY_IMAGE" "$WEB_IMAGE"

failed=0
for case in "$@"; do
  version="${case%/*}" store="${case#*/}"
  case "$store" in
    classic) flags=(--storage-driver overlay2 --feature containerd-snapshotter=false) ;;
    containerd) flags=(--feature containerd-snapshotter=true) ;;
    *) echo "unknown image store in $case" >&2; exit 2 ;;
  esac
  host="$prefix-$version-$store"
  made+=("$host")
  pull "docker:$version-dind"
  # Privileged for the nested daemon of this throwaway container only.
  docker run -d --name "$host" --privileged -e DOCKER_TLS_CERTDIR= -v /var/lib/docker "docker:$version-dind" "${flags[@]}" >/dev/null
  for _ in $(seq 60); do docker exec "$host" docker info >/dev/null 2>&1 && break; sleep 1; done
  docker exec "$host" docker info --format "== $case: Docker {{.ServerVersion}}, store {{.Driver}}" || {
    docker logs --tail 20 "$host" >&2
    failed=1
    continue
  }
  docker exec -i "$host" docker load -q <"$work/images.tar" >/dev/null

  # The image as a sensor's host gets it: pulled by digest, without a tag.
  docker exec -e IMAGE="$image" -e REGISTRY="$REGISTRY_IMAGE" -e WEB="$WEB_IMAGE" "$host" sh -ec '
    docker run -d --name registry -p 127.0.0.1:5000:5000 "$REGISTRY" >/dev/null
    mkdir -p /www/api/v2/sensor
    echo "{\"protocol\":2,\"features\":[\"pairing_answer_signed\"]}" >/www/api/v2/sensor/hello
    docker run -d --name platform --network host -v /www:/www:ro "$WEB" httpd -f -p 8088 -h /www >/dev/null
    docker tag "$IMAGE" 127.0.0.1:5000/sensor:test
    for i in 1 2 3 4 5; do docker push 127.0.0.1:5000/sensor:test >/push 2>&1 && break; sleep 2; done
    # The digest the registry holds: a loaded image has one platform only, so
    # the containerd store may push another manifest than the one it lists.
    m=application/vnd
    wget -S -O /dev/null --header "Accept: $m.oci.image.index.v1+json, $m.oci.image.manifest.v1+json, $m.docker.distribution.manifest.list.v2+json, $m.docker.distribution.manifest.v2+json" \
      http://127.0.0.1:5000/v2/sensor/manifests/test 2>&1 | tr -d "\r" | sed -n "s/^ *[Dd]ocker-[Cc]ontent-[Dd]igest: */127.0.0.1:5000\/sensor@/p" >/ref
    [ -s /ref ] || { echo "the image did not reach the test registry:"; tail -n 5 /push; exit 1; }
    docker image rm -f 127.0.0.1:5000/sensor:test "$IMAGE" >/dev/null
    docker pull -q "$(cat /ref)" >/dev/null
    ip -4 -o addr show docker0 | sed "s/.*inet \([0-9.]*\).*/\1/" >/address'

  # Plain HTTP only for the stand-in (the sensor itself then refuses it, which
  # ends the pairing). Bounded, in case the script waits.
  docker exec "$host" sh -c 'docker run --rm -e SENSOR_ALLOW_INSECURE_HTTP=1 "$(cat /ref)" install "http://$(cat /address):8088" >/script && timeout 60 sh </script' \
    >"$work/out" 2>&1 || true
  sed 's/^/  | /' "$work/out" | cut -c1-200 | head -n 40
  want="$(docker exec "$host" sh -c 'docker image inspect --format "{{.Id}}" "$(cat /ref)"')"
  got="$(docker exec "$host" docker container inspect --format '{{.Image}}' openctem-sensor 2>/dev/null || true)"
  if grep -q '^Started openctem-sensor' "$work/out" && [ -n "$got" ] && [ "$got" = "$want" ]; then
    echo "  ok    $case: the command starts the image it came from"
  else
    echo "  FAIL  $case: container image '${got:-none}', want '$want'" >&2
    failed=1
  fi
  docker rm -fv "$host" >/dev/null
done
exit "$failed"
