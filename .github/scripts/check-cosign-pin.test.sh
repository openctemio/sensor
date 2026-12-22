#!/usr/bin/env bash
# Self-test of check-cosign-pin.sh on scratch repositories.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
fail=0
check() { # check NAME WANT_RC: the files are in $tmp/r
  local rc=0
  git -C "$tmp/r" add -A
  bash "$here/check-cosign-pin.sh" "$tmp/r" >"$tmp/out" 2>&1 || rc=$?
  if [ "$rc" -ne "$2" ]; then echo "FAIL $1: exit $rc, want $2"; cat "$tmp/out"; fail=1; else echo "ok $1"; fi
}
reset() { rm -rf "$tmp/r"; mkdir -p "$tmp/r"; git -C "$tmp/r" init -q; }
use='      - uses: sigstore/cosign-installer@0000000000000000000000000000000000000000 # v4.1.4'

reset; printf 'steps:\n%s\n        with:\n          cosign-release: v3.1.7\n      - run: true\n' "$use" >"$tmp/r/a.yml"
check "a named version passes" 0
printf 'FROM ghcr.io/sigstore/cosign/cosign:v3.1.7@sha256:00 AS cosign\n' >"$tmp/r/Dockerfile"
check "the same version in an image passes" 0
printf 'FROM ghcr.io/sigstore/cosign/cosign:v3.1.3@sha256:00 AS cosign\n' >"$tmp/r/Dockerfile"
check "another version fails" 1
reset; printf 'steps:\n%s\n      - run: true\n' "$use" >"$tmp/r/a.yml"
check "no version fails" 1
printf 'steps:\n%s\n      - run: true\n        with:\n          cosign-release: v3.1.7\n' "$use" >"$tmp/r/a.yml"
check "the version of another step does not count" 1
printf 'steps:\n      - name: Install cosign\n        with:\n          cosign-release: v3.1.7\n        uses: sigstore/cosign-installer@00 # v4\n' >"$tmp/r/a.yml"
check "with before uses passes" 0
printf 'steps:\n      - name: Install cosign\n        uses: sigstore/cosign-installer@00 # v4\n' >"$tmp/r/a.yml"
check "a named step without a version at the end of the file fails" 1
exit "$fail"
