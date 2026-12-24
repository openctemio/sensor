#!/usr/bin/env bash
# Tests for move-latest.sh and its place in the workflow: the latest tags move
# last and together, and never back to an older release.
# shellcheck source-path=SCRIPTDIR
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=testlib.sh
source "$HERE/testlib.sh"
ROOT="$(cd "$RELEASE_DIR/../../.." && pwd)"

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Fakes on PATH. $REG/<tag> holds the digest a tag names; `imagetools create`
# writes it and is logged. $NEWEST is the release GitHub marks as the latest.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/docker" <<'EOF'
#!/usr/bin/env bash
case "$3" in
  inspect) [[ -f "$REG/${4##*:}" ]] || exit 1; printf '{"digest":"%s"}' "$(cat "$REG/${4##*:}")" ;;
  create) echo "${5##*:}" >>"$LOG"; printf '%s' "${6##*@}" >"$REG/${5##*:}" ;;
esac
EOF
cat >"$tmp/bin/gh" <<'EOF'
#!/usr/bin/env bash
[[ -n "$NEWEST" ]] && echo "$NEWEST"
EOF
chmod +x "$tmp/bin/"*

d1="sha256:$(printf '1%.0s' {1..64})"
d2="sha256:$(printf '2%.0s' {1..64})"
setup() { # name, latest release
  export REG="$tmp/reg.$1" LOG="$tmp/log.$1" NEWEST="$2"
  mkdir -p "$REG"
  for v in v1.2.3 v1.2.3-rc.1 v1.2.3-staging; do
    printf '%s' "$d1" >"$REG/$v-default"
    printf '%s' "$d2" >"$REG/$v-nuclei"
  done
  : >"$LOG"
}
move() {
  PATH="$tmp/bin:$PATH" VARIANTS="default nuclei" TRIES=2 POLL_SECONDS=0 bash "$RELEASE_DIR/move-latest.sh" "$@"
}
moved() { paste -sd' ' "$LOG"; }

setup ok v1.2.3
assert_rc "the latest release: moved" 0 move v1.2.3 latest
assert_eq "every variant, and the plain and standard tags" "latest-default latest latest-standard latest-nuclei" "$(moved)"
assert_eq "nuclei points at its own image" "$d2" "$(cat "$REG/latest-nuclei")"
assert_eq "the plain tag is the default image" "$d1" "$(cat "$REG/latest")"

setup missing v1.2.3
rm "$REG/v1.2.3-nuclei"
assert_rc "a variant is missing: refused" 1 move v1.2.3 latest
assert_eq "a variant is missing: no tag moved" "" "$(moved)"

setup older v1.3.0
assert_rc "a re-run of an older release: ok" 0 move v1.2.3 latest
assert_eq "a re-run of an older release: no tag moved" "" "$(moved)"

setup pre v1.2.2
assert_rc "a prerelease: ok" 0 move v1.2.3-rc.1 latest
assert_eq "a prerelease: no tag moved" "" "$(moved)"

setup unknown ""
assert_rc "the latest release cannot be read: refused" 1 move v1.2.3 latest
assert_eq "the latest release cannot be read: no tag moved" "" "$(moved)"

setup staging v1.2.2
assert_rc "a staging build: moved" 0 move v1.2.3-staging staging-latest
assert_eq "a staging build moves only the staging tags" \
  "staging-latest-default staging-latest staging-latest-standard staging-latest-nuclei" "$(moved)"

assert_rc "a bad version: usage error" 2 move main latest
assert_rc "another tag name: usage error" 2 move v1.2.3 stable

# The wiring.
job() { awk -v j="  $1:" '$0==j{p=1;print;next} p&&/^  [a-z-]+:$/{p=0} p' "$ROOT/.github/workflows/docker-publish.yml"; }
assert_contains "the latest tags wait for the published release" "needs: [prepare, publish-release]" "$(job latest)"
assert_contains "the mirror copies them afterwards" "needs: [prepare, latest]" "$(job mirror-to-dockerhub)"
assert_not_contains "a variant's own job moves no latest tag" "LATEST" "$(job merge)"

finish
