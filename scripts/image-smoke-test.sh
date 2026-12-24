#!/usr/bin/env bash
# Smoke-test a built sensor image.
#
#   scripts/image-smoke-test.sh <variant> <image>
#
# Every tool the variant bundles must run (`<tool> --version` or its
# equivalent) and `openctemio-sensor -list-tools` must report it available.
# A tool that is shipped but broken (semgrep without pkg_resources, in the
# v0.3.0 images) fails the build here instead of being skipped silently by
# the sensor at run time. The "default" image is also checked to start the
# server-controlled daemon and to refuse, with an actionable error, to run
# without SENSOR_API_URL / SENSOR_API_KEY.
set -euo pipefail

variant="${1:?usage: image-smoke-test.sh <variant> <image>}"
image="${2:?usage: image-smoke-test.sh <variant> <image>}"

# The outbox image is not a sensor (docs/EDGE.md): the outbox server is its
# only program, it runs as 999, it prints its help and version, and it
# refuses to listen on every interface without --public and an allow list.
if [ "$variant" = outbox ]; then
  failed=0
  fail() {
    echo "FAIL: $*" >&2
    failed=1
  }
  echo "== $image (outbox)"
  exposed=$(docker image inspect --format '{{json .Config.ExposedPorts}}' "$image")
  if [ "$exposed" != "null" ] && [ "$exposed" != "{}" ]; then
    fail "$image exposes ports $exposed; the outbox binds the WireGuard address unless told otherwise"
  fi
  user=$(docker image inspect --format '{{.Config.User}}' "$image")
  [ "$user" = "999:999" ] || fail "outbox image runs as '$user', want 999:999"
  if ! help=$(docker run --rm "$image" --help 2>&1) || ! printf '%s\n' "$help" | grep -q 'openctem-outbox init'; then
    fail "openctem-outbox --help: $help"
  fi
  if [ -n "${EXPECT_VERSION:-}" ]; then
    reported=$(docker run --rm "$image" -version 2>&1 || true)
    [ "$reported" = "openctem-outbox ${EXPECT_VERSION}" ] || fail "openctem-outbox -version reports \"$reported\", want ${EXPECT_VERSION}"
  fi
  set +e
  out=$(docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges "$image" --listen 0.0.0.0:443 2>&1)
  rc=$?
  set -e
  if [ "$rc" -ne 2 ] || ! printf '%s\n' "$out" | grep -q -- '--public and at least one --allow-from'; then
    fail "outbox on 0.0.0.0 without --public: exit $rc, want 2 naming --public: $out"
  fi
  rootfs=$(mktemp -d)
  c=$(docker create "$image")
  docker export "$c" | tar -xf - -C "$rootfs" --exclude='dev/*' --exclude=.dockerenv 2>/dev/null || true
  docker rm "$c" >/dev/null
  programs=$(cd "$rootfs" && find . -type f | while IFS= read -r f; do
    if [ "$(head -c 4 "$f" | od -An -tx1 | tr -d ' \n')" = 7f454c46 ]; then echo "${f#./}"; fi
  done | sort)
  rm -rf "$rootfs"
  [ "$programs" = "usr/local/bin/openctem-outbox" ] || fail "outbox image holds other programs: $(printf '%s' "$programs" | paste -sd' ' -)"
  if [ "$failed" -ne 0 ]; then
    echo "== $image (outbox): FAILED" >&2
    exit 1
  fi
  echo "== $image (outbox): OK"
  exit 0
fi

# detect_extra: tools the sensor reports that are not binaries of their own
# (dnsx-enum is the dnsx binary run for subdomain enumeration).
detect_extra=""
case "$variant" in
  # The default (platform) image also ships the recon tools (EASM discovery).
  default)
    tools="nuclei subfinder dnsx naabu httpx katana"
    detect_extra="dnsx-enum"
    ;;
  # The passive profile: passive discovery only (docs/PROFILES.md).
  passive) tools="subfinder" ;;
  # The relay profile: the feed relay only, no tool at all (docs/PROFILES.md).
  relay) tools="" ;;
  # The full profile: every tool the main Dockerfile installs.
  full)
    tools="semgrep betterleaks trivy nuclei subfinder dnsx naabu httpx katana"
    detect_extra="dnsx-enum"
    ;;
  # The browser profile: the default image plus headless Chromium (webshot).
  browser)
    tools="nuclei subfinder dnsx naabu httpx katana"
    detect_extra="dnsx-enum webshot"
    ;;
  semgrep | opengrep | betterleaks | trivy | nuclei) tools="$variant" ;;
  *)
    echo "unknown variant: $variant" >&2
    exit 2
    ;;
esac

# version_args prints the arguments that make a tool print its version.
version_args() {
  case "$1" in
    betterleaks) echo "version" ;;
    nuclei) echo "-version -disable-update-check" ;;
    subfinder | dnsx | naabu | httpx | katana) echo "-version -duc" ;;
    *) echo "--version" ;;
  esac
}

failed=0

# img_cat <path>: prints a file of the image, copied out of a stopped
# container: the default image is distroless (no shell, no cat or test).
img_cat() {
  local c rc=0
  c=$(docker create "$image")
  docker cp -L "$c:$1" - 2>&1 | tar -xOf - 2>&1 || rc=$?
  docker rm "$c" >/dev/null
  return "$rc"
}
fail() {
  echo "FAIL: $*" >&2
  failed=1
}

echo "== $image ($variant): ${tools:-no tools}"
echo "  image size: $(( $(docker image inspect --format '{{.Size}}' "$image") / 1024 / 1024 )) MiB"

# Sensors are outbound-only (api RFC-040 §11.1): the image exposes no port.
exposed=$(docker image inspect --format '{{json .Config.ExposedPorts}}' "$image")
if [ "$exposed" != "null" ] && [ "$exposed" != "{}" ]; then
  fail "$image exposes ports $exposed; sensors accept no inbound connections"
else
  echo "  exposed ports: none"
fi

# The images that run the daemon check the sensor's own health report. The
# CI images run one scan and exit, so they have no health check.
check=$(docker image inspect --format '{{json .Config.Healthcheck}}' "$image")
case "$variant" in
  default | passive | relay | full | browser)
    case "$check" in
      *'"/usr/local/bin/openctemio-sensor","health"'*) echo "  health check: openctemio-sensor health" ;;
      *) fail "$image has no health check: $check" ;;
    esac
    rc=0
    out=$(docker run --rm --network none "$image" health 2>&1) || rc=$?
    case "$rc $out" in
      "1 cannot tell: "*" does not exist. "*) ;;
      *) fail "health in an image that never ran a sensor: exit $rc: $out" ;;
    esac
    ;;
  *) [ "$check" = null ] || fail "$image has a health check, but it runs no daemon: $check" ;;
esac

for tool in $tools; do
  # shellcheck disable=SC2046 # version_args is a word list on purpose
  if out=$(docker run --rm --entrypoint "$tool" "$image" $(version_args "$tool") 2>&1); then
    out=$(printf "%s\n" "$out" | sed "s/\x1b\[[0-9;]*m//g")
    ver=$(printf "%s\n" "$out" | grep -i "version" | head -n 1 || true)
    echo "  $tool: ${ver:-$(printf '%s\n' "$out" | grep -v '^[[:space:]]*$' | tail -n 1)}"
  else
    fail "$tool does not run in $image:"
    printf '%s\n' "$out" | tail -n 15 | sed 's/^/    /' >&2
  fi
done

if [ "$variant" = browser ]; then
  if out=$(docker run --rm --entrypoint /usr/lib/chromium/chromium-headless-shell "$image" --version 2>&1); then
    echo "  chromium: $out"
  else
    fail "chromium-headless-shell does not run in $image: $out"
  fi
fi

# The browser image has no setuid or setgid file (the Dockerfile strips them).
if [ "$variant" = browser ]; then
  # As root: the image runs as an unprivileged user that cannot list /root, and
  # find would then fail on a directory it may not read.
  if suid=$(docker run --rm --user 0:0 --entrypoint /usr/bin/find "$image" / -xdev -perm /6000 -type f 2>&1); then
    if [ -n "$suid" ]; then
      fail "the browser image has setuid or setgid files: $(printf '%s' "$suid" | tr '\n' ' ')"
    else
      echo "  no setuid or setgid files"
    fi
  else
    fail "could not list setuid files in $image: $suid"
  fi
fi

# The binary must report the release it was built for (EXPECT_VERSION is set
# by the publish workflow; unset in the PR smoke, which builds as "dev").
if [ -n "${EXPECT_VERSION:-}" ]; then
  reported=$(docker run --rm --entrypoint openctemio-sensor "$image" -version 2>&1 || true)
  if [ "$reported" != "OpenCTEM Sensor version ${EXPECT_VERSION}" ]; then
    fail "openctemio-sensor -version reports \"$reported\", expected ${EXPECT_VERSION}"
  fi
fi

# The image prints the seccomp profile it was built with, byte for byte the
# repository's (the install commands write it from the image).
if ! docker run --rm --entrypoint openctemio-sensor "$image" seccomp-profile | cmp -s - docker/seccomp/sensor.json; then
  fail "openctemio-sensor seccomp-profile does not print docker/seccomp/sensor.json"
fi

if ! list=$(docker run --rm --entrypoint openctemio-sensor "$image" -list-tools 2>&1); then
  fail "openctemio-sensor -list-tools failed:"
  printf '%s\n' "$list" | sed 's/^/    /' >&2
fi
for tool in $tools; do
  line=$(printf '%s\n' "$list" | grep -E "^[[:space:]]+${tool}[[:space:]]+- " | head -n 1 || true)
  if printf '%s\n' "$line" | grep -q '\[available: '; then
    echo "  -list-tools: $(printf '%s' "$line" | sed 's/^[[:space:]]*//')"
  else
    fail "-list-tools does not report $tool available: ${line:-<no line>}"
  fi
done

# A server-controlled daemon given no tool list runs (and reports) every
# scanner installed in the image: the variant decides the tool set, nothing
# is declared on the platform. The platform here is unreachable on purpose;
# only the start-up line is checked.
if [ "$variant" != relay ]; then
want_tools=$(printf '%s\n' $tools $detect_extra | paste -sd, - | sed 's/,/, /g')
name="sensor-smoke-detect-$$"
# The browser image requires the full sandbox (it refuses to start without
# user namespaces): it runs as a sensor runs, with the image's profile.
run_opts=()
if [ "$variant" = browser ]; then
  run_opts=(--cap-drop ALL --security-opt no-new-privileges --security-opt "seccomp=$(pwd)/docker/seccomp/sensor.json")
fi
docker run -d --name "$name" "${run_opts[@]}" -e SENSOR_API_URL=http://127.0.0.1:9 -e SENSOR_API_KEY=smoke -e SENSOR_TOOLS= \
  --entrypoint openctemio-sensor "$image" -daemon -enable-commands >/dev/null
detected=""
for _ in $(seq 1 60); do
  detected=$(docker logs "$name" 2>&1 | grep -E '^[[:space:]]*Tools: ' | head -n 1 || true)
  [ -n "$detected" ] && break
  sleep 1
done
logs=$(docker logs "$name" 2>&1 || true)
docker rm -f "$name" >/dev/null 2>&1 || true
# Parse the list ("Tools: a, b, c (detected; ...)") instead of matching it
# verbatim: the in-binary lookup tools (rdap, asn, webguess, svcdetect) exist in every variant and
# must be reported next to the variant's own scanners, which must match exactly.
detected_list=$(printf '%s\n' "$detected" | sed -nE 's/^[[:space:]]*Tools: (.*) \(detected.*/\1/p' | tr -d ' ' | tr ',' '\n' | sort)
builtin_missing=""
# The passive image is built with the passive profile: its compiled-in tools
# are the T0 ones (rdap, asn); webguess and svcdetect (T1) must be absent from it.
builtins="rdap asn webguess svcdetect"
[ "$variant" = passive ] && builtins="rdap asn"
for b in $builtins; do
  printf '%s\n' "$detected_list" | grep -qx "$b" || builtin_missing="$builtin_missing $b"
done
if [ "$variant" = passive ]; then
  for b in webguess svcdetect; do
    if printf '%s\n' "$detected_list" | grep -qx "$b"; then
      builtin_missing="$builtin_missing ($b must be absent)"
    fi
  done
fi
variant_got=$(printf '%s\n' "$detected_list" | grep -vxE 'rdap|asn|webguess|svcdetect' | paste -sd, -)
variant_want=$(printf '%s\n' $tools $detect_extra | sort | paste -sd, -)
if [ -z "$builtin_missing" ] && [ "$variant_got" = "$variant_want" ]; then
  echo "  daemon without SENSOR_TOOLS: $(printf '%s' "$detected" | sed 's/^[[:space:]]*//')"
else
  fail "daemon without SENSOR_TOOLS: want '$want_tools' plus $builtins; got: ${detected:-<no Tools line>}"
  printf '%s\n' "$logs" | tail -n 15 | sed 's/^/    /' >&2
fi
fi

# The lookups (lookup.ct@1, check.dns_posture@1) are compiled into every
# profile's runtime and served only by a shared (platform) sensor: an
# organization's sensor that requires one must refuse to start and say why,
# which proves the passive image carries it without a platform.
if [ "$variant" != browser ] && [ "$variant" != relay ]; then
  while IFS='|' read -r setting what; do
    set +e
    out=$(timeout 60 docker run --rm -e SENSOR_API_URL=http://127.0.0.1:9 -e SENSOR_API_KEY=smoke -e SENSOR_TOOLS= -e "$setting=1" \
      --entrypoint openctemio-sensor "$image" -daemon -enable-commands 2>&1 </dev/null)
    rc=$?
    set -e
    if [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ] && printf '%s\n' "$out" | grep -q "$setting=1: only a shared (platform) sensor answers $what"; then
      echo "  $what: compiled in; an organization's sensor refuses $setting=1 (exit $rc)"
    else
      fail "$what: $setting=1 on an organization's sensor should refuse to start naming the reason; exit $rc:"
      printf '%s\n' "$out" | tail -n 15 | sed 's/^/    /' >&2
    fi
  done <<'LOOKUPS'
SENSOR_CT_LOOKUP|CT lookups
SENSOR_DNS_POSTURE|DNS posture lookups
LOOKUPS
fi

if [ "$variant" = opengrep ]; then
  # opengrep runs as the runtime user on a read-only image, on local rules,
  # with its runtime unpacked at build time (XDG_CACHE_HOME), and finds the
  # one match of a tiny tree.
  if out=$(docker run --rm --read-only --tmpfs /tmp --network none -e XDG_CONFIG_HOME=/tmp --entrypoint sh "$image" -c '
      mkdir /tmp/src && printf "import hashlib\nhashlib.md5(b\"x\")\n" > /tmp/src/app.py &&
      printf "rules:\n- id: smoke.weak-hash\n  languages: [python]\n  severity: WARNING\n  message: m\n  pattern: hashlib.md5(...)\n" > /tmp/rules.yaml &&
      opengrep scan --config /tmp/rules.yaml --json --quiet --no-git-ignore --no-rewrite-rule-ids --disable-version-check /tmp/src' 2>&1) &&
    printf '%s' "$out" | grep -q '"check_id":"smoke.weak-hash"'; then
    echo "  opengrep: local-rules scan on a read-only image found the match"
  else
    fail "opengrep scan on a read-only image failed:"
    printf '%s\n' "$out" | tail -n 15 | sed 's/^/    /' >&2
  fi
fi

if [ "$variant" = relay ]; then
  # The relay guarantee: the image holds no tool program at all. The sensor
  # binary is the only executable file in the image (no shell, no Python, no
  # scanner), it registers no tool, and its daemon requires the feed relay:
  # an organization's sensor (an API key, not a shared sensor of the
  # instance) refuses to start and says why, and so do SENSOR_CT_LOOKUP=1 and
  # SENSOR_DNS_POSTURE=1.
  relay_ok=1
  # A program is any ELF file (executable bit or not), or a script whose
  # interpreter is in the image. The base image's data files and a script
  # without its interpreter (no shell here) are not programs.
  rootfs=$(mktemp -d)
  c=$(docker create "$image")
  docker export "$c" | tar -xf - -C "$rootfs" --exclude='dev/*' --exclude=.dockerenv 2>/dev/null || true
  docker rm "$c" >/dev/null
  programs=$(cd "$rootfs" && find . -type f | while IFS= read -r f; do
    magic=$(head -c 4 "$f" | od -An -tx1 | tr -d ' \n')
    if [ "$magic" = 7f454c46 ]; then
      echo "${f#./}"
    elif [ "$(head -c 2 "$f")" = '#!' ]; then
      interp=$(head -n 1 "$f" | sed -E 's/^#![[:space:]]*([^[:space:]]+).*/\1/')
      [ -e "./${interp#/}" ] && echo "${f#./} (script, ${interp})"
    fi
  done | sort)
  rm -rf "$rootfs"
  if [ "$programs" != "usr/local/bin/openctemio-sensor" ]; then
    fail "relay image holds programs other than the sensor: $(printf '%s' "$programs" | paste -sd' ' -)"
    relay_ok=0
  fi
  if ! manifests=$(docker run --rm --entrypoint openctemio-sensor "$image" tools manifests --json 2>&1); then
    fail "openctemio-sensor tools manifests --json failed: $manifests"
    relay_ok=0
  elif [ "$(printf '%s' "$manifests" | jq -r 'length')" != 0 ]; then
    fail "relay binary registers tools: $(printf '%s' "$manifests" | jq -r '[.[].manifest.name] | join(",")')"
    relay_ok=0
  fi
  set +e
  out=$(timeout 60 docker run --rm -e SENSOR_API_URL=http://127.0.0.1:9 -e SENSOR_API_KEY=smoke "$image" 2>&1)
  rc=$?
  set -e
  if [ "$rc" -ne 2 ] || ! printf '%s\n' "$out" | grep -q 'SENSOR_FEED_RELAY=1: only a shared (platform) sensor relays feeds'; then
    fail "relay image as an organization's sensor: exit $rc, want 2 naming the feed relay:"
    printf '%s\n' "$out" | tail -n 15 | sed 's/^/    /' >&2
    relay_ok=0
  fi
  if printf '%s\n' "$out" | grep -qE '^[[:space:]]*Added scanner:'; then
    fail "relay daemon added a scanner: $(printf '%s\n' "$out" | grep -E 'Added scanner:' | paste -sd' ' -)"
    relay_ok=0
  fi
  while IFS='|' read -r setting what; do
    set +e
    out=$(timeout 60 docker run --rm -e SENSOR_API_URL=http://127.0.0.1:9 -e SENSOR_API_KEY=smoke -e "$setting=1" "$image" 2>&1 </dev/null)
    rc=$?
    set -e
    if [ "$rc" -ne 2 ] || ! printf '%s\n' "$out" | grep -q "the relay image serves no $what"; then
      fail "relay image with $setting=1: exit $rc, want 2 refusing $what:"
      printf '%s\n' "$out" | tail -n 15 | sed 's/^/    /' >&2
      relay_ok=0
    fi
  done <<'LOOKUPS'
SENSOR_CT_LOOKUP|CT lookups
SENSOR_DNS_POSTURE|DNS posture lookups
LOOKUPS
  user=$(docker image inspect --format '{{.Config.User}}' "$image")
  if [ "$user" != "999:999" ]; then
    fail "relay image runs as '$user', want 999:999"
    relay_ok=0
  fi
  if [ "$relay_ok" -eq 1 ]; then
    echo "  relay: the sensor is the only program; no tool registered; relay required; no CT lookups; user $user"
  fi
fi

if [ "$variant" = passive ]; then
  # The passive guarantee: no program that can touch a target. The forbidden
  # programs come from the compiled-in tool manifests, so a new active tool
  # is covered without editing this script: every engine of a tool above T0
  # (or one that declares a side effect) must be absent from the image, and
  # every tool the daemon detected must be T0.
  if ! manifests=$(docker run --rm --entrypoint openctemio-sensor "$image" tools manifests --json 2>&1); then
    fail "openctemio-sensor tools manifests --json failed: $manifests"
  else
    active=$(printf '%s' "$manifests" | jq -r '.[].manifest | select(.tier != "T0" or ((.safety.side_effects // []) | length) > 0) | .engine.name // .name' | sort -u)
    passive_tools=$(printf '%s' "$manifests" | jq -r '.[].manifest | select(.tier == "T0" and ((.safety.side_effects // []) | length) == 0) | .name' | sort -u)
    if [ -z "$active" ]; then
      fail "no active tool in the manifests: the passive check would prove nothing"
    fi
    passive_ok=1
    for engine in $active; do
      for dir in /usr/local/bin /usr/bin /bin /opt /home/openctem; do
        if img_cat "$dir/$engine" >/dev/null 2>&1; then
          fail "passive image holds $dir/$engine, the program of an active tool"
          passive_ok=0
        fi
      done
    done
    for t in $(printf '%s\n' "$detected_list"); do
      if ! printf '%s\n' "$passive_tools" | grep -qx "$t"; then
        fail "passive image runs $t, which is not a T0 tool"
        passive_ok=0
      fi
    done
    if [ "$passive_ok" -eq 1 ]; then
      echo "  passive: none of $(printf '%s' "$active" | paste -sd, -) present; detected tools all T0"
    fi
  fi
fi

if [ "$variant" = default ] || [ "$variant" = nuclei ] || [ "$variant" = full ] || [ "$variant" = browser ]; then
  # The baked nuclei-templates set (scripts/nuclei-templates-bake.sh):
  # nuclei's configuration names it and its release, its exclusion list is
  # in place, and a run with the sensor's flags against a closed port (no
  # network) logs no error, no template with a runtime error, and the
  # release. The bake gate checked the same at build; this checks the image
  # as shipped, as the runtime user.
  if release=$(img_cat /home/openctem/.config/nuclei/openctem-templates-release.json); then
    tpl_version=$(printf '%s' "$release" | sed -nE 's/.*"version":"(v[0-9.]+)".*/\1/p')
    tpl_digest=$(printf '%s' "$release" | sed -nE 's/.*"digest":"(sha256:[a-f0-9]{64})".*/\1/p')
    if [ -n "$tpl_version" ] && [ -n "$tpl_digest" ]; then
      echo "  nuclei-templates: $tpl_version ($tpl_digest)"
    else
      fail "malformed nuclei-templates release record: $release"
    fi
  else
    fail "no nuclei-templates release record: $release"
    tpl_version=""
  fi
  if [ -z "$(img_cat /home/openctem/.config/nuclei/.nuclei-ignore 2>/dev/null)" ]; then
    fail "no .nuclei-ignore in nuclei's configuration directory"
  fi
  out=$(docker run --rm --network none --entrypoint nuclei "$image" \
    -u http://127.0.0.1:9 -jsonl -severity critical,high,medium,low -ni -disable-update-check \
    -disable-unsigned-templates -nc -timeout 2 -retries 0 2>&1 >/dev/null | sed "s/\x1b\[[0-9;]*m//g" || true)
  if printf '%s\n' "$out" | grep -qE '^\[(ERR|FTL)\]|templates with runtime error'; then
    fail "nuclei run with the baked templates reports errors:"
    printf '%s\n' "$out" | grep -E '^\[(ERR|FTL|WRN)\]' | head -n 10 | sed 's/^/    /' >&2
  elif [ -n "$tpl_version" ] && printf '%s\n' "$out" | grep -q "Current nuclei-templates version: ${tpl_version}"; then
    echo "  nuclei run: $(printf '%s\n' "$out" | grep -E 'Templates loaded for current scan' | sed 's/^\[INF\] //')"
  else
    fail "nuclei does not report the templates release ${tpl_version:-?}:"
    printf '%s\n' "$out" | tail -n 10 | sed 's/^/    /' >&2
  fi
  # The sensor adopts the baked set as its managed nuclei-templates content,
  # with the same release and digest (reported on heartbeats and results).
  status=$(docker run --rm --network none -e SENSOR_TOOLS=nuclei --entrypoint openctemio-sensor "$image" -content-status 2>&1 || true)
  if [ -n "$tpl_version" ] && printf '%s\n' "$status" | grep -q "\"version\": \"${tpl_version}\"" &&
    printf '%s\n' "$status" | grep -q "\"digest\": \"${tpl_digest}\""; then
    echo "  content: nuclei-templates ${tpl_version} adopted from the image"
  else
    fail "the sensor does not report the baked nuclei-templates ${tpl_version:-?} (${tpl_digest:-?}):"
    printf '%s\n' "$status" | tail -n 20 | sed 's/^/    /' >&2
  fi
fi

# The profile images name their profile (the platform's install flow and
# upgrade checks read it).
case "$variant" in
  default) want_profile=standard ;;
  passive | full | browser | relay) want_profile=$variant ;;
  *) want_profile="" ;;
esac
if [ -n "$want_profile" ]; then
  got_profile=$(docker image inspect --format '{{index .Config.Labels "io.openctem.sensor.profile"}}' "$image")
  if [ "$got_profile" = "$want_profile" ]; then
    echo "  profile label: $got_profile"
  else
    fail "label io.openctem.sensor.profile is '$got_profile', want '$want_profile'"
  fi
fi

if [ "$variant" = default ] || [ "$variant" = passive ] || [ "$variant" = relay ]; then
  # Default CMD with no platform credentials: exit 2 and name the variables.
  set +e
  out=$(timeout 60 docker run --rm -e SENSOR_API_URL= -e SENSOR_API_KEY= "$image" 2>&1)
  rc=$?
  set -e
  if [ "$rc" -eq 2 ] && printf '%s\n' "$out" | grep -q 'SENSOR_API_URL' && printf '%s\n' "$out" | grep -q 'SENSOR_API_KEY'; then
    echo "  default CMD without credentials: exit 2, $(printf '%s\n' "$out" | head -n 1)"
  else
    fail "default CMD without credentials: exit $rc, want 2 with a message naming SENSOR_API_URL and SENSOR_API_KEY:"
    printf '%s\n' "$out" | tail -n 15 | sed 's/^/    /' >&2
  fi
  cmd=$(docker image inspect --format '{{json .Config.Cmd}}' "$image")
  case "$cmd" in
    *'"-tool"'*|*'"--help"'*|*'"-daemon=false"'*|*'"-enable-commands=false"'*)
      fail "default CMD is $cmd, want the daemon (the default mode: no one-shot or opt-out flag)" ;;
    *) echo "  default CMD: $cmd" ;;
  esac
fi

if [ "$failed" -ne 0 ]; then
  echo "== $image ($variant): FAILED" >&2
  exit 1
fi
echo "== $image ($variant): OK"
