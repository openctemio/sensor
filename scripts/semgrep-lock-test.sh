#!/usr/bin/env bash
# Tests of docker/semgrep-pip-check.sh (with a stand-in for pip) and of
# scripts/check-semgrep-lock.sh.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf -- "${tmp:?}"' EXIT
fail=0

cat >"$tmp/pip" <<'PIP'
#!/bin/sh
printf '%s' "$PIP_OUT"
exit "$PIP_STATUS"
PIP
chmod +x "$tmp/pip"

# expect <pass|fail> <name> <command...>
expect() {
  local want="$1" name="$2" got=pass
  shift 2
  "$@" >/dev/null 2>&1 || got=fail
  if [ "$got" != "$want" ]; then
    echo "FAIL $name: $got, want $want" >&2
    fail=1
  fi
}
pip_check() { # <want> <name> <pip exit status> <pip output>
  expect "$1" "$2" env PATH="$tmp:$PATH" PIP_STATUS="$3" PIP_OUT="$4" sh "$root/docker/semgrep-pip-check.sh"
}

known='semgrep 1.190.0 has requirement wcmatch~=8.3, but you have wcmatch 13.0.'
other='semgrep 1.190.0 has requirement mcp==1.29.0, but you have mcp 1.30.0.'
pip_check pass "no mismatch" 0 'No broken requirements found.'
pip_check pass "the known mismatch alone" 1 "$known"
pip_check fail "a second mismatch" 1 "$known"$'\n'"$other"
pip_check fail "another mismatch alone" 1 "$other"
pip_check fail "wcmatch at another version" 1 "${known/13.0./11.2.}"
pip_check fail "another package wanting wcmatch" 1 "${known/semgrep 1.190.0/other 1.0}"
pip_check fail "pip fails without output" 1 ''
pip_check fail "pip breaks" 2 "$known"

mkdir "$tmp/lock"
printf '# c\nwcmatch==13.0\n' >"$tmp/lock/semgrep-overrides.txt"
printf 'wcmatch==13.0 \\\n' >"$tmp/lock/semgrep-requirements.txt"
expect pass "lock with the override" "$root/scripts/check-semgrep-lock.sh" "$tmp/lock"
printf 'wcmatch==8.5.2 \\\n' >"$tmp/lock/semgrep-requirements.txt"
expect fail "lock without the override" "$root/scripts/check-semgrep-lock.sh" "$tmp/lock"
expect pass "the lock in docker/" "$root/scripts/check-semgrep-lock.sh"

[ "$fail" -eq 0 ] && echo "semgrep lock tests passed"
exit "$fail"
