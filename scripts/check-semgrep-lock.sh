#!/usr/bin/env bash
# Fails when docker/semgrep-requirements.txt does not hold a version listed in
# docker/semgrep-overrides.txt, as after a re-lock that does not apply them.
set -euo pipefail
dir="${1:-$(dirname "$0")/../docker}"
fail=0
while read -r pin; do
  if ! grep -qxF "$pin \\" "$dir/semgrep-requirements.txt"; then
    echo "FAIL semgrep-requirements.txt does not hold $pin (semgrep-overrides.txt): run scripts/lock-semgrep.sh" >&2
    fail=1
  fi
done < <(grep -E '^[A-Za-z0-9]' "$dir/semgrep-overrides.txt")
[ "$fail" -eq 0 ] && echo "The semgrep lock holds every override."
exit "$fail"
