#!/bin/sh
# "pip check" for the semgrep set, run by the image build. One mismatch is known
# and accepted: the wcmatch override (docker/semgrep-overrides.txt). Anything
# else fails.
set -u
known='^semgrep [0-9][0-9.]* has requirement wcmatch~=8\.3, but you have wcmatch 13\.0\.$'
status=0
out=$(PIP_DISABLE_PIP_VERSION_CHECK=1 pip check 2>&1) || status=$?
if [ "$status" -eq 0 ]; then
  exit 0
fi
if [ "$status" -eq 1 ] && printf '%s\n' "$out" | grep -q "$known" &&
  ! printf '%s\n' "$out" | grep -qv "$known"; then
  echo "pip check: only the known wcmatch override (docker/semgrep-overrides.txt)"
  exit 0
fi
printf '%s\n' "$out" >&2
echo "pip check failed (exit $status)" >&2
exit 1
