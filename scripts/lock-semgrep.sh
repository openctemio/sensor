#!/usr/bin/env bash
# Writes docker/semgrep-requirements.txt: the whole dependency set of semgrep at
# the SEMGREP_VERSION of the Dockerfile, with hashes, then with the versions of
# docker/semgrep-overrides.txt in place of the ones semgrep asks for.
# Needs Python 3.12 (the image's) and pip-tools; run it after a change of the
# version or of the overrides.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
version=$(sed -n 's/^ARG SEMGREP_VERSION=//p' "$root/Dockerfile")
[ -n "$version" ] || { echo "no SEMGREP_VERSION in Dockerfile" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf -- "${tmp:?}"' EXIT
printf 'semgrep==%s\n' "$version" >"$tmp/requirements.in"
cp "$root/docker/semgrep-overrides.txt" "$tmp/overrides.txt"
pip_compile() { (cd "$tmp" && CUSTOM_COMPILE_COMMAND="scripts/lock-semgrep.sh" python3 -m piptools compile -q --allow-unsafe --generate-hashes --strip-extras --no-annotate --upgrade "$@"); }
pip_compile --output-file=base.txt requirements.in
pip_compile --output-file=over.txt overrides.txt
python3 - "$tmp/base.txt" "$tmp/over.txt" "$root/docker/semgrep-requirements.txt" <<'PY'
import re, sys

def read(path):
    packages, name = {}, None
    for line in open(path):
        m = re.match(r"([A-Za-z0-9._-]+)==", line)
        if m:
            name = m.group(1)
        if name and line.strip() and not line.startswith("#"):
            packages[name] = packages.get(name, "") + line
    return packages

packages = read(sys.argv[1])
packages.update(read(sys.argv[2]))
head = """# semgrep and its whole dependency set, locked with the sha256 of every
# published file. The image installs it with pip install --require-hashes
# --no-deps: a file that does not match its hash fails the build.
#
# Written by scripts/lock-semgrep.sh (Python 3.12): do not edit, and never bump
# one package alone. To move semgrep, change SEMGREP_VERSION in Dockerfile and
# Dockerfile.semgrep and run the script. Exceptions to what semgrep asks for are
# in semgrep-overrides.txt.
#
"""
open(sys.argv[3], "w").write(head + "".join(packages[n] for n in sorted(packages)))
PY
