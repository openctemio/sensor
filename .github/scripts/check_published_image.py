#!/usr/bin/env python3
"""Check a pushed image before it is signed and tagged.

Usage: check_published_image.py REGISTRY/NAME@sha256:<digest>

Fails when the index carries a BuildKit provenance attestation (buildx builds
must run with provenance: false; provenance is signed by the attest action),
or when an annotation, an image label or an attestation holds an e-mail
address other than git@github.com and no-reply ones. The address itself is
never printed, only the image and the field.

Registry access: GHCR_TOKEN when set, else anonymous. IMAGE_FIXTURES names a
directory with one file per digest and replaces the registry (tests).
"""
import base64
import json
import os
import re
import sys
import urllib.request

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
ACCEPT = ",".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)


def allowed(address):
    local, _, domain = address.lower().partition("@")
    return (
        address.lower() == "git@github.com"
        or local in ("noreply", "no-reply")
        or domain == "users.noreply.github.com"
    )


class Registry:
    def __init__(self, image):
        self.host, _, self.repo = image.partition("/")
        self.fixtures = os.environ.get("IMAGE_FIXTURES")
        self.token = None

    def _read(self, path, headers):
        request = urllib.request.Request(f"https://{self.host}/{path}")
        for key, value in headers.items():
            # Not repeated to the blob store a registry redirects to.
            request.add_unredirected_header(key, value)
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read()

    def get(self, kind, digest):
        if self.fixtures:
            with open(os.path.join(self.fixtures, digest.replace(":", "-")), "rb") as f:
                return f.read()
        if self.token is None:
            headers = {}
            if os.environ.get("GHCR_TOKEN"):
                basic = base64.b64encode(f"token:{os.environ['GHCR_TOKEN']}".encode()).decode()
                headers["Authorization"] = f"Basic {basic}"
            path = f"token?scope=repository:{self.repo}:pull"
            self.token = json.loads(self._read(path, headers))["token"]
        headers = {"Authorization": f"Bearer {self.token}", "Accept": ACCEPT}
        return self._read(f"v2/{self.repo}/{kind}/{digest}", headers)


def strings(value, path):
    """Every string of a JSON document (keys too) with its path."""
    if isinstance(value, dict):
        for key, item in value.items():
            yield f"{path} (a key)", key
            yield from strings(item, f"{path}.{key}")
    elif isinstance(value, list):
        for i, item in enumerate(value):
            yield from strings(item, f"{path}[{i}]")
    elif isinstance(value, str):
        yield path, value


def check(ref):
    image, _, digest = ref.partition("@")
    registry = Registry(image)
    problems = []

    def scan(value, where):
        for path, text in strings(value, where):
            if any(not allowed(a) for a in EMAIL.findall(text)):
                problems.append(f"an e-mail address in {EMAIL.sub('<address>', path)}")

    index = json.loads(registry.get("manifests", digest))
    scan(index.get("annotations", {}), "index annotations")
    entries = index.get("manifests")
    if entries is None:  # a single-platform image, not an index
        entries = [{"digest": digest}]

    for entry in entries:
        notes = entry.get("annotations", {})
        short = entry["digest"][:19]
        scan(notes, f"{short} descriptor annotations")
        manifest = json.loads(registry.get("manifests", entry["digest"]))
        scan(manifest.get("annotations", {}), f"{short} manifest annotations")
        if notes.get("vnd.docker.reference.type") == "attestation-manifest":
            for layer in manifest.get("layers", []):
                predicate = layer.get("annotations", {}).get("in-toto.io/predicate-type", "")
                if "provenance" in predicate:
                    problems.append(f"a BuildKit provenance attestation ({short})")
                blob = registry.get("blobs", layer["digest"])
                scan(json.loads(blob), f"{short} attestation")
        else:
            config = json.loads(registry.get("blobs", manifest["config"]["digest"]))
            scan((config.get("config") or {}).get("Labels") or {}, f"{short} label")

    return sorted(set(problems))


def main(argv):
    if len(argv) != 2 or "@sha256:" not in argv[1]:
        print("usage: check_published_image.py REGISTRY/NAME@sha256:<digest>", file=sys.stderr)
        return 2
    ref = argv[1]
    problems = check(ref)
    for problem in problems:
        print(f"::error::{ref}: {problem}")
    if problems:
        return 1
    print(f"{ref}: no BuildKit provenance, no e-mail address.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
