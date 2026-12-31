#!/usr/bin/env python3
"""Tests of the publish checks and of the build steps in the workflows."""
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

import yaml

SCRIPTS = pathlib.Path(__file__).resolve().parent
ROOT = SCRIPTS.parents[1]
CHECK = SCRIPTS / "check_published_image.py"
SBOM = SCRIPTS / "attest-sbom.sh"
PERSON = "someone" + "@" + "example.com"


def d(n):
    return "sha256:" + str(n) * 64


def run_check(labels=None, annotations=None, attestation=None, predicate="https://spdx.dev/Document"):
    files = {
        d(2): {"config": {"digest": d(3)}},
        d(3): {"config": {"Labels": labels or {}}},
    }
    entries = [{"digest": d(2), "platform": {"os": "linux", "architecture": "amd64"}}]
    if attestation is not None:
        entries.append(
            {"digest": d(4), "annotations": {"vnd.docker.reference.type": "attestation-manifest"}}
        )
        files[d(4)] = {
            "layers": [{"digest": d(5), "annotations": {"in-toto.io/predicate-type": predicate}}]
        }
        files[d(5)] = attestation
    files[d(1)] = {"manifests": entries, "annotations": annotations or {}}
    with tempfile.TemporaryDirectory() as tmp:
        for digest, body in files.items():
            pathlib.Path(tmp, digest.replace(":", "-")).write_text(json.dumps(body))
        return subprocess.run(
            [sys.executable, CHECK, f"ghcr.io/x/y@{d(1)}"],
            env={**os.environ, "IMAGE_FIXTURES": tmp},
            capture_output=True,
            text=True,
        )


class PublishedImage(unittest.TestCase):
    def assert_refused(self, result, field):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(field, result.stdout)
        self.assertNotIn(PERSON, result.stdout + result.stderr)

    def test_clean_image_passes(self):
        result = run_check(
            labels={"org.opencontainers.image.source": "git@github.com:x/y"},
            annotations={"a": "1+x@users.noreply.github.com noreply@example.com"},
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_buildkit_provenance_is_refused(self):
        result = run_check(attestation={}, predicate="https://slsa.dev/provenance/v1")
        self.assert_refused(result, "BuildKit provenance")

    def test_address_in_a_label(self):
        self.assert_refused(run_check(labels={"maintainer": PERSON}), "label.maintainer")

    def test_address_in_an_annotation(self):
        self.assert_refused(run_check(annotations={"authors": PERSON}), "index annotations.authors")

    def test_address_in_an_attestation(self):
        result = run_check(attestation={"predicate": {"pusher": {"email": PERSON}}})
        self.assert_refused(result, "predicate.pusher.email")


class Sbom(unittest.TestCase):
    def test_addresses_are_removed_from_every_platform(self):
        index = {
            "manifests": [
                {"digest": d(2), "platform": {"os": "linux", "architecture": "amd64"}},
                {"digest": d(3), "platform": {"os": "linux", "architecture": "arm64"}},
                {"digest": d(4), "platform": {"os": "unknown", "architecture": "unknown"}},
            ]
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            (tmp / "index.json").write_text(json.dumps(index))
            fakes = {
                "docker": f'cat "{tmp}/index.json"',
                "syft": 'for a; do case "$a" in spdx-json=*) echo \'{"supplier":"Person: A <'
                + PERSON
                + '>"}\' >"${a#*=}";; esac; done',
                "cosign": f'while [ "$1" != --predicate ]; do shift; done; cat "$2" >>"{tmp}/attested"; echo "$3" >>"{tmp}/subjects"',
            }
            for name, body in fakes.items():
                (tmp / name).write_text(f"#!/usr/bin/env bash\n{body}\n")
                (tmp / name).chmod(0o755)
            result = subprocess.run(
                ["bash", SBOM, "ghcr.io/x/y", d(1)],
                env={**os.environ, "PATH": f"{tmp}{os.pathsep}{os.environ['PATH']}"},
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(
                (tmp / "subjects").read_text().split(), [f"ghcr.io/x/y@{d(2)}", f"ghcr.io/x/y@{d(3)}"]
            )
            attested = (tmp / "attested").read_text()
            self.assertNotIn(PERSON, attested)
            self.assertIn("address-removed", attested)


def steps():
    for path in sorted((ROOT / ".github" / "workflows").glob("*.y*ml")):
        for name, job in (yaml.safe_load(path.read_text()).get("jobs") or {}).items():
            yield f"{path.name}:{name}", job, job.get("steps") or []


class Workflows(unittest.TestCase):
    def test_buildx_attaches_no_attestation(self):
        for where, _, job_steps in steps():
            for step in job_steps:
                uses, run = step.get("uses", ""), step.get("run", "")
                if uses.startswith(("docker/build-push-action@", "docker/bake-action@")):
                    given = step.get("with") or {}
                    self.assertIs(given.get("provenance"), False, f"{where}: {step.get('name')}")
                    self.assertIs(given.get("sbom"), False, f"{where}: {step.get('name')}")
                for flag in ("--provenance", "--attest", "--sbom"):
                    for part in run.split(flag)[1:]:
                        self.assertTrue(part.startswith("=false"), f"{where}: {flag}")

    def test_every_published_index_is_checked_and_attested(self):
        publishing = 0
        for where, job, job_steps in steps():
            text = "\n".join(s.get("run", "") + " " + s.get("uses", "") for s in job_steps)
            if "actions/download-artifact@" not in text or "cosign sign " not in text:
                continue
            publishing += 1
            for needed in (
                "check_published_image.py",
                "./.github/actions/attest-provenance",
                "attest-sbom.sh",
            ):
                self.assertIn(needed, text, where)
            self.assertLess(text.index("check_published_image.py"), text.index("cosign sign "), where)
            self.assertEqual(job["permissions"].get("attestations"), "write", where)
        self.assertGreater(publishing, 0)


if __name__ == "__main__":
    unittest.main()
