### Security: signatures are checked with cosign 3.1.7

- `deploy/multi/sensors.sh` checks the release image and the kit files with cosign 3.1.7 when the host has no cosign of its own (was 3.1.3). cosign 3.1.6 fixes four advisories in how signatures are verified. Earlier sensor releases still verify. A cosign installed on the host is used as before: update it to 3.1.6 or later.
- The opengrep image and the release workflows use the same version.
- An installation that mirrors the cosign image must mirror `ghcr.io/sigstore/cosign/cosign:v3.1.7`.
