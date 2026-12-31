### Changed: image provenance and SBOM are signed attestations

- The images no longer carry buildx attestations inside the index, so
  `docker buildx imagetools inspect` shows none. Verify provenance with
  `gh attestation verify` and the SBOM of a platform image with
  `cosign verify-attestation --type spdxjson`.
