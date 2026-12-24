### Changed: the `latest` image tags move last and together

- They move after every variant of a release is published and signed. Before, each variant moved its own, so a release that stopped half way left some on the new version and some on the old one.
- `latest` follows the release GitHub marks as latest: a prerelease and a re-run of an older release no longer move it.
- The release jobs download cosign a second time when the first try fails.
