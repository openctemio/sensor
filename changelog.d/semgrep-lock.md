### Changed: Semgrep 1.190.0, locked as one set

- The images carry Semgrep 1.190.0 and its whole dependency set is locked again with `scripts/lock-semgrep.sh`.
- `wcmatch` is at 13.0, newer than Semgrep asks for (`~=8.3`), because 8.x has published denial-of-service advisories (`docker/semgrep-overrides.txt`). The image build runs `pip check` and accepts only this one mismatch. Semgrep selects the same files with 13.0 as with 8.5.2.
