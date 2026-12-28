### Changed: Semgrep 1.190.0, locked as one set

- The images carry Semgrep 1.190.0. Its whole dependency set is locked again, so every requirement semgrep declares holds; the image build now runs `pip check`.
- `wcmatch` is at 8.5.2, the newest version semgrep accepts (before: 11.2, which semgrep does not allow). 8.5.2 has two published denial-of-service advisories in file name matching, GHSA-53pm-wgxf-c6qf and GHSA-5fhc-4v76-7q52.
