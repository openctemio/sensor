### Security: scanners no longer use configuration files of the scanned repository

- Scans with trivy and betterleaks no longer read configuration, ignore or secret-rule files of the scanned directory (`trivy.yaml`, `.trivyignore`, `trivy-secret.yaml`, `.betterleaks.toml`, `.gitleaks.toml`, `.gitleaksignore`, `.betterleaksignore`). trivy, betterleaks and CodeQL now start in an empty private directory, not in the scanned one.
- A scan of the git history also reads files that `.gitattributes` marks as binary or without a diff, and what a merge commit itself adds. Each betterleaks scan first checks itself with a made-up secret and fails when an ignore file could hide it.
- `TRIVY_USERNAME`, `TRIVY_PASSWORD`, `TRIVY_REGISTRY_TOKEN` and the sensor's docker login are used only for the registry of the scanned image and the registries named in `TRIVY_DB_REPOSITORY`, `TRIVY_JAVA_DB_REPOSITORY` and `TRIVY_CHECKS_BUNDLE_REPOSITORY`. `TRIVY_TOKEN`, `TRIVY_SERVER`, `TRIVY_CONFIG` and `TRIVY_OUTPUT` are no longer passed to trivy.
- semgrep and opengrep no longer let the git configuration of a mounted directory name a program for git to run.
- When the scanned directory contains such a file, the sensor's log and the report (`metadata.properties.unused_config`) name it. To suppress a result, use a suppression rule or a decision on the finding in OpenCTEM, or import a VEX document for a vulnerability.

### Behaviour change: relative paths and the CodeQL database

- A relative `config_file`, cache directory or ignore policy of a scanner is resolved from the sensor's working directory, not from the scanned directory. Use absolute paths.
- CodeQL with the database creation turned off needs the database path. It no longer takes `.codeql-db` from the scanned directory.

### Fixed: trivy configuration scans, and trivy errors

- `trivy-config` scans passed flags that `trivy config` does not know, so they failed. They work again.
- A trivy run that ends with exit code 1 is a failed scan. Before, a scan that could not get its vulnerability database could end as "nothing found".
