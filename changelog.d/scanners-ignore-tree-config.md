### Security: scanners no longer use configuration files of the scanned repository

- trivy and betterleaks no longer read configuration, ignore or secret-rule files of the scanned directory (`trivy.yaml`, `.trivyignore`, `trivy-secret.yaml`, `.betterleaks.toml`, `.gitleaks.toml`, `.gitleaksignore`, `.betterleaksignore`). trivy, betterleaks and CodeQL now start in an empty private directory, not in the scanned one.
- A scan of the git history also reads files that `.gitattributes` marks as binary or without a diff, and what a merge commit itself adds. Each betterleaks scan first checks itself with a made-up secret and fails when an ignore file could hide it.
- The git configuration of a scanned directory no longer names programs that git starts during a betterleaks, semgrep or opengrep scan.
- The registry login of trivy is used only for the registry of the scanned image and the registries named in `TRIVY_DB_REPOSITORY`, `TRIVY_JAVA_DB_REPOSITORY` and `TRIVY_CHECKS_BUNDLE_REPOSITORY`. A scan of files no longer uses the Maven, git and Terraform logins in the home directory of the sensor's user.
- The ready-made command lines for slither, checkov, bandit, gosec and snyk are gone. These tools take their configuration from the scanned directory, and checkov runs the Python checks it names.
- When the scanned directory contains such a file, the sensor's log and the report (`metadata.properties.unused_config`) name it. To suppress a result, use a suppression rule or a decision on the finding in OpenCTEM, or import a VEX document for a vulnerability.

### Upgrade notes: settings that no longer reach a scanner

- `TRIVY_SERVER`, `TRIVY_TOKEN`, `TRIVY_CONFIG` and `TRIVY_OUTPUT` have no effect. The sensor's log names every `TRIVY_*` variable that trivy does not get.
- Of several comma-separated logins in `TRIVY_USERNAME` and `TRIVY_PASSWORD` only the first is used. Use a docker login for each registry instead.
- Projects with parents in a private Maven repository need a `settings.xml` named in `SENSOR_MAVEN_SETTINGS`. Private Terraform modules that need a git login are not downloaded.
- CodeQL with the database creation turned off needs the database path. It no longer takes `.codeql-db` from the scanned directory.
- A relative configuration file, cache directory or ignore policy of a scanner is resolved from the sensor's working directory, not from the scanned directory. Use absolute paths.
- To run slither, checkov, bandit, gosec or snyk on repositories you trust, configure the scanner with `binary` and `args`.
- semgrep and opengrep scans refuse a baseline commit in the extra arguments.

### Fixed: trivy configuration scans, and scanner errors

- `trivy-config` scans passed flags that `trivy config` does not know, so they failed. They work again.
- A trivy or betterleaks run that ends with exit code 1 is a failed scan. Before, a scan that could not get its vulnerability database could end as "nothing found".
- A secret scan that finds nothing ends as a clean scan. Before, it failed with "no parser recognizes the output".
