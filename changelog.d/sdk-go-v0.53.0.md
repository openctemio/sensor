### Upgrade notes: pinned job-signing key with `SENSOR_REQUIRE_SIGNED_JOBS=false`

- sdk-go v0.53.0: a sensor that sets a job-signing key or root (`SENSOR_JOB_SIGNING_KEYS`, `SENSOR_JOB_SIGNING_ROOT` or their `_FILE` forms) together with `SENSOR_REQUIRE_SIGNED_JOBS=false` now refuses to start. Remove the `false`. `SENSOR_DANGEROUS_ALLOW_UNSIGNED_JOBS=1` remains a development-only escape.

### Behaviour change: a configured job-signing pin requires signed jobs

- A job-signing key or root set in the configuration now makes signed jobs required, like a pin taken at pairing. A sensor that verifies signed jobs runs custom templates only through a verified signed job.
