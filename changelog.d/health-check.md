### Added: a health check

- `openctemio-sensor health` prints how the sensor on this host is doing and exits 1 when the platform refuses it, has not been reached for more than 5 minutes with no job running, or the sensor stopped reporting. It reads a local file, contacts nothing and opens no port.
- The images `default`, `full`, `browser`, `passive` and `relay` use it as their Docker health check. A container whose key was revoked, or that cannot reach the platform, now shows `unhealthy`; nothing is restarted. A tool of yours that restarts unhealthy containers, such as Docker Swarm, would restart it: a restart does not help there, so use `health --live` for such a tool and for Kubernetes liveness probes. `--no-healthcheck` turns it off.
- A refused key is logged once when it starts and once when it ends, not on every check.

### Changed: a release survives one failed download of cosign

- The release jobs download cosign a second time when the first try fails.
