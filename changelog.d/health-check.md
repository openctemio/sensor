### Added: a health check

- `openctemio-sensor health` prints how the sensor on this host is doing and exits 1 when the platform refuses it, has not been reached for more than 5 minutes with no job running, the sensor stopped reporting, or there is no report. It reads a local file, contacts nothing and opens no port.
- The images `default`, `full`, `browser`, `passive` and `relay` use it as their Docker health check. A container whose key was revoked, or that cannot reach the platform, now shows `unhealthy`; nothing is restarted. A tool of yours that restarts unhealthy containers, such as Docker Swarm, would restart it: a restart does not help there, so use `health --live` for such a tool and for Kubernetes liveness probes. `--no-healthcheck` turns it off.
- A refused key is logged when it starts, once a day while it lasts and when it ends, not on every check.
