### Added: install the sensor with one command

- `docker run --rm <image> install <platform URL> --join <value> | sh` installs the sensor on a Docker host. It first checks from a container that the host reaches the platform, that the certificate and the clock are right and that the join value is whole; if not, it says what to do and changes nothing. The script then starts one hardened container and shows the code and fingerprint until an administrator approves the sensor.
- The script runs on the host with the Docker rights of the person who runs it. Without `| sh` it is only printed. It uses no sudo and no Docker socket. It never touches a sensor or volume that is already there, and removes what it made when the install fails.
- `--proxy`, `--name` and `--image` are optional. Podman and rootless Docker are not supported by this command; use the separate steps.

### Added: the join value

- `SENSOR_JOIN`, `pair -join` and `sensors.sh add --join` take the join value of the console's install command: the organization the sensor is for, and the platform's fingerprints it checks before it trusts anything.
