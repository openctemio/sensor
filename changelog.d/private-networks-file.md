### Added: allow private networks with a file on the host

- `sudo touch /etc/openctem/allow-private` on the sensor's host lets the sensor scan private networks, and removing the file refuses them again, without a restart. It works where the sensor sees the host's `/etc/openctem`: the install command and the `docker run` commands that mount it. It counts only when root owns the file and its directory and nobody else can write to them.
- `SENSOR_ALLOW_PRIVATE_TARGETS=1` works as before; `0` refuses private targets even when the file exists. An edge never scans private networks, whatever the file says.
