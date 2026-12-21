### Added: a request log on the sensor

- The sensor keeps one line for each request a job sent to a target, on its own
  disk for 30 days: time, host, address, port and tool, and for plain HTTP the
  method, path and status. The sensor does not open HTTPS, so an HTTPS line has
  no path, method or status. No bodies, headers or query strings.
- On by default, at most 1 GiB, encrypted per organization in `requests/` on the
  data volume. `SENSOR_REQUEST_LOG=off` turns it off,
  `SENSOR_REQUEST_LOG_MAX_MB` sets the cap. Nothing in it leaves the sensor.
