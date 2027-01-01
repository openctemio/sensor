### Added: `edge-relay add` writes the relay sensor's mailbox file

- On the host of the sensor inside your network, `openctemio-sensor edge-relay
  add` adds one mailbox (bucket, outbox or folder) to the file
  `SENSOR_EDGE_MAILBOXES` names. Bucket keys are typed at the terminal and are
  never flags; files are 0600; other entries are kept; it says whether the
  sensor must restart.

### Changed: pairing asks you to type the check

- `edge pair` and `edge run` now tell you to type the printed check in the
  console, and `docs/EDGE.md` no longer names a console page that does not
  exist.
