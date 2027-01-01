### Security: upgrading a kit never starts a sensor without its local policy

- `sensors.sh upgrade --self-update` (and a yes to the update question) now
  stops without starting any sensor when a sensor's policy file narrows scope
  and its `sensor.env` does not name it. Add the line the message names, then
  start the sensors. This applies once the kit's `sensors.sh` has this change:
  with an older kit, run `self-update` first and check each policy file before
  you start a sensor.

### Behaviour change: upgrade leaves stopped sensors stopped

- `sensors.sh upgrade` recreates only the sensors that are running. Start a
  stopped one with `./sensors.sh start NAME`. After `./sensors.sh down` no
  sensor runs, so `upgrade` starts none: use `./sensors.sh up`.

### Documentation

- `docs/REFERENCE.md` no longer mentions a `doctor` command, which does not
  exist.
