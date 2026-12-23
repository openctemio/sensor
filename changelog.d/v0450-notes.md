### Fixed: pairing behind a proxy, and with the wrong platform

- A sensor with `SENSOR_CA_SHA256` finds the platform's private certificate authority through `SENSOR_CONTROL_PROXY`. It used a direct connection before and stayed untrusted behind a proxy.
- A sensor that meets another platform than its command names waits before it tries again. It no longer restarts in a loop.

### Upgrade notes: v0.45.0

- Nothing to do for a paired sensor: it keeps its identity, and going back to v0.44.1 works. A shared sensor can drop `SENSOR_TRANSPORT=v2`; it keeps working with it too.
- The one-line install command is shown by platforms from v0.36.0. Pairing codes, enrollment tokens and API keys work as before; checked with platforms v0.34.0 and v0.35.1.
- `SENSOR_ALLOW_PRIVATE_TARGETS=0` now refuses private targets even when the host has `/etc/openctem/allow-private`.
