### Changed: edge mode refuses active checks without the tool sandbox and its network confinement

- With `SENSOR_SANDBOX=off`, `SENSOR_SANDBOX_NETWORK=off`, or a confinement the host cannot enforce, `edge run` runs passive discovery only and logs why. The gate resolves a name once and a tool resolves it again, so only the network confinement keeps a rebound name (the edge's own WireGuard address, cloud metadata) out of reach.
- The loop says apart "waiting for the first scope document", "the scope is idle" and "the scope has expired".
- `edge pair --code` warns that the code shows in the process list; the docs use `SENSOR_EDGE_PAIR_CODE` through `--env-file /dev/stdin` and a pinned image, and explain why `--allow-from` can fail closed when the outbox port is published with `-p`.
