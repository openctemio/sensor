### Added: the `-outbox` image, an HTTPS outbox for an edge host without a bucket

- `openctem-outbox` is a separate program in its own image (distroless, no shell, the only program in the image, user 999). It serves an edge sensor's sealed outbox folder read-only to the relay sensor whose key is pinned (`--client-pin`), accepts sealed scope documents into an inbox folder, and holds no key of the link. It binds the WireGuard address (`10.77.0.1:8443`) by default; an all-interfaces or public address needs `--public` and at least one `--allow-from` range and prints a warning that it opens the port. It refuses to start with a TLS key readable by others, the same (or nested) folder for outbox and inbox, or a file named like a key in either folder. `openctem-outbox init` creates the TLS key and prints the certificate the relay pins.
- The image is built, smoke-tested and cosign-signed with the other variants (`<version>-outbox`).
- Docs: docs/REFERENCE.md
- An IPv4-mapped listen address (`[::ffff:0.0.0.0]`, `[::ffff:8.8.8.8]`) is judged as the IPv4 address it wraps, so it needs `--public` and `--allow-from` like the plain form.
- Follow-up: a tailored seccomp profile for this image, published like the sensor image's. Until then the image runs with `--cap-drop ALL`, a read-only root, no shell and a single program, under the container runtime's default profile.
