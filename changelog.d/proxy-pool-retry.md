### Fixed: a flaky organization proxy no longer turns into coverage gaps

- sdk-go with transient proxy retries: a connection a pool's proxy failed to set up is tried once more through the same proxy after a short pause; a pool's only proxy is retried after 3 s instead of 30 s; while every proxy is briefly out, a connection waits a few seconds instead of failing. Connections still never go direct.
- Reference: `SENSOR_SCAN_PROXY` applies only to unconfined tools (enter a corporate proxy as an organization pool for confined scans), DNS is never proxied, and the platform holds jobs only for a pool chosen for a direct-only sensor (there is no organization "proxy required" setting).
