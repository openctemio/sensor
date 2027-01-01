### Fixed: an outside sensor works behind a proxy on a host without public DNS

- A relay or outside sensor whose only way out is a proxy, and which cannot resolve public names, was refused before the proxy. The mailbox host named in the host's own file now goes to the proxy, which resolves it. Every other unresolvable or blocked address is still refused.

### Fixed: an edge relay sensor is chosen by the platform

- An edge relay now reports the `edge_sync` tool, which the platform looks for. A local policy whose `tools.allow` leaves it out still hides it.
