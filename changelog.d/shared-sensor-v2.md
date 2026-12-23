### Fixed: a shared sensor works with its default settings

- A sensor enrolled as a shared sensor of the instance uses sensor protocol v2 and no longer asks for v3, which the platform serves only to an organization's sensors. Before, it looked online but fetched no job, no lookup and no scanner content. A shared sensor of an earlier release works with `SENSOR_TRANSPORT=v2`.
- `SENSOR_TRANSPORT=grpc` or `https` on a shared sensor is an error at start.
