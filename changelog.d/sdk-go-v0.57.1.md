### Behaviour change: job slots follow what the tools really use

- After 5 measured jobs of a tool, its measured CPU time and peak memory size the job slots instead of the built-in estimates. A small host may run more jobs at once, up to the configured limit. Set `SENSOR_MAX_JOBS` to keep fewer.
- A job killed for lack of memory raises that tool's memory figure.

### Security

- A tool reads only the content packs of its own task. Where the tool sandbox does not limit which files a tool reads (`SENSOR_SANDBOX=off`, no Landlock, not Linux), the sensor says so once at start and works as before.

### Changed: content updates are lighter on the platform

- A content pack that changed much is downloaded in one request instead of one request for each file.
- When the platform answers a content request with `429`, the sensor waits as `Retry-After` says, within fixed bounds, and asks again instead of giving up the update.
