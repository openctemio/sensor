# Changelog

All notable changes to the OpenCTEM agent are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The release pipeline builds from a `v*` tag: `.github/workflows/release.yml`
runs GoReleaser to produce archives for linux (amd64, arm64), darwin
(amd64, arm64) and windows (amd64) with checksums, and `docker-publish.yml` builds the multi-arch
image. Both are gated on the tag — nothing is published without one.

Unreleased changes are kept one file per change in
[`changelog.d/`](changelog.d/README.md) and folded in here by the release
(Release Prepare).

## [Unreleased]

## [v0.47.1] — 2027-01-01

### Fixed: an outside sensor works behind a proxy on a host without public DNS

- A relay or outside sensor whose only way out is a proxy, and which cannot resolve public names, was refused before the proxy. The mailbox host named in the host's own file now goes to the proxy, which resolves it. Every other unresolvable or blocked address is still refused.

### Fixed: an edge relay sensor is chosen by the platform

- An edge relay now reports the `edge_sync` tool, which the platform looks for. A local policy whose `tools.allow` leaves it out still hides it.

## [v0.47.0] — 2027-01-01

### Security

- A tool reads only the content packs of its own task. Where the tool sandbox does not limit which files a tool reads (`SENSOR_SANDBOX=off`, no Landlock, not Linux), the sensor says so once at start and works as before.

### Security: upgrading a kit never starts a sensor without its local policy

- `sensors.sh upgrade --self-update` (and a yes to the update question) now
  stops without starting any sensor when a sensor's policy file narrows scope
  and its `sensor.env` does not name it. Add the line the message names, then
  start the sensors. This applies once the kit's `sensors.sh` has this change:
  with an older kit, run `self-update` first and check each policy file before
  you start a sensor.

### Security: web templates contact only the target

- A web scan template that takes a value from a page no longer sends it to a
  host other than the target. Such templates are excluded from every scan and
  re-verification, and no setting brings them back. This also applies to
  updated, local and custom template sets, which are checked when they run.
- Behaviour change: the excluded templates report nothing, including the key
  checks among them and some checks that append a value from the page to the
  target's address. Such a check still runs where the value can only be a
  path. Organization templates that send page values to another
  host no longer run.
- A template file that cannot be read with certainty is excluded too. A scan
  stops if such a file's path cannot be passed to the scanner; rename it.
- The first run after the template set changes reads its templates: a few
  seconds of CPU and about 300 MB of memory.

### Behaviour change: the install script asks whether this host may scan private networks

- The script of `openctemio-sensor install ... | sh` asks one question on the
  host's terminal, and Enter means yes: the sensor may then scan private
  networks (`/etc/openctem/allow-private`). Answer `n` to keep them off.
- Without a terminal (a pipeline, a configuration tool) nothing is asked and
  private networks stay off, as before. No flag, variable or join value
  answers the question.

### Behaviour change: job slots follow what the tools really use

- After 5 measured jobs of a tool, its measured CPU time and peak memory size the job slots instead of the built-in estimates. A small host may run more jobs at once, up to the configured limit. Set `SENSOR_MAX_JOBS` to keep fewer.
- A job killed for lack of memory raises that tool's memory figure.

### Behaviour change: upgrade leaves stopped sensors stopped

- `sensors.sh upgrade` recreates only the sensors that are running. Start a
  stopped one with `./sensors.sh start NAME`. After `./sensors.sh down` no
  sensor runs, so `upgrade` starts none: use `./sensors.sh up`.

### Added: `edge-relay add` writes the relay sensor's mailbox file

- On the host of the sensor inside your network, `openctemio-sensor edge-relay
  add` adds one mailbox (bucket, outbox or folder) to the file
  `SENSOR_EDGE_MAILBOXES` names. Bucket keys are typed at the terminal and are
  never flags; files are 0600; other entries are kept; it says whether the
  sensor must restart.

### Added: checks for access keys served in a page

- Web scans of the sensor's own template set report GitHub, GitLab, Mapbox,
  npm, RubyGems, Slack, SonarQube, Square, StackHawk, Telegram, Zenscrape and
  Zenserp keys served in a page. The checks read the page only, and the value
  is masked in the result.

### Added: target-only versions of five web checks

- Web scans of the sensor's own template set run the sensor's own versions of
  CVE-2025-29927, CVE-2025-49596, CVE-2025-54125, CVE-2026-4257 and
  mcp-inspector-detect. They ask only the target. Findings carry the same ids
  as before, and excluding one of these ids also excludes the sensor's version.
- The CVE-2025-49596 version reports the affected version of MCP Inspector; it
  runs nothing on the target.

### Added: check for JavaScript source maps served next to a script

- Web scans of the sensor's own template set report a script of the page whose
  source map is served next to it. Only scripts named by a path on the target
  are asked for; a script on another host is not requested.

### Added: a run says which templates it withheld

- A scan logs once how many templates it withheld because they send page
  values away from the target, with their ids.

### Changed: image provenance and SBOM are signed attestations

- The images no longer carry buildx attestations inside the index, so
  `docker buildx imagetools inspect` shows none. Verify provenance with
  `gh attestation verify` and the SBOM of a platform image with
  `cosign verify-attestation --type spdxjson`.

### Changed: pairing asks you to type the check

- `edge pair` and `edge run` now tell you to type the printed check in the
  console, and `docs/EDGE.md` no longer names a console page that does not
  exist.

### Changed: content updates are lighter on the platform

- A content pack that changed much is downloaded in one request instead of one request for each file.
- When the platform answers a content request with `429`, the sensor waits as `Retry-After` says, within fixed bounds, and asks again instead of giving up the update.

### Documentation

- `docs/REFERENCE.md` no longer mentions a `doctor` command, which does not
  exist.

## [v0.46.0] — 2026-12-30

### Added: a health check

- `openctemio-sensor health` prints how the sensor on this host is doing and exits 1 when the platform refuses it, has not been reached for more than 5 minutes with no job running, the sensor stopped reporting, or there is no report. It reads a local file, contacts nothing and opens no port.
- The images `default`, `full`, `browser`, `passive` and `relay` use it as their Docker health check. A container whose key was revoked, or that cannot reach the platform, now shows `unhealthy`; nothing is restarted. A tool of yours that restarts unhealthy containers, such as Docker Swarm, would restart it: a restart does not help there, so use `health --live` for such a tool and for Kubernetes liveness probes. `--no-healthcheck` turns it off.
- A refused key is logged when it starts, once a day while it lasts and when it ends, not on every check.

### Changed: CTIS 2.0.6 and nerva 1.94.7

- CTIS 2.0.6 and praetorian-inc/nerva 1.94.7. The linked nerva plugins were audited again: service detection sends nothing new.

### Changed: the `latest` image tags move last and together

- They move after every variant of a release is published and signed. Before, each variant moved its own, so a release that stopped half way left some on the new version and some on the old one.
- `latest` follows the release GitHub marks as latest: a prerelease and a re-run of an older release no longer move it.
- The release jobs download cosign a second time when the first try fails.

### Changed: Semgrep 1.190.0, locked as one set

- The images carry Semgrep 1.190.0 and its whole dependency set is locked again with `scripts/lock-semgrep.sh`.
- `wcmatch` is at 13.0, newer than Semgrep asks for (`~=8.3`), because 8.x has published denial-of-service advisories (`docker/semgrep-overrides.txt`). The image build runs `pip check` and accepts only this one mismatch. Semgrep selects the same files with 13.0 as with 8.5.2.

### Fixed: a nuclei check without a result is no longer listed as run

- With tools confined to the task's network, nuclei sends only web (HTTP) checks. Checks of other ports and protocols (FTP, SSH, databases, TLS, DNS, JavaScript) never left the sensor, though the job listed them as run. The job now says that they could not be sent, so the platform (a version that reads the list) keeps what was found there before.
- The job's result also lists, by host, the web checks of which not every request was answered. A group of templates that nuclei joined is not listed as a check.
- Re-checking one finding on a confined sensor sends the check through the task's relay also when the job has no web scope. A check that cannot be sent is reported as such, never as fixed.
- A re-check that made no request, or that only the task's relay answered, has no result: it says so, and is not listed as run.
- An error page of the task's own relay (a refused path or destination, a port nothing answers on) no longer counts as the host's answer. Two kinds of web check never reach an `http://` target through the relay and are listed too: a template with a `Host` header of its own, and a request with a space in its address. A host with more unanswered checks than the list holds is a coverage gap (`checks_unanswered`).
- When the id of a check without a result cannot be read from its template, the list counts as not complete: any check of the job may be the one.

### Fixed: raw HTTP checks are sent from a confined sensor

- Some checks that use raw HTTP did not send their requests through a confined sensor; they do now. A scan can send more checks than before; the requests per second and in flight to a host do not change. Scan again after the update to run them.
- A scan no longer gives up on a healthy host because of the sensor's own limits (sdk-go 0.57.0).

### Fixed: an edge in a read-only container starts without extra settings

- The recon tools do not start when they cannot write a settings directory, so an edge with a read-only root file system restarted forever unless `XDG_CONFIG_HOME` and `XDG_CACHE_HOME` pointed at a writable place. The edge now gives them a private directory under `/tmp` when the setting is missing and the home directory cannot be written. What you set yourself stays.

### Fixed: a nuclei job over several hosts names every host it did not cover

- A nuclei job over several hosts runs in parts. The hosts it could not cover in an earlier part were lost when a later part had some too; the run log now names those of every part.

### Fixed: the one-line install command works on Docker 29

- The command stopped with "Docker no longer has the image this command came from" on a host with Docker 29 and the classic image store (`overlay2`), which does not list an image without a tag. It now finds its image on Docker 28 and 29, with the classic and the containerd image store.
- The image test and the release run the command on a Docker daemon of each kind.
- An address that starts with `http://` gets one sentence: use the https address.

### Fixed: a sensor finishes pairing when the platform's answer is lost

- When the answer to a pairing step does not arrive, the sensor repeats that step, also after a restart. Before, a single-use enrollment token could be used up without a sensor to show for it.
- Repeating the first step needs platform v0.36.2 or later. An older platform refuses the used token, as before; create a new one there.

## [v0.45.0] — 2026-12-23

### Upgrade notes: v0.45.0

- No released platform asks for DNS posture lookups yet. The sensor offers them, the platform ignores the offer, and everything else works.
- Nothing to do for a paired sensor: it keeps its identity, and going back to v0.44.1 works. A shared sensor can drop `SENSOR_TRANSPORT=v2`; it keeps working with it too.
- The one-line install command is shown by platforms from v0.36.0. Pairing codes, enrollment tokens and API keys work as before; checked with platforms v0.34.0 and v0.35.1.
- `SENSOR_ALLOW_PRIVATE_TARGETS=0` now refuses private targets even when the host has `/etc/openctem/allow-private`.

### Added: DNS posture lookups for the platform (check.dns_posture@1)

- A shared (platform) sensor with a pinned job-signing key now answers the platform's DNS posture lookups, in every profile but relay: for one organization's registered domain and names under it, where they point, whether delegations answer, and the mail, DNSSEC, CAA and DKIM records. The answers are raw; the platform judges them.
- New settings `SENSOR_DNS_POSTURE` (`auto`, `0`, `1`) and `SENSOR_DNS_RESOLVER` (default: the host's resolvers). A host without a readable resolver starts as before, with the lookups off and one line that says why.
- The sensor needs port 53 (UDP and TCP) to its resolver, and to public name servers for a delegation that fails. A name server with a private or reserved address is never asked.
- The config report has a check of that resolver: whether it answers and validates DNSSEC.

### Added: install the sensor with one command

- `docker run --rm <image> install <platform URL> --join <value> | sh` installs the sensor on a Docker host. It first checks from a container that the host reaches the platform, that the certificate and the clock are right and that the join value is whole; if not, it says what to do and changes nothing. The script then starts one hardened container and shows the code and fingerprint until an administrator approves the sensor.
- The script runs on the host with the Docker rights of the person who runs it. Without `| sh` it is only printed. It uses no sudo and no Docker socket. It never touches a sensor or volume that is already there, and removes what it made when the install fails.
- `--proxy`, `--name` and `--image` are optional. Podman and rootless Docker are not supported by this command; use the separate steps.

### Added: the join value

- `SENSOR_JOIN`, `pair -join` and `sensors.sh add --join` take the join value of the console's install command: the organization the sensor is for, and the platform's fingerprints it checks before it trusts anything.

### Added: allow private networks with a file on the host

- `sudo touch /etc/openctem/allow-private` on the sensor's host lets the sensor scan private networks, and removing the file refuses them again, without a restart. It works where the sensor sees the host's `/etc/openctem`: the install command and the `docker run` commands that mount it. It counts only when root owns the file and its directory and nobody else can write to them.
- `SENSOR_ALLOW_PRIVATE_TARGETS=1` works as before; `0` refuses private targets even when the file exists. An edge never scans private networks, whatever the file says.

### Fixed: a shared sensor works with its default settings

- A sensor enrolled as a shared sensor of the instance uses sensor protocol v2 and no longer asks for v3, which the platform serves only to an organization's sensors. Before, it looked online but fetched no job, no lookup and no scanner content. A shared sensor of an earlier release works with `SENSOR_TRANSPORT=v2`.
- `SENSOR_TRANSPORT=grpc` or `https` on a shared sensor is an error at start.

### Fixed: pairing behind a proxy, and with the wrong platform

- A sensor with `SENSOR_CA_SHA256` finds the platform's private certificate authority through `SENSOR_CONTROL_PROXY`. It used a direct connection before and stayed untrusted behind a proxy.
- A sensor that meets another platform than its command names waits before it tries again. It no longer restarts in a loop.

## [v0.44.1] — 2026-12-22

### Security: scanners no longer use configuration files of the scanned repository

- trivy and betterleaks no longer read configuration, ignore or secret-rule files of the scanned directory (`trivy.yaml`, `.trivyignore`, `trivy-secret.yaml`, `.betterleaks.toml`, `.gitleaks.toml`, `.gitleaksignore`, `.betterleaksignore`). trivy, betterleaks and CodeQL now start in an empty private directory, not in the scanned one.
- A scan of the git history also reads files that `.gitattributes` marks as binary or without a diff, and what a merge commit itself adds. Each betterleaks scan first checks itself with a made-up secret and fails when an ignore file could hide it.
- The git configuration of a scanned directory no longer names programs that git starts during a betterleaks, semgrep or opengrep scan.
- The registry login of trivy is used only for the registry of the scanned image and the registries named in `TRIVY_DB_REPOSITORY`, `TRIVY_JAVA_DB_REPOSITORY` and `TRIVY_CHECKS_BUNDLE_REPOSITORY`. A scan of files no longer uses the Maven, git and Terraform logins in the home directory of the sensor's user.
- The ready-made command lines for slither, checkov, bandit, gosec and snyk are gone. These tools take their configuration from the scanned directory, and checkov runs the Python checks it names.
- When the scanned directory contains such a file, the sensor's log and the report (`metadata.properties.unused_config`) name it. To suppress a result, use a suppression rule or a decision on the finding in OpenCTEM, or import a VEX document for a vulnerability.

### Upgrade notes: settings that no longer reach a scanner

- `TRIVY_SERVER`, `TRIVY_TOKEN`, `TRIVY_CONFIG` and `TRIVY_OUTPUT` have no effect. The sensor's log names every `TRIVY_*` variable that trivy does not get.
- Of several comma-separated logins in `TRIVY_USERNAME` and `TRIVY_PASSWORD` only the first is used. Use a docker login for each registry instead.
- Projects with parents in a private Maven repository need a `settings.xml` named in `SENSOR_MAVEN_SETTINGS`. Private Terraform modules that need a git login are not downloaded.
- CodeQL with the database creation turned off needs the database path. It no longer takes `.codeql-db` from the scanned directory.
- A relative configuration file, cache directory or ignore policy of a scanner is resolved from the sensor's working directory, not from the scanned directory. Use absolute paths.
- To run slither, checkov, bandit, gosec or snyk on repositories you trust, configure the scanner with `binary` and `args`.
- semgrep and opengrep scans refuse a baseline commit in the extra arguments.

### Fixed: trivy configuration scans, and scanner errors

- `trivy-config` scans passed flags that `trivy config` does not know, so they failed. They work again.
- A trivy or betterleaks run that ends with exit code 1 is a failed scan. Before, a scan that could not get its vulnerability database could end as "nothing found".
- A secret scan that finds nothing ends as a clean scan. Before, it failed with "no parser recognizes the output".

## [v0.44.0] — 2026-12-22

### Added: a request log on the sensor

- The sensor keeps one line for each request a job sent to a target, on its own
  disk for 30 days: time, host, address, port and tool, and for plain HTTP the
  method, path and status. The sensor does not open HTTPS, so an HTTPS line has
  no path, method or status. No bodies, headers or query strings.
- On by default, at most 1 GiB, encrypted per organization in `requests/` on the
  data volume. `SENSOR_REQUEST_LOG=off` turns it off,
  `SENSOR_REQUEST_LOG_MAX_MB` sets the cap. Nothing in it leaves the sensor.

### Added: results say what each job sent

- A result carries `run_log`: per host the number of requests and connections,
  the first and last time and the answers by status class, and the ids of the
  checks that ran (every nuclei template that sent a request, also when nothing
  matched, and the httpx probes; the nuclei list on Linux only). The platform uses it to answer "was this
  traffic yours?". No URL, header, body or credential is in it. Older platforms
  ignore it; nothing to configure.

## [v0.43.2] — 2026-12-20

### Upgrade notes: pinned job-signing key with `SENSOR_REQUIRE_SIGNED_JOBS=false`

- sdk-go v0.53.0: a sensor that sets a job-signing key or root (`SENSOR_JOB_SIGNING_KEYS`, `SENSOR_JOB_SIGNING_ROOT` or their `_FILE` forms) together with `SENSOR_REQUIRE_SIGNED_JOBS=false` now refuses to start. Remove the `false`. `SENSOR_DANGEROUS_ALLOW_UNSIGNED_JOBS=1` remains a development-only escape.

### Behaviour change: a configured job-signing pin requires signed jobs

- A job-signing key or root set in the configuration now makes signed jobs required, like a pin taken at pairing. A sensor that verifies signed jobs runs custom templates only through a verified signed job.

## [v0.43.1] — 2026-12-18

### Fixed: a flaky organization proxy no longer turns into coverage gaps

- sdk-go with transient proxy retries: a connection a pool's proxy failed to set up is tried once more through the same proxy after a short pause; a pool's only proxy is retried after 3 s instead of 30 s; while every proxy is briefly out, a connection waits a few seconds instead of failing. Connections still never go direct.
- Reference: `SENSOR_SCAN_PROXY` applies only to unconfined tools (enter a corporate proxy as an organization pool for confined scans), DNS is never proxied, and the platform holds jobs only for a pool chosen for a direct-only sensor (there is no organization "proxy required" setting).

## [v0.43.0] — 2026-12-05

### Added: the setup checks this sensor reports are listed in a contract file

- `testdata/check-registry.json` lists every setup check id and code the sensor reports besides the SDK's (for example `lookup.asn_dataset`). The platform copies it and a contract test there fails until its catalog explains each one, so a check no longer shows "the platform does not know this check yet". A test here fails when a check id or code in the code is missing from the list.

### Added: edge mode, checks of your public attack surface from outside your network

- `openctemio-sensor edge pair|run|status` runs the sensor on a host outside your network. It checks only the public scope the platform signed (passive discovery with subfinder and dnsx; httpx, and naabu's top ports, only on names you allow active checks on, never on an excluded, internal or out-of-scope name) and hands signed, encrypted pages to a mailbox: a bucket you own, the folder of an HTTPS outbox, or a folder carried across. It never listens and sends nothing else anywhere. Results are rewritten with only public, in-scope assets; details naming an internal address or name are removed before sealing. Tools run in the tool sandbox and cannot read the edge's keys.
- Pairing is one code and one approval: the edge prints a 12-digit check to compare in the console. `SENSOR_EDGE_PAIR=deny` accepts only a code typed on the host's terminal.
- A sensor inside your network carries the sealed objects for the platform when `SENSOR_EDGE_MAILBOXES` names the mailboxes; it holds no key that opens a page. `openctemio-sensor edge relay-key` creates its outbox client key and prints the pin.
- Docs: docs/EDGE.md, docs/REFERENCE.md, README.md

### Added: the `-outbox` image, an HTTPS outbox for an edge host without a bucket

- `openctem-outbox` is a separate program in its own image (distroless, no shell, the only program in the image, user 999). It serves an edge sensor's sealed outbox folder read-only to the relay sensor whose key is pinned (`--client-pin`), accepts sealed scope documents into an inbox folder, and holds no key of the link. It binds the WireGuard address (`10.77.0.1:8443`) by default; an all-interfaces or public address needs `--public` and at least one `--allow-from` range and prints a warning that it opens the port. It refuses to start with a TLS key readable by others, the same (or nested) folder for outbox and inbox, or a file named like a key in either folder. `openctem-outbox init` creates the TLS key and prints the certificate the relay pins.
- The image is built, smoke-tested and cosign-signed with the other variants (`<version>-outbox`).
- Docs: docs/REFERENCE.md
- An IPv4-mapped listen address (`[::ffff:0.0.0.0]`, `[::ffff:8.8.8.8]`) is judged as the IPv4 address it wraps, so it needs `--public` and `--allow-from` like the plain form.
- Follow-up: a tailored seccomp profile for this image, published like the sensor image's. Until then the image runs with `--cap-drop ALL`, a read-only root, no shell and a single program, under the container runtime's default profile.

### Changed: edge mode refuses active checks without the tool sandbox and its network confinement

- With `SENSOR_SANDBOX=off`, `SENSOR_SANDBOX_NETWORK=off`, or a confinement the host cannot enforce, `edge run` runs passive discovery only and logs why. The gate resolves a name once and a tool resolves it again, so only the network confinement keeps a rebound name (the edge's own WireGuard address, cloud metadata) out of reach.
- The loop says apart "waiting for the first scope document", "the scope is idle" and "the scope has expired".
- `edge pair --code` warns that the code shows in the process list; the docs use `SENSOR_EDGE_PAIR_CODE` through `--env-file /dev/stdin` and a pinned image, and explain why `--allow-from` can fail closed when the outbox port is published with `-p`.

## [v0.42.1] — 2026-11-30

### Fixed: SAST and IaC findings show their code again

- Semgrep without a login writes "requires login" in place of the matched lines. Since the parsers moved to ctis/importer, no snippet was read back from the scanned tree, so semgrep findings reached the platform with only a path and a line. The sensor now gives every location of a semgrep, opengrep or trivy finding (the finding, its related locations, each data flow step) the flagged lines and five lines around them, read from the checkout (ctis/v2/codesnippet through an `os.Root`: no path, `..` or symbolic link leaves it; binary and minified lines give no code; credentials are masked; secret findings are never read). Code the tool gave is kept.
- Data flow steps keep their file: the engine runs on the absolute checkout path, and the step paths were dropped instead of made relative to it.

## [v0.42.0] — 2026-11-25

### Behaviour change: tools that send requests to a job's targets run under a per-host budget

- A scan job has a per-host budget, Standard by default: 20 requests per second and 8 in flight per target host, counted per host whatever the scheme, port, path or spelling of the job's targets. See "Per-host budget" in `docs/REFERENCE.md`, which says what holds it on each path and what does not.
- **The lowest limit wins**: the sensor's level, the job's signed budget, the operator's ceiling and the built-in hard ceiling. A job can only lower what a host gets; to run faster on hosts you own, set `SENSOR_PACING_LEVEL=fast` on the sensor. The job's result names the limit that set each number (`budget.won_by`).
- Under the budget: nuclei, nuclei re-verification and retests, httpx, katana, webguess, webshot and svcdetect, and every tool installed in an adapter directory whose manifest says it connects to its targets. The sensor refuses to start one of them without a budget, and so does the tool host for any tool that connects to its targets. A re-verification and a retest run under their own command's budget: a signed Gentle retest runs at Gentle. The port scan (naabu) is paced in packets per second by the budget's level; DNS, passive sources and offline code scans send nothing to the targets. The lookups (asn, rdap) and the code scans that fetch their own data (trivy, semgrep, codeql) declare network `egress-proxy` (any public host, the targets included), so they run under the scan's budget too, and a tool of that network is refused without one.
- Names that share an address (a CDN edge, shared hosting) share that address's rate and connection slots, and nothing else: a block page, a 429 or a `Retry-After` on one name slows the address and never pauses or refuses the other names there. The connections open to a host never exceed the budget's in-flight number; an idle kept-alive connection is closed when another connection needs its slot. A connection the slots refused makes its host the coverage gap `slots_full` (the sensor's own limit, never the host pushing back) instead of a silent miss; the target keeps the outcome its tool gave it, so no follow-up scans the host again at once.
- With the tool sandbox on, the task's forwarder holds each host, and each address its names are reached at, to the budget: every connection, every request on plain HTTP and every request over HTTP/1.1 on HTTPS, also on connections a tool keeps alive. Before, the forwarder's per-host ceiling was the job's whole rate (one host of an eight-host nuclei job could get 150 requests per second), httpx and katana had no per-host bound at all, and a kept-alive HTTPS connection carried any number of requests. Over HTTP/2 the forwarder counts the requests of a client that writes each one in a TLS record of its own (the scan tools do); it does not count requests a client packs into one record (a browser), nor streams in flight: there the tools' flags are the enforcement.
- The tools' flags follow the same budget. A `rate_limit`, `concurrency`, `threads` or `rate` a person set above the budget (the organization's, the sensor's or the scan's settings, or the sensor's scanner config) is lowered to it, and the result and the log say what was asked and what applies (`budget.clamped`); before, it replaced the pacing level.
- httpx over a list of one host's URLs runs at that host's budget, not at the sweep rate of 50. Its `-rl` counts targets, and a target costs its host two requests with the favicon probe on: `-rl 10 -threads 8` is 20 requests a second (measured: at `-rl 20` the host received 42 a second). Where httpx dials itself (`SENSOR_SANDBOX=off`) a JARM fingerprint costs fourteen connections more per target, and the rate is divided by sixteen (one target a second at Standard).
- With `SENSOR_SANDBOX=off` a tool gets one host's budget for the whole run, whatever its target list. Nothing reads the hosts' answers there (no back-off, no canary), and the result says `pacing_limited: no_forwarder`. The sandbox is the way to get per-host enforcement and the full rate.
- A host that answers the tool's requests with nothing but 429 or 503 five times in a row is paused and reported as a coverage gap `throttled` with counts; the run completes partial and keeps what the tool delivered.

### Behaviour change: scans run at the Standard pacing level by default

- A scan that sets no rate now works each host at the Standard pacing level (20 requests per second and 8 in flight per host) instead of the tools' own 150 per second per job. Throttled targets answered with rate-limit and block pages, which matched checks and became false findings; measured on live data, 43 % of nuclei findings were matched on a 403, 429 or 503 response.
- nuclei: `-rate-limit` is 20 per host for up to 8 hosts at once (one host: 20; never above 150), `-c 8`, `-bs` the job's hosts up to 25, `-mhe 15`, `-timeout 10`, `-retries 1`, and `-ss template-spray` when a job has several hosts. httpx: `-rl 50 -t 25` (one or two requests per host). katana: `-rl 20 -c 8`. naabu: 300 packets per second.
- A value a person set (the tenant's, the sensor's or the scan's settings, or the sensor's scanner config for nuclei, httpx and katana) still replaces the level's value; scan windows, program rules, the local policy and the operator's ceilings (`SENSOR_NUCLEI_MAX_*`) still cap it. Nothing to do on upgrade; to run faster, raise the rate in the sensor's settings.

### Added: operator ceiling, sensor level, signed budgets and a canary for HTTPS

- `SENSOR_PACING_LEVEL` (`gentle`, `standard`, `fast`): the sensor's level.
- Local policy keys `rate.max_host_rps` (1 to 200) and `rate.max_host_inflight` (1 to 50): the operator's per-host ceiling.
- The sensor reads the per-host budget of a job's signed statement and reports the capability `pacing.budget@1` when it verifies job signatures (a job-signing key or root is pinned). A sensor that verifies nothing runs every job at its own level and does not report it. A platform that sends no budget needs no change.
- With the sandbox on, a canary request (a fixed `GET /` per target origin every 10 seconds, with the sensor's own User-Agent and nothing of the job's identification, through the task's forwarder) makes 429, 503 and block pages visible on HTTPS without terminating TLS: it halves the host's rate. It never pauses a host or stops a scan by itself; a host is paused when the tool's own connections fail too. Two rate-limit answers to it in a row are reported as a coverage gap `throttled` marked `observed`, which stops nothing.
- A job's result (`metadata.target_rate`) and log carry the budget, the back-off and breaker counts and the hosts that pushed back.

### Added: nuclei matches on a throttling or block answer are held, never dropped

- A nuclei finding whose matched response was a 429 or 503, carried a Retry-After, or was an edge protection's challenge or block page, and a finding of a time-based template, now carries a CTIS verification hold (`extensions["io.openctem"].verification_hold`: reasons `throttled_response`, `edge_block_page`, `timing_based`, with the status and the edge answer and vendor). The platform keeps such a finding and holds it out of scores, SLA, notifications and tickets until it is checked. Templates that detect the edge protection itself (tags `waf`, `cdn`) are not held for its page. No response content is added; nothing is dropped.

### Added: the relay profile image (`-relay`)

- `ghcr.io/openctemio/sensor:<version>-relay` is a sensor that only relays the platform's signed feeds (feed relay,
  for a platform without outbound access). It carries no tool at all: the static sensor binary on a distroless static
  base is its only program. It reports `feed.relay@1` and nothing else (no tool, no scan capability, not the shared
  isolation profile), so the platform never places a scan on it, and it accepts no command but the health check.
- The feed relay is required in this image: a sensor that cannot relay (not a shared sensor of the instance, no pinned
  job-signing key) or with `SENSOR_FEED_RELAY=0` refuses to start; it serves no CT lookups (`SENSOR_CT_LOOKUP=1` is
  refused). Run one to three of them for redundancy (docs/PROFILES.md, "The relay profile").
- Built, smoke-tested, signed (cosign keyless), with an SBOM and a provenance attestation, like the other profiles. The
  smoke test fails the build if any executable file other than the sensor is in the image.

### Added: throttled targets are reported, not covered

- An HTTP probe or crawl target that answers 429 or 503, or sends a Retry-After, is now a coverage gap `throttled` with its counts, also in a batch run over a whole list; its outcome is rate limited and the run completes partial, so the platform no longer counts it as covered. Its records are kept. A serial run waits before the next target: twice its previous wait while targets keep pushing back (from 2 seconds), at least that target's own Retry-After, never more than 30 seconds; the target after one that answered normally starts at once, so one target that asks for minutes cannot hold up the others. The sensor logs one line per run with the totals (never a target).

### Documentation: the scan-zones RFC link points at the platform's server/ directory

- The reference link to the platform RFC used the old api/ path; it now uses server/docs/rfcs, so the docs link check passes again.

## [v0.41.1] — 2026-11-12

### Security: a job's own files are readable by that job's tool runs only

- The tool sandbox leaves the system's temporary directory readable to every task. The sensor kept a job's own files there: the rewritten copy of an organization's semgrep and opengrep rules, nuclei's signed copy of the custom templates (with any auth header in them), betterleaks' merged rule config, the target lists of nuclei, httpx, naabu and dnsx, dnsx's label and host lists, the report a semgrep, opengrep, betterleaks or CodeQL run writes, and a CodeQL database. On a shared sensor, a task of another organization launched while the job ran could read them.
- They now go into a private directory under the task root, which the sandbox hides from every task, and only the tool runs of the job that owns them are granted it. nuclei's configuration directory (it writes a resume file there) moved under the task root too.

### Security: ports.allow is checked at connect time

- The sensor's local policy now hands `ports.allow` to the egress forwarder, so a confined tool cannot connect to another port, whatever its settings or a redirect say. Before, the connect-time check was off and only admission held the ports.

### Upgrade notes

Check these before upgrading a sensor to this release (sdk-go v0.51.0):

- **Platform first.** Run a platform release that fills the `ports` of port-scan jobs from the sensor's `ports.allow` (or the job's own list) and that signs every command type when it advertises signed jobs. With `ports.allow` set, a port scan that names no ports is refused (rule `ports.allow`).
- **Sensors that bound their own key** (started with `SENSOR_API_KEY`, `SENSOR_KEY_BIND=auto`, the default) pin the platform's job signer at their first start over https, log "Job signer pinned on first use", and from then on REQUIRE signed jobs: an unsigned command is refused with `job_signature`. If your platform does not sign every command type, set `SENSOR_REQUIRE_SIGNED_JOBS=false` before upgrading, or upgrade the platform first.
- **Plain-http platform URLs are not pinned.** With an `http://` `SENSOR_API_URL` nothing is pinned and every start warns; signed jobs stay off and jobs that require secrets (proxy pool credentials, authenticated scans) are refused with `secrets_unverified`. Use an https URL, or set `SENSOR_JOB_SIGNING_ROOT`.
- **Redirects are refused** by every platform and relay client, including protocol v3 over gRPC and HTTPS: set `SENSOR_API_URL` to its final address.
- **Recovery** if the platform later moves to a signer the pin does not cover (jobs refused with `job_signature`): set `SENSOR_JOB_SIGNING_ROOT` to the job-signing root shown in the console, or remove `job_signing_keys` (or `job_signing_root`) from `identity.json` in the state directory and restart over https.

### Behaviour change: a job that requires secrets is refused when its signature was not verified

- A job whose secret list requires a secret (a proxy pool's credentials, an authenticated scan) is refused before it starts on a sensor that did not verify its signature, with rule `secrets_unverified` and the fix in the detail. Before, a proxy pool job failed later with "the job's signed secret list names none for it", which blamed the platform's list instead of the unverified job.

### Behaviour change: ports.allow is strict

- With `ports.allow` set, these are refused (rule `ports.allow`): a port scan that names no ports, a tool's top-N setting unless the job names a port list, a port list outside the allow-list in any settings layer or under any recognised port setting name, a port written with a sign or a leading zero, and a URL of a scheme with no known default port and no explicit port. See `docs/LOCAL_POLICY.md`.

### Changed: sdk-go v0.51.0

- The disk high watermark needs free space below both 15 % of the volume and 16 GiB (with the default budgets), so a sensor on a large volume no longer stops claiming with plenty of disk free.
- Certificate Transparency lookups are decoded one record at a time and refused `too_large` at the cap; a source cools down for at most 15 minutes after a 429.
- New setting `SENSOR_COMMAND_TYPES`: the only command types a sensor accepts.
- A command whose payload is over the 10 MiB poll limit is failed by its id instead of stopping all intake; a report that cannot be split below the platform's request limit is kept as a dead letter instead of retried in a loop.
- Late results of a run the platform took back carry the command and lease epoch they were made for.

### Fixed

- The reach probe and target guard tests no longer depend on the free space of the machine they run on.

### Fixed: a release is never published without its images

- A GitHub release became "Latest" as soon as GoReleaser finished, while the images were still being built in a parallel workflow. When an image build failed, the release named a version whose image did not exist (one release had no image at all; another missed the plain and `-standard` tags for about a day), and install commands and chart defaults that follow the latest release pointed at it.
- GoReleaser now creates the release as a draft. The last job of Docker Publish publishes it, and makes a plain `vX.Y.Z` "Latest", only after it checks every image variant: each version tag (and the plain and `-standard` tags of the default image) resolves, carries amd64 and arm64, names one digest, and verifies with cosign against the publishing workflow at the tag. Otherwise the release stays a draft. A re-run on a release that is already published never moves "Latest" back.

## [v0.41.0] — 2026-11-12

### Security: Go 1.27.4 toolchain

- CI, release workflows and container base images (by digest) use Go 1.27.4, which fixes GO-2026-6859 (net/http in the standard library).

### Security: required identification is never run in process

- A job whose `http_policy` requires identification, or carries a query parameter or a User-Agent rotation list, is handed to the tool host (which enforces it) and refused for a tool run in this process, even when it carries no value. A job that requires identification and cannot be identified is refused with the reason; no request is sent.
- The sensor advertises `http.identity.required@1` with `http.identity@1` when its tools run out of process, so the platform gives it jobs that require identification.

### Added: host-local mirrors for the lookup data sources

- `SENSOR_ASN_DATASET_URL` and `SENSOR_RDAP_BOOTSTRAP_URL` (https) point the lookups at a mirror on an air-gapped network; `SENSOR_ASN_RDAP_FALLBACK=off` turns the registry fallback off. They are set on the sensor host only; the platform cannot set them.
- The config report carries a `lookup.asn_dataset` check with the dataset's age, last refresh result and source.

### Added: Certificate Transparency lookups for the platform (lookup.ct@1)

- A shared (platform) sensor with a pinned job-signing key now answers the platform's CT lookups and reports `lookup.ct@1`, in every profile (passive, standard, full, browser): for one organization's root domain per signed lookup job, the certificates crt.sh (then Cert Spotter) list, with per-source pacing, Retry-After, a body cap and a 20-hour per-organization answer cache. A source failure is reported as source status, never a failed job. The platform makes no CT request itself and turns CT monitoring on only when such a sensor is connected.
- New settings: `SENSOR_CT_LOOKUP` (`auto`, `0`, `1`), `SENSOR_CT_CRTSH_URL`, `SENSOR_CT_CERTSPOTTER_URL` (https, or `off`), `SENSOR_CT_CERTSPOTTER_KEY` / `SENSOR_CT_CERTSPOTTER_KEY_FILE`.
- An organization's sensor never serves them.

### Added: User-Agent rotation

- The local policy accepts `http.user_agents` (up to 200, exclusive with `http.user_agent`); each target host of a run gets one value, the same for every request of the run (sdk-go tool host). Requires sdk-go with openctemio/sdk-go#483.

### Fixed: the asn lookup no longer fails when its routing dataset source is down

- A failed refresh of the routing dataset never fails a task while any valid cached copy exists, whatever its age; the task warns with the copy's age and source. Refreshes use a conditional request (`ETag`, `Last-Modified`), and a download is kept only if it is a complete gzip file with at least 100,000 valid rows.
- With no cached copy (first run) the download is retried with back-off for about 90 seconds, then each address is looked up through RDAP at the regional registry (found through the IANA bootstrap). If that fails too the task ends with a retryable `source_unavailable` error naming the sources and statuses, instead of a tool error.
- The IANA bootstrap file of the `rdap` lookup also keeps and uses a stale cached copy at any age.

### Fixed: a tool run that failed as a whole is no longer reported as "targets unreachable"

- When naabu (or another recon tool that reaches its targets) exited with an error before it reported anything, its last error line was read as every target's reach outcome. A host discovery over address ranges then failed every chunk with TARGET_UNREACHABLE ("no route, a filter refused it, ... or the names did not resolve") although no address was probed.
- Such a run now records no reach outcome. The task fails with the cause on the sensor's side: the host refused the tool's network calls (operation not permitted: a local firewall, the container's seccomp profile or the sandbox), the sensor's DNS resolver failed (only for a list with names), the sensor has no route, or the tool had no address it could scan. Sensor network and DNS failures are reported as `infra.sensor_network` / `infra.dns_resolver`, so the platform retries them later or on another sensor instead of closing the step as unreachable.

## [v0.40.0] — 2026-11-06

### Compatibility: read before upgrading

- **New pairings need a platform that signs its pairing answers** (the
  OpenCTEM platform release after v0.20.x that includes signed pairing
  grants). Against an older platform, `pair` and auto-pairing stop with
  `pairing_answer_unsigned` and save nothing. Sensors that are already paired
  keep working with older platforms; stay on v0.39.0 for new pairings until
  the platform is upgraded.
- The example `docker-compose.example.yml` and `deploy/multi/compose.yaml`
  now set `SENSOR_SANDBOX=required`: on a host that cannot run the sandbox
  (for example `kernel.unprivileged_userns_clone=0`) the sensor refuses to
  start. See the host requirements guide
  (https://docs.openctem.io/sensors/host-requirements/) before upgrading such
  a host.
- Everything else (lease epoch on results, the `allow_private` report, the
  isolation probe, the control-channel DNS cache) is additive and ignored by
  older platforms.

### Security: pairing saves only what the platform signed

- sdk-go with signed pairing answers: the identity, content keys, job signer
  and (with a private-CA platform) TLS roots a new pairing pins come only
  from a grant the platform signs with the pairing key whose fingerprint the
  administrator compares, bound to this sensor's key and request. Someone in
  the middle of the first pairing can no longer swap them.
- A missing, altered or replayed grant stops `pair` and auto-pairing with an
  error naming the step and `pairing_answer_unsigned`; nothing is saved.

### Security: sensors.sh runs the image digest it verified; the examples require the sandbox

- Every `deploy/multi/sensors.sh` command that starts or pulls an image
  (`add`, `pair`, `repair`, `up`, `start`, `upgrade`, `set-ca`, `set-policy`,
  `set-header`, `unset-header`) resolves the release tag to a digest, runs
  `cosign verify` on that digest (identity `docker-publish.yml@refs/tags/<tag>`,
  GitHub Actions issuer) and records it in `.env` (`SENSOR_IMAGE_DIGEST`).
  `compose.yaml` runs `image:tag@sha256:digest`. Before, only `upgrade`
  verified, and then pulled the tag again. A failed verification stops the
  command and changes nothing. The cosign helper image is pinned by digest.
- New flags: `--dry-run` (verify and print, start nothing) and `--skip-verify`
  (air-gapped mirrors with their own trust; loud, recorded in
  `sensors-audit.log`). Verifications and failures are logged there too.
- `deploy/multi/compose.yaml` and `docker-compose.example.yml` set
  `SENSOR_SANDBOX=required` besides `SENSOR_SANDBOX_NETWORK=required`.
- Upgrade note: a kit from before this change has a `compose.yaml` that cannot
  run a pinned image; run `./sensors.sh upgrade --self-update vX.Y.Z`. A
  per-sensor `image:` override in `compose.yaml` must be pinned by digest.

### Security: the seccomp profile allows chroot

- `docker/seccomp/sensor.json` (printed by `openctemio-sensor seccomp-profile`) also allows `chroot`, which Chromium's
  sandbox uses inside a user namespace it owns. The kernel still refuses `chroot` to any process without
  `CAP_SYS_CHROOT` in its own namespace. Write the profile again from the new image when you upgrade.

### Behaviour change: pairing needs a platform that signs its answers

- A platform from before signed pairing answers is refused with "upgrade the
  platform". Already paired sensors are unaffected.

### Added: the sensor proves its isolation backends at start-up

- At start-up the sensor runs a confined task on each isolation backend it has and reports the outcome as the config check `runtime.isolation` (the process sandbox today). It advertises `isolation.strong@1` only when a strong backend passed its probe; no setting can add it. No strong backend ships yet, so no sensor advertises it, and jobs of a tool that needs strong isolation (none yet) wait for another sensor.

### Added: web screenshots in the browser image (webshot)

- New tool `webshot` (capability `capture.screenshot@1`, T1) in the new image `ghcr.io/openctemio/sensor:<version>-browser`:
  headless Chromium loads each web origin of the job and the sensor reports the picture with status, title, server and
  final URL as the origin's `web_evidence` (api RFC-081). The default image is unchanged and carries no browser.
- The browser runs only in the full task sandbox (the image sets `SENSOR_SANDBOX=required` and
  `SENSOR_SANDBOX_NETWORK=required`) with Chromium's own sandbox on: GET and HEAD only, the job's targets and web scope
  only, a request budget per page, no WebSocket/WebRTC, no web workers (dedicated, shared or service), no downloads;
  page time, pixel and size caps; the image is re-encoded before it leaves the task. Settings: `page_timeout`,
  `full_page`, `max_requests` (scan), `max_image_kb` (sensor). See docs/PROFILES.md.

### Changed: sdk-go v0.48.0

- Sensor on sdk-go v0.48.0 (and contract v1.5.1): the signed pairing grant,
  a stored report that states the lease epoch it was made under, the control
  channel's last-known-good platform address (`SENSOR_CONTROL_DNS_MAX_STALE`,
  default `24h`, `0` turns it off), `allow_private` on every local policy
  report, the isolation level in tool manifests and proven isolation backends.
- A sensor whose `SENSOR_SANDBOX=auto` cannot enforce the tool sandbox now
  refuses tools that contact their targets (`unconfined_sandbox`) instead of
  running them with a warning. Passive lookups still run;
  `SENSOR_SANDBOX=off` stays the explicit acknowledgement.

### Documentation: reaching the platform when DNS fails

- `docs/REFERENCE.md` explains the last-known-good platform address (`SENSOR_CONTROL_DNS_MAX_STALE`, default `24h`, from sdk-go), pinning the platform host (`extra_hosts`, `--add-host`, `hostAliases`, `/etc/hosts`), the setup checks `runtime.control_dns` and `network.core_addresses`, and why DNS servers, gateways, firewalls, the platform host and the sensor host stay out of intrusive scans. `docker-compose.example.yml` has a commented `extra_hosts` pin.

## [v0.39.0] — 2026-11-05

### Security: nuclei never uses the public interaction servers for out-of-band callbacks

- A scan whose job asked for callbacks (`allow_interactsh`) and that ran on a sensor without its own server used nuclei's public `oast.*` servers, which saw every target name and request that called back. Callbacks now run only with the server this sensor's operator configures (`SENSOR_OOB_SERVER`); without one the scan runs with `-ni`. The scanner-level "default servers" switch is removed.
- On a sensor that confines its tools, nuclei runs with `-iserver http://<server> -pi`: the task's forwarder carries only the interaction API to that server over verified TLS and adds the token (`SENSOR_OOB_TOKEN`) itself. The token is no longer a nuclei credential and never appears in nuclei's arguments, environment or task configuration. A sensor that does not confine its tools reaches a server without a token directly over https, and runs without callbacks when the server needs a token.
- The image's nuclei is built with interactsh v1.4.1, whose correlation ids no longer carry a hash of the sensor's host name.

### Security: on a host without the tool sandbox, tools that contact their targets are refused unless the operator turns it off

- The tool sandbox is Linux only. With `SENSOR_SANDBOX=auto` (the default) on macOS or Windows every tool ran as a plain process with only a start-up warning. Tools of tier T1 and above (nuclei, httpx, katana, naabu, retests and validations) are now refused there with the reason `unconfined_sandbox`; passive lookups (rdap, asn, subfinder, dnsx) and code scanners still run (sdk-go).
- `SENSOR_SANDBOX=off` is the explicit acknowledgement that every tool runs unconfined. The state is in the config report (`runtime.sandbox_unconfined`) and the manifest posture (`sandbox.unconfined`), shown on the console's sensor page.
- `SENSOR_TOOL_RUNTIME=in-process` (which skips the tool host's checks) refuses to start on such a host unless `SENSOR_SANDBOX=off`.
- Upgrade note: a macOS or Windows sensor that runs active scans must set `SENSOR_SANDBOX=off` to keep running them.

### Upgrade notes: pair v0.39.0 with a platform that serves the sealed task-secrets route

- v0.38.0 and later fetch each task's credentials from the platform's sealed task-secrets route (`POST /api/v2/sensor/commands/{id}/secrets`). No platform release up to v0.20.2 serves it, so pair this sensor with the platform release that ships the route.
- A macOS or Windows sensor that runs active scans must set `SENSOR_SANDBOX=off`: without the tool sandbox, tools that contact their targets are refused.
- Out-of-band callbacks need `SENSOR_OOB_SERVER`: the public interaction servers are no longer used, and a scan without a configured server runs without callbacks.

### Behaviour change: callbacks that cannot be used narrow the scan instead of failing it

- A job that asks for callbacks on a sensor that cannot use them runs without them and its result carries `oob: {"state": "unavailable", "reason": ...}` (`no_server`, `local_policy`, `requires_confined_sensor`, `disabled_on_sensor`, `registration_failed`); a scan that used them carries `oob: {"state": "on"}`. A local policy's `allow_interactsh: false` no longer refuses the job, and a policy without the key follows the platform (sdk-go).
- nuclei runs that use callbacks keep late hits: `-interactions-eviction 900 -interactions-cooldown-period 60 -interactions-cache-size 50000 -interactions-poll-duration 5` (nuclei's defaults dropped callbacks that arrived more than a minute after their request). Such a run takes up to a minute longer.

### Added: interaction server settings

- `SENSOR_OOB_SERVER`, `SENSOR_OOB_TOKEN`, `SENSOR_OOB_ALLOW_PRIVATE`, `SENSOR_OOB_CA_FILE` (see REFERENCE.md, "Out-of-band callbacks"). An invalid value stops the sensor at start.

### Added: service detection (svcdetect, detect.services@1)

- A new compiled-in tool, `svcdetect`, implements `detect.services@1` on the job's open ports (`service` targets only, never a range): application protocol, product, version, CPE, a bounded banner and TLS for each service, as a `service` asset with the same value as the port.
- Credential-free by construction: the server's first bytes, a TLS handshake (ALPN), an audited list of praetorian-inc nerva plugins (Apache-2.0; FTP, SMTP(S), POP3(S), IMAP(S), Telnet, MySQL, MSSQL pre-login, MongoDB hello, Redis PING, Memcached, VNC, rsync, RDP connection request) and our own SSH, HTTP, LDAP root DSE and PostgreSQL SSL request probes. No login, bind, password or state-changing command; the plugins that send credentials or open their own sockets are not linked, their misconfiguration and deep probes are always off, and a test pins the source digest of every linked nerva file so an upgrade is audited again.
- Params: `ports`, `transports` (tcp; udp opt-in and skipped with a reason in this version, sctp never), `depth` (fast: at most 6 connections per service; thorough: at most 12), `rate` (default 10 services per second), `timeout_ms` (default 2000). At most 2 connections to one host at a time; every connection goes through the task's forwarder on a confined sandbox.
- Banners are cut to 512 bytes, made valid UTF-8 and stripped of control characters before they leave the tool, details are bounded (16 x 256 bytes) and never logged. Anonymous access is reported only when the handshake proves it.

## [v0.38.4] — 2026-11-05

### Fixed: the passive image holds no compiled-in tool above T0

- v0.38.3 put the compiled-in path discovery tool (`webguess`, T1) in the passive image, which broke its guarantee of no program that can touch a target; its image build failed the smoke test, so v0.38.3 has no images. The passive image is now built with the passive profile (`internal/imageprofile`, set by the linker): a compiled-in tool above T0 is not registered, listed or detected in that binary. Use v0.38.4 or later. The smoke test stays the proof.

## [v0.38.3] — 2026-11-05

### Security: katana never requests a logout, delete or reset link

- Every crawl gets an out-of-scope regex (`-cos`) built from the contract's destructive verbs (any case, any letter percent-encoded), and its results are filtered with contract `webpath.Destructive`. The deep crawler preset no longer fills forms.

### Added: path discovery (`webguess`, `enumerate.web_paths@1`)

- A compiled-in tool that requests the candidate paths the platform puts in the signed job (the `paths` wordlist slot: the inline list derived from the organization's inventory) and reports the ones the calibrated differ (sdk-go `pkg/webdiff`) confirms, as CTIS endpoints with status, content type, auth state and `extensions["io.openctem"].response` `{size, hash}`; never a body.
- It refuses to run unless the job's web scope allows only GET and HEAD and caps the requests per host; it filters candidates with the scope, `exclude_paths` and the destructive check (`scope_filtered`), never adds a path and never recurses. An edge-challenged origin is skipped.
- Each origin not fully covered is a coverage gap of the run (`coverage_gaps`: host = origin, reason = main reason, detail = `reason=count ...`); an edge stop or a rate limit also marks the target.

### Added: the backup file check

- `openctem-backup-file-signature`, a nuclei template compiled into the sensor, that the platform can request by id: one GET of a guessed backup, archive or dump URL, a match only for a non-HTML 200 whose first bytes are a zip, gzip or tar signature or a MySQL, MariaDB or PostgreSQL dump header. It runs from a copy the sensor signs for that run (the platform needs no template delivery), with `-disable-unsigned-templates` kept on.

### Added: the nuclei setting `template_ids`

- A scan's `template_ids` (`scanner_config.template_ids`) selects the sensor's own compiled-in checks: only their ids are accepted (any other id fails the scan), the run loads only their run-signed copies with `-id`, signatures stay required and the tier's `-etags` stay on. The platform's verification of a guessed backup, archive or dump file uses it with `openctem-backup-file-signature`.

### Changed

- sdk-go and contract pinned to the commits that add `pkg/webdiff`, the web-scope request cap and contract `webpath` (until their releases).

## [v0.38.2] — 2026-11-05

### Security: katana keeps away from path exclusions with a `*` segment

- A deny path with a `*` segment (`/tenants/*/admin`) became a katana out-of-scope regex that matched `*` literally, so the crawl requested `/tenants/acme/admin`. The segment now matches any one segment. The web scope filter of katana's results and the egress forwarder hold the same rule.

### Security: nuclei never runs templates that only harvest personal data

- Every nuclei run passes `-exclude-id email-extractor,secrets-patterns-pii,rdap-whois,credit-card-number-detect`. These templates report no weakness: their result is the e-mail addresses, phone numbers, registrant contact details or card numbers of the target, which then landed in findings. A scan cannot re-admit them; an operator's or a scan's own excluded ids are added to the list.

### Security: sdk-go v0.47.2

- The egress forwarder bounds every response head it reads (64 KiB, one idle window), so a hostile target can no longer exhaust the sensor's memory with an endless or dripping header. It bounds the upstream TLS handshake the same way.
- Web scope deny paths hold when stored escaped (`/files/My%20Docs`), with `*` segments (`/tenants/*/admin`), and for lenient server spellings (case folding to ASCII, trailing dots, double decoding). This uses contract webpath v1.3.1.

## [v0.38.1] — 2026-11-05

### Fixed: nuclei declares the web origin assets it reports

- The nuclei tool descriptor now lists `asset:web_origin` in `produces`. Its reports carry web origins, so a platform that checks a report against the declared contract held every nuclei match (the assets and the findings on them) for review instead of filing it as a finding. Upgrade the sensor; matches already held can be approved in the results quarantine.

### Fixed: The registration lookup (rdap) asks for the registered domain and says why it found nothing
- A subdomain target is looked up as its registered domain (public suffix list, ICANN section), once for all names under it; the answer is reported on that domain. A registry has no record of a subdomain, so most targets of a run ended with nothing. An address or a public suffix is skipped, with its reason.
- A domain whose registry gave no registration is still reported, with the reason in its `whois.rdap_status`: `registry_has_no_rdap` (its top-level domain has no https RDAP service in the IANA bootstrap, as many country-code domains) or `not_registered`. These were finished silently with no output.

## [v0.38.0] — 2026-11-05

### Security: subfinder reaches only the passive sources' own services

- subfinder's network class is `vendor` instead of any public host: the task's
  forwarder admits the keyless sources' hosts listed in the descriptor and, for
  each key the task received, only that provider's hosts from the registry.
  Every other host and every other name (DNS included) is refused, so a key
  cannot be sent anywhere else.
- A key is written only when it passes the registry's rules for its source
  (format, minimum length, and for a key that names a host, the source's own
  service only). A key for a source outside the registry is dropped.

### Security: subfinder never reads the host user's provider configuration

- Out of process, every subfinder task now reads only its own provider
  configuration, so keys in the sensor user's `~/.config/subfinder` are no
  longer used for every organization's scans on a shared sensor. Move such
  keys to the platform (Settings, Integrations, Data source keys).

### Added: subfinder uses the organization's source keys

- subfinder declares a credential for each passive source that takes a key
  (tool descriptor 2.1.0), exactly the subfinder providers of the secrets
  contract's registry. Each task gets the keys the signed job lists, fetched
  sealed from the platform for that task only (and, on the organization's own
  sensor, the operator's keys for the sources the job leaves to it), written
  into a provider configuration in the task's own directory (0600, removed
  with it) and passed with `-pc`. The task log lists each source's results,
  requests and errors.

### Fixed: the local policy's http and rate settings apply to the built-in tools

- `http.allow_insecure_tls: false`, `http.user_agent`, `http.headers` and `rate.max_rps` in the sensor's local policy were silently ignored for tasks the daemon runs through the tool host (nuclei, httpx, katana and the other ported tools). They now apply at every task, and a policy reload (SIGHUP) takes effect at the next task.
- Each setting only narrows what a job asks for: a job's rate above `rate.max_rps` is lowered (a job that sets no rate runs at the maximum), `allow_insecure_tls: true` is the default and never lifts the organization's own refusal, and headers the platform locks keep the platform's value. Credential, cookie, host, proxy and connection headers are refused when the policy loads, as before.
- Operators who set these keys will see them take effect after the upgrade: check that `rate.max_rps` and `http.allow_insecure_tls` are what you want.

## [v0.37.0] — 2026-11-04

### Behaviour change: nuclei runs info templates when a scan sets no severity

- A nuclei scan without a `severity` setting now runs every severity, info included (technology detection, login panels, TLS and header posture, WAF detection). Before, the default was low to critical, so a scan of a well-kept host reported nothing at all. The platform files info matches as info exposures of the asset, not findings (openctem ingest); a scan or workflow step still narrows the severities with its `severity` setting.
- Upgrade the platform first: an older platform files the info matches as info findings.

### Added: nuclei response size settings

- `response_read_kb` (sensor-level, 64 to 65536 KiB, default 10240) bounds how much of each response nuclei reads and matches on; `response_save_kb` (scan-level, 16 to 1024 KiB, default 1024, never above the read limit) bounds the response kept as a finding's evidence. Both appear in the console's tool settings forms. The defaults are nuclei's own, so results do not change until they are lowered.
- nuclei no longer writes a base64 copy of each template into its results (`-omit-template`); nothing read it.

### Changed: sdk-go v0.46.1 (CTIS 2.0.1)

- The sensor builds on sdk-go v0.46.1 and ctis v2.0.1 (`has_address` available to tools; review fixes in the tool runtime). No behaviour change in the sensor itself; deploy with the platform release that reads CTIS 2.0.1.

### Changed: sdk-go v0.46.3 (fewer hosts reported as not fully covered)

- The sensor builds on sdk-go v0.46.3. A reset from a host that already answered halves the request rate instead of opening the circuit breaker, names that do not resolve are reported as `unresolvable` (not `denied_by_policy`), the sensor no longer claims job slots it cannot fill, and the egress log names the root DNS query.

### Fixed: nuclei honours a job's exclusions

- A step's `exclude` list reached nuclei as `-exclude`, a flag nuclei v3 does not define: in process the run aborted, and out of process (the default) the exclusions were dropped and the excluded hosts were scanned. Exclusions now reach nuclei as `-exclude-hosts`, which also stops redirects and template requests to them.
- Each exclusion is made exact: an IP address or CIDR range as is, a host name or the host of a URL as that host only, `*.example.com` as any subdomain of example.com. A value that names no host (for example a path) fails the scan with the reason instead of being ignored.
- Out of process, a resolved `retries: 0` setting and the settings' rate, concurrency and bulk size now reach nuclei as resolved (the child had fallen back to the command's raw limits and nuclei's default retry).
- Removed the never-set headless timeout and proxy credential options, whose flags nuclei v3 does not define, and the `proxy_auth` credential of the nuclei descriptor.

## [v0.36.0] — 2026-11-03

### Security: secret fingerprints only with the sensor key

- A secret enters a fingerprint only as HMAC-SHA256 with the sensor's per-installation key (CTIS recipe
  `ctis-fp/2`); without the key a secret finding carries no fingerprint and the platform computes its own.
  A fingerprint computed over the checkout path of a code scan is computed again over the repository-relative
  path, or left to the platform when it cannot be (a secret, a misconfiguration).

### Security: Go 1.27.3

- Built and tested with Go 1.27.3 (go.mod, CI, builder image), which fixes GO-2026-6809 (crypto/x509 certificate verification).

### Upgrade notes: CTIS 2.0 results; upgrade together with the platform

- Every result is a CTIS 2.0 document (`application/vnd.ctis+json; version=2.0`). There is no 1.x output and
  no compatibility mode. **Upgrade the sensor together with the platform**: the minimum platform is the
  OpenCTEM release that carries its CTIS 2.0 switch. An older platform refuses every result of this
  sensor; upgrade the platform first.
- Built on `github.com/openctemio/ctis/v2`, `github.com/openctemio/contract` v1.1.1 and the CTIS 2.0 SDK.

### Behaviour change: CTIS 2.0 documents

- Asset types are the 2.0 ones: `domain_name` (was domain / subdomain), `web_origin` (was http_service /
  website), `ip_range` (was network), `service` assets linked from their host by `exposes` relationships
  (naabu), `container_image` for a Trivy image artifact. Tool manifests consume and produce these types;
  katana's crawled URLs are endpoints of their web origin (no `discovered_url` assets).
- How each target ended is in `metadata.targets` (done; failed with its class; skipped when the
  sensor-local policy refused it; unfinished), including the hosts a run could not fully cover (coverage
  gaps: edge block or challenge, rate limit, a host that stopped answering; a proxy-pool gap leaves its
  target unfinished). The `failed_targets`, `unfinished_targets`, `refused_targets`, `coverage_gaps` and
  throttling properties are gone.
- nuclei: one `rules[]` entry per template with `content_sha256` (the template's digest) and
  `content_path` (its place in the content pack); every finding names it by `rule_ref` with the same
  `rule_id`. The `template_digest`, `template_path` and `rule_source` finding properties are gone (a
  tenant template's rule carries `extensions["io.openctem"].rule_source`). Waves of one task share one rule
  per template.
- The content releases a scan used are `tool.content[]` (name, version, sha256) instead of
  `tool.properties.content`.
- asn reports an address's announced ranges as `ip_range` assets with `contains` relationships, and the
  origin system, holder and country in `technical.ip_address` (no `asn_*` properties).
- httpx security headers are `technical.http.security_headers` and web content captures are
  `extensions["io.openctem"].web_content` on the `web_origin`.
- Assets the sensor names (the scanned repository, the scan target) carry no properties; the branch and
  commit are in `metadata.branch`.

### Added: a platform sensor relays the platform's signed feeds

- A shared (platform) sensor with a pinned job-signing key relays the platform's signed feeds (vulnerability feed with KEV/EPSS, release feed) by default, so a platform with no outbound access still gets them (api RFC-142). `SENSOR_FEED_RELAY=0` turns it off; `1` requires it and is a usage error on a sensor that cannot relay; any other sensor never relays. It downloads only from the official feed origins and `SENSOR_FEED_RELAY_ORIGINS`, through the SSRF-guarded client; the platform verifies every file with each feed's pinned root.

### Fixed: deps-on-main check no longer fails on its own cleanup

- The CI check clones with background gc, maintenance and commit-graph writes off, and its cleanup retries and never changes the check exit status.

## [v0.35.0] — 2026-11-01

### Added: the sensor owner can mark this sensor's scan traffic with headers

- Local policy `http.headers` (up to 4) is exposed: a ready example (`docs/sensor-policy-headers.example.yaml`),
  the rules and the merge with the platform's headers in `docs/LOCAL_POLICY.md`, and in the multi-sensor kit
  `./sensors.sh set-header NAME HEADER VALUE` and `unset-header NAME HEADER` (the policy keeps its scope; the container is recreated).
- `http.identity@1` now covers the whole feature (there is no `@2`): the platform's locked header names are honored, each result reports what was sent,
  and a job's query parameter is reported "not applied" by nuclei, httpx and katana (they have no flag for it).
- Behaviour change: while the owner sets headers, a networked tool that cannot carry headers is refused for every job.

## [v0.34.0] — 2026-11-01

### Added: reach a platform behind a private certificate authority, and update the multi-sensor kit

- `deploy/multi`: `sensors.sh set-ca NAME --sha256 HEX[,HEX]` pins the platform's root CA for an existing sensor (writes `SENSOR_CA_SHA256`, recreates the container); `--file FILE` installs a CA file and prints the subject and SHA-256 of every certificate in it. `sensors.sh add` takes `--ca-sha256` and `--ca-file` now prints the same fingerprints. The "does not trust" hints point to `set-ca` instead of removing the sensor.
- `deploy/multi`: `sensors.sh self-update vX.Y.Z` (and `upgrade --self-update`) replaces the kit's own files from the release after a cosign check of signed checksums, keeps your sensors, backs up what it replaces and restores it if the result does not validate. An older kit's `compose.yaml` that hard-wires a local policy file is converted, so the sensor follows the platform's scope without one. The release workflow now signs and attaches these files.
- `deploy/multi`: `sensors.sh set-policy NAME --allow-all` writes a local policy that allows every target the platform signs (v2 `targets.allow: ["*"]`; a v1 `0.0.0.0/0` and `::/0` file, IPs only, for a sensor older than v0.34.0), sets `SENSOR_LOCAL_POLICY` and recreates the container; `--platform-scope` stops reading the file.
- Docs: a "Private certificate authority" section (README, deploy/multi README), `SENSOR_CA_SHA256` in docs/RUN.md.

## [v0.33.1] — 2026-10-31

### Fixed: a host that resets every request is no longer "unresponsive", and its certificate is kept

- A host that completes the TLS handshake and then resets every HTTP request (often one whose certificate expired, or one that serves another site's default certificate) tripped nuclei's host breaker and was reported as a host that stopped answering, unreachable from the sensor; httpx reported it failed and dropped its certificate. The sensor now rechecks each host nuclei skipped (one handshake and one `HEAD /`, through the task's egress proxy, at most 32 hosts and 90 seconds per run): the coverage gap carries `cause` (`http_reset`, `tls_failed`, `reset`, `refused`, `no_answer`, `answered`) and `cert` (`expired`, `not_yet_valid`, `name_mismatch`, `self_signed`), and a host that opened the connection counts as reached. For an https URL httpx reports failed after the host answered, the sensor reads the certificate itself and reports a live host with status 0 and that certificate, so the platform records the certificate and judges it.
- Scanners keep running against hosts with broken certificates: nuclei, httpx and katana do not verify certificates; the certificate facts are recorded, never used to stop a scan.

## [v0.33.0] — 2026-10-31

### Behaviour change: the multi-sensor kit no longer requires a local policy

- The kit's `compose.yaml` no longer sets `SENSOR_LOCAL_POLICY` for every sensor: a sensor follows its organization's scope. A host owner narrows one sensor by writing `sensors/NAME/policy/sensor-policy.yaml` and uncommenting `SENSOR_LOCAL_POLICY` in its `sensor.env`; the `STOP` kill switch is unchanged.
- **Upgrade note:** a directory set up with an older kit keeps requiring a policy file for every sensor (`add` writes one that narrows nothing there and says so). README "The local policy is optional" moves it per sensor.

### Behaviour change: the local policy is optional; the multi-sensor template no longer allows nothing

- `deploy/multi/sensors.sh add` writes a `sensor-policy.yaml` whose `targets.allow` is commented out (with examples). Without an allow list a sensor follows the platform's signed scope; list ranges or domains only to narrow it. An empty `allow: []` still allows nothing.
- `docs/LOCAL_POLICY.md` and `docs/REFERENCE.md`: `SENSOR_REQUIRE_LOCAL_POLICY` defaults to `false`; `true` fails closed without a policy file.
- Pairs with the sdk-go change that stops requiring a policy (release it first; this change does not bump sdk-go). Upgrade: a sensor paired by an earlier fail-closed release with no policy file follows the platform's signed scope once it runs the new sdk-go; set `SENSOR_REQUIRE_LOCAL_POLICY=true` to keep fail closed.
- Trade-off: without a local policy a compromised platform could sign a wide scope. Host owners who do not trust the platform install a narrowing policy or set `SENSOR_REQUIRE_LOCAL_POLICY=true`.

### Added: `sensors.sh add` installs, starts and pairs a sensor in one command

- `./sensors.sh add NAME --api-url URL` writes the sensor, starts only it and shows its code, the link to approve it on and its fingerprint; it ends by itself once the sensor is paired and clears a spent code. `--ca-file FILE` installs the platform's private certificate authority; `--pairing-code` keeps the code-first path for automation; `--no-start` only writes the sensor.
- New `stop NAME`, `start NAME` and `down` (removes the containers, never the volumes). `status` prints one plain line per sensor: "running and paired", "waiting for approval: open <link>", or why not (an untrusted certificate authority, a refusal).
- `pair` shows the new link, refusal and untrusted-certificate lines and stops with the fix for an untrusted certificate authority.

### Changed: `sensors.sh upgrade` shows the image pull progress

- `upgrade` no longer pulls quietly (`docker pull -q >/dev/null` looked like a hang); it prints docker's progress and gives up after `PULL_TIMEOUT_SECONDS` (default 600).

## [v0.32.0] — 2026-10-31

### Added: `sensors.sh repair` and `sensors.sh remove` in the multi-sensor kit

- `./sensors.sh repair NAME --pairing-code XXXX-XXXX` answers the console's
  Re-pair for one sensor: it stops the sensor, deletes only its identity
  directory on the data volume (the outbox and caches stay, since a re-pair
  keeps the sensor id), writes the code and pairs it again. It states that the
  current key keeps working until the re-pair is approved, and asks for
  confirmation unless `--yes` is given.
- `./sensors.sh remove NAME [--purge] [--yes]` stops and removes one sensor,
  its `sensors/NAME/` directory and its `compose.yaml` blocks. `--purge` also
  deletes its data volume, which loses the key and any results not yet
  delivered. Revoke or delete the sensor in the console too.

## [v0.31.1] — 2026-10-31

### Fixed: the multi-sensor kit pairs again with a new code

- `./sensors.sh pair NAME --pairing-code XXXX-XXXX` writes the new code into
  `sensors/NAME/sensor.env` and recreates the container, for a sensor whose
  code expired or that was stopped before anyone approved it (the sensor keeps
  its key; the platform lets a key that was never approved start again).
- `pair` pulls a missing image with progress before it starts the sensor, and
  stops with a hint when the pull hangs (`PULL_TIMEOUT_SECONDS`, 10 minutes):
  a pull interrupted with Ctrl-C can leave a stale download behind until the
  container runtime restarts.
- Ctrl-C while `pair` waits says the sensor keeps running, to approve it in the
  console and run `pair` again to watch. A refused key (approved once before) or
  a key held by another request is explained with the command to run.
- `add --api-url` drops trailing slashes.

## [v0.31.0] — 2026-10-31

### Added: `sensors.sh pair` follows one sensor until it is paired

- `deploy/multi/sensors.sh pair NAME` starts one sensor of a multi-sensor host, shows only its code, fingerprint and key while it waits for an administrator to approve it, clears the spent `SENSOR_PAIRING_CODE` from its env file once it is paired, and gives up after 15 minutes (`PAIR_WAIT_SECONDS`). `add` now points to it.

### Added: httpx fetches web content for the capability monitor.web_content@1

- httpx now implements `monitor.web_content@1`. For that capability only, it asks httpx for the response (`-irr`, read at most 5 MiB with `-response-size-to-read`), skips the favicon and JARM probes, and reports per URL: the input URL, final URL, status, content type, size, the SHA-256 of the bytes read and, for text, HTML, JavaScript and JSON only, a body of at most 512 KiB (`web_content` asset property). Other jobs run exactly as before.
- The raw output the sensor keeps now drops the `body`, `request` and `raw_header` members of httpx lines, as it already dropped `header`; the body never reaches a log line. Needs sdk-go and ctis with `monitor.web_content@1` (re-pinned).

## [v0.30.0] — 2026-10-31

### Added: several sensors on one host from one directory

- `deploy/multi/` runs any number of sensors from one Compose file: one
  service per sensor with its own env file, data volume, network and
  sensor-local policy directory, and the shared hardening (read-only root
  filesystem, no capabilities, no-new-privileges, the release's seccomp
  profile with `SENSOR_SANDBOX_NETWORK=required`, memory, CPU and process
  limits). `./sensors.sh add NAME` adds a sensor, `./sensors.sh upgrade
  vX.Y.Z` verifies the image signature and moves every sensor to the
  release. See `deploy/multi/README.md` for when to use it instead of one
  sensor or a shared sensor.

### Documentation

- The install guides listed in `scripts/install-guides.txt` (README, docs/,
  the example Compose file, deploy/multi) pin the current release: the
  release PR rewrites every pin (`scripts/install-pins.sh update`), and CI
  fails when a pin, a `SENSOR_*` setting or a flag in a guide is not the
  current one. `docs/RUN.md` and `docker-compose.example.yml` pinned
  v0.26.0 and v0.27.0; the binary download in `docs/REFERENCE.md` pinned
  0.11.0.

## [v0.29.1] — 2026-10-31

### Security: ports.allow covers top-N scans and capability parameters

- A capability job's params (`top_n`, `ports`) can no longer widen a port scan past the sensor's `ports.allow` (sdk-go #394, #397). The sensor also sends the report commit manifest and resumes held segments (sdk-go #396).

### Security: the bundled nuclei and recon tools are built from source with Go 1.27.3

- nuclei, subfinder, dnsx, naabu, httpx and katana were downloaded as release binaries that embed the Go standard library and module versions of the day they were cut, so the images carried known Go standard library CVEs (CVE-2026-111943 and others) and vulnerable modules (klauspost/compress, golang.org/x/net, go-jose, kin-openapi). The images now build each tool from its pinned release tag (checked against the pinned commit) with the pinned Go 1.27.3 image, and `scripts/build-pd-tool.sh` raises the modules whose fixed version the pinned releases do not carry yet. Tool versions and flags are unchanged.
- semgrep's OpenTelemetry libraries move together to 1.45.1 / 0.66b1 (hash-locked), which fixes CVE-2026-114603 in opentelemetry-api.

### Behaviour change: a scan that finds nothing still reports to the platform

- With sdk-go's empty scan report, a scan job that found nothing now pushes one empty report bound to its command (tool, version, the template release the run used, coverage), instead of nothing. The platform can then close findings a covered scan no longer sees; nothing is created on the platform.

### Fixed: a port scan of a host name scans every address the name resolves to

- naabu scanned only the first address of a host name, so a name behind several A/AAAA records (round robin, a load balancer, dual stack) looked closed when that one address filtered the ports. The sensor now runs naabu with `-scan-all-ips`. IPv4 and IPv6 are both scanned (naabu's default), and CDN addresses are not limited to ports 80 and 443.
- Scope is unchanged: the local policy already checks every address a name resolves to before admitting the job, `-exclude-hosts` applies to each address, and a confined task's forwarder dials only the admitted addresses.

### Fixed: a name that does not resolve no longer fails the whole scan job

- With sdk-go v0.41.0, a lookup-only DNS job reports each dead name on its own (reason unresolvable) and a job whose every name is dead completes per target, instead of the sensor refusing the whole command. Coverage of resolve.dns, scan.ports and templates stops failing on a batch that holds one gone name.

## [v0.29.0] — 2026-10-29

### Added: sensor profile images passive, standard and full

- New images `ghcr.io/openctemio/sensor:<version>-passive` (passive discovery only: subfinder, with rdap and asn compiled in) and `:<version>-full` (every tool), and the tag `:<version>-standard` for the default image. All are multi-arch, signed, with SBOM and provenance, run as uid 999 and name their profile in the label `io.openctem.sensor.profile`. See docs/PROFILES.md.
- The passive image holds no program that can touch a target: the release smoke test derives the programs of every tool above T0 from the compiled-in manifests and fails the build if one is in the image, and checks that every tool the daemon detects is T0. dnsx is not in it because dnsx-enum (T1) runs the same binary.
- Nothing changes for existing images and tags.

### Added: tool launches wait while the host is overloaded; a starved start is retried instead of failing as a crash

- The sensor wires the SDK's host pressure governor (sdk-go resource governance) into every built-in tool run: launches wait while the host's CPU, memory or I/O is stalled (one tool keeps running), the start handshake waits longer under pressure, and a start that was starved is tried once more. The heartbeat reports the pressure, held launches and transient start failures, so the platform moves work to less loaded sensors.
- Every built-in tool declares `resources.profile`: light (subfinder, dnsx, dnsx-enum, rdap, asn, nuclei-validate), standard (httpx, katana), heavy (nuclei, naabu, trivy, betterleaks, opengrep, semgrep, codeql; the code analysers with 6 to 8 GiB). Where the sensor's cgroup is delegated, each task runs in its own cgroup with those limits; `SENSOR_TOOL_CGROUPS=off` turns that off.
- Docs: "Size the host and keep it to itself" in docs/RUN.md (no CI runners or other heavy workloads on a sensor host, sizing per tool mix) and a troubleshooting entry for "Sensor host overloaded".

### Changed: sdk-go v0.40.0

- sdk-go v0.40.0 (released): includes the dnsx fix where names that do not resolve are skipped per target instead of the whole job being refused by local policy.

## [v0.28.0] — 2026-10-26

### Added: the daemon checks its data directories at start and says how to fix them

- A daemon whose data directory (`/var/lib/openctem` and its `outbox`, `state`, `store`, `workspaces` and `content` directories, or the paths set by `SENSOR_*_DIR`) is not writable by the sensor's user now stops at once with one message: the path, the owner uid:gid, the sensor's own uid:gid and the two fixes (`chown -R` for a bind mount, or a named volume). Before, it died with `content: mkdir /var/lib/openctem/content: permission denied` and a restart policy looped it. A bind mount owned by another user is the usual cause.

### Documentation: a complete "Run the sensor" guide and an example Compose file

- `docs/RUN.md` covers prerequisites, pairing, `docker run` and Compose, what lives in the data directory and how to back it up, the environment variables, capabilities and seccomp, upgrade, several sensors on one host, Kubernetes, removal and troubleshooting. `docker-compose.example.yml` matches it.
- The user ids are fixed and documented: 999 in the default image, 1001 in the per-tool images, 65532 in the slim image. They are unchanged, so existing volumes keep working.

## [v0.27.0] — 2026-10-26

### Added: subdomain brute force with dnsx (`dnsx-enum`, capability `enumerate.subdomains@1`)

- New tool `dnsx-enum` (tier T1, runs the same `dnsx` binary) brute-forces the subdomains of a root domain with the label list the platform names in the signed job (content slot `labels`, purpose `dns-labels`). The sensor has no list of its own: a job without one is refused. Only names that resolve are reported, wildcard zones are filtered, and a name outside the root or under an excluded host is never reported.
- Polite by default: 50 queries per second, 50 threads; a scan may only lower the rate (the sensor settings may raise it to 500 at most), and `max_queries` cuts the list. The resolver `dnsx` stays T0, so passive jobs are unaffected.
- Needs the platform to send the capability and the list; see docs/REFERENCE.md.

### Added: a direct-only sensor is reported, validate jobs go through the pool, and the sensor serves the proxy Test

- A sensor with `SENSOR_SCAN_EGRESS=direct-only` reports `egress.host-direct@1`, so the platform runs its scans direct instead of holding them (a shared sensor never reports it).
- Validate jobs (finding re-checks) leave through the job's proxy pool, the safe-check's connection and the nuclei re-verification alike, and the sensor reports `egress.validate@1`. A probe never goes direct: a pool that cannot be used fails the job, and a proxy failure ends the probe inconclusive, never "fixed".
- The sensor serves the platform's `proxy_test` command (`proxy.test@1`): it tests each endpoint of a pool through the platform's echo and reports the exit address, handshake time, IPv4 and IPv6, and whether the proxy only allows port 443.

### Added: `openctemio-sensor seccomp-profile` prints the image's own seccomp profile

- `docker run --rm ghcr.io/openctemio/sensor:<version> seccomp-profile | sudo tee /etc/openctem/sensor-seccomp.json` writes the container seccomp profile this release was built and tested with (`docker/seccomp/sensor.json`, embedded in the binary). The install commands can use it instead of downloading the profile and checking a checksum served by the same server: the profile then comes from the signed image and always matches the running release.

### Added: the crawler and the probe report web content for the attack-surface store

- `katana` asks for `robots.txt` and `sitemap.xml` (`-kf`) and extracts forms (`-fx`). A known file is requested only if the job's web scope allows its path: katana fetches both at the host root outside the crawl scope, so a scope with path rules narrows or switches the files off. Each URL now carries its content type, its parent page (query values removed) and a source label (`robotstxt`, `sitemapxml`, `a`, `form`, `script`, `js`); the source used to be the parent URL.
- Forms are reported as form endpoints with their field names (never values). A field named like a password carries the `password` type hint, which the platform reads as a login form. The password flag comes from field names because katana reports names, not input types.
- `httpx` asks for response headers (`-irh`) and keeps only the security-policy allow-list (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, the two CORS allow headers) and the names and flags of cookies. Other headers and every cookie value are dropped on the sensor; the raw output the sensor keeps has the `header` member removed, and `-v` no longer echoes httpx lines while headers are on.
- `httpx` CNAME chains are reported, and technologies written `Name:version` are split into name and version.
- Hostile values (control characters, non-http(s) URLs such as `javascript:`, oversize lines) are dropped by the sdk-go bounds before anything is reported; one long line no longer fails the whole crawl output.

### Documentation: current install snippet and a pairing troubleshooting section

- The README quick start pins one `SENSOR_VERSION` (now v0.25.0) for both the image and the seccomp profile, includes `SENSOR_PAIRING_CODE`, and has a "Troubleshooting pairing" table: clock skew (the 2-minute signature tolerance, `chronyc makestep`, `makestep 1 -1`), the per-address 429, a spent enrollment token, a code nobody approved.
- Release Prepare now rewrites the install pins in README.md and docs/REFERENCE.md to the release being prepared, so the snippet no longer points at an old tag.

## [v0.26.0] — 2026-10-25

### Changed: pairing retries, tool watchdog and clearer failures

- Pairing retries with backoff inside the process, and says plainly when the clock is skewed or the platform is rate limiting, so an install no longer needs a manual restart.
- Every tool run is watched and the platform deadline is its time budget, so a stuck run ends instead of holding its slot.
- Egress connections are bounded and never outlive their task.
- A proxy failure is reported as a coverage gap, not as an empty result.
- Warnings are written in plain language and no longer mention internal details.

### Fixed: a tool run is watched and the platform deadline is its budget

- The sensor now watches every tool run and uses the deadline the platform sets as the job's time budget, so a stuck run ends instead of holding its slot.
- A forwarded egress connection never outlives its task.
- The release build stamps the release tag into the binary and the publish smoke test fails when the image's `-version` differs from the tag.

## [v0.25.0] — 2026-10-25

### Added: nuclei re-verification reports every request it made

- A retest or re-verification of a nuclei finding now reports one line per request of the template (URL without query values, status, whether it matched, a CDN or WAF marker, a failure class), not only the exchange kept as evidence. A template that probes several paths (for example swagger) lets the platform judge the finding's own endpoint. Older platforms ignore the lines.

## [v0.24.0] — 2026-10-24

### Security: custom templates may not run flow scripts, other templates or payload files

- The sensor's own check of custom templates (`CheckCustomTemplates`) now refuses a `flow` block (JavaScript run by nuclei's embedded interpreter), in any key spelling nuclei reads, along with the `code`, `javascript`, `file` and `headless` blocks it already refused. No setting enables them: the sensor runs no code-executing custom template, whatever the platform signed.
- A custom template is refused when it holds more than one YAML document, has `workflows` (nuclei resolves a workflow's templates and tags against its own template directory, not the job's signed set) or loads a payload list from a file on the sensor's disk.
- The custom-template run of a task that is not confined to its egress forwarder gets `-lna`, so a template cannot reach loopback, private or link-local addresses (the host's own services, cloud metadata) through a hard-coded address. When a target of the run is itself on a local network the flag is left off and the run says so; network confinement restricts such runs instead.
- The custom-template run gets a CPU-time limit of twice its timeout (enforced when the tool sandbox is on).

### Security: sensor binaries are built with Go 1.26.10

- The image builders, CI and the go.mod toolchain move to Go 1.26.10, which fixes GO-2026-6809 in the Go standard library.

### Security: the image workflow publishes only from a release tag

- `docker-publish.yml` refuses to run unless it runs on a `refs/tags/v*` tag, and a manual run must name that same tag as its version. A run from a branch can no longer publish or overwrite a release image.
- An existing version tag (`vX.Y.Z`, `vX.Y.Z-<variant>`) is never moved to a different image; the run fails unless the tag already points at the same digest.
- The index is pushed under a per-commit tag, signed and verified by digest against the exact identity `docker-publish.yml@refs/tags/<version>`, and only then do the version and `latest` tags move (and their digests are checked).
- The release workflow's GitHub release assets use `mode: keep-existing`, so a re-run does not replace assets under an existing tag.

### Security: sdk-go v0.35.0, signed jobs required for new pairings

- A newly paired sensor always requires signed jobs. With no job-signing key or root pinned it does not start until `SENSOR_JOB_SIGNING_ROOT` (from the console's install snippet) or `SENSOR_JOB_SIGNING_KEYS` is set; `SENSOR_REQUIRE_SIGNED_JOBS=false` is refused on a sensor that pinned keys, and a plain-http platform URL to a non-loopback host is an error. Existing identities are unchanged.
- A full outbox refuses new results instead of evicting queued ones. `SENSOR_OUTBOX_MAX_AGE` now deletes dead letters only; a pending result is kept until the platform acknowledges or refuses it.
- The shared isolation profile and the address deny list now follow the platform's (`ctis/addrscope`); see the sdk-go v0.35.0 changelog for the ranges newly refused.

### Security: semgrep runs local rules only, never `--config auto`

- The semgrep scanner no longer defaults to `--config auto` when no managed rules bundle is installed yet, and refuses a registry name (`auto`, `p/…`, `r/…`), a URL or a flag as its rules or as a scan's `config_file`. Such a config made semgrep fetch rules from the rules registry, under that registry's licence, on a tenant's behalf. A scan without local rules now fails with "no rules to run", as opengrep's does.
- semgrep runs with `--metrics off`.
- A one-shot semgrep run reads `SENSOR_CONTENT_SEMGREP_RULES_PATH`, as opengrep's does. Registry rulesets an operator chooses still come through the content manager (`SENSOR_CONTENT_SEMGREP_RULESETS`) as a local, checked bundle.

### Security: shared mode for a sensor that runs jobs of many tenants

- `-shared` (or `SENSOR_SHARED_MODE=1`) switches on sdk-go's shared isolation profile. The tool sandbox, network confinement and a local policy are required. No writable state is shared between jobs. Private targets need the operator's switch and the job's zone ranges. Loopback, link-local, metadata and CGNAT addresses are never reached. The sensor advertises `shared.isolation@1`.
- Shared mode runs only jobs signed for the instance scope and this sensor, so a job-signing root or key must be pinned. Results are bound to the job's signed organization. Unsigned `zone_ranges` are ignored.
- In shared mode, `SENSOR_TOOL_RUNTIME=in-process` is refused: every tool runs out of process, in its sandbox.
- Known limit: a trivy task is refused in shared mode. trivy writes its scan cache next to the managed vulnerability database, which would be a writable cache shared between jobs. The network tools are unaffected.

### Behaviour change: betterleaks custom rules no longer replace the default rules

- A scan with custom betterleaks rules now runs them together with the default (or configured) rules unless the platform asks for the organization's rules only. A custom config with a global allowlist must move it onto its own rules or run tenant-only.

### Added: scan traffic through the organization's proxy pools

- A scan or retest job may carry the organization's proxy pool: every connection of the job's confined tools goes through it (sdk-go `pkg/sensorkit/egress/upstream`), the scope check and per-target rate first, never direct. The sensor reports `egress.upstream@1` when its tools run out of process in a sandbox that confines their network and `SENSOR_SCAN_EGRESS` is not `direct-only`.
- New settings `SENSOR_SCAN_EGRESS` (`platform` or `direct-only`) and `SENSOR_SCAN_EGRESS_ALLOW` (accepted proxy endpoints); see docs/REFERENCE.md "Organization proxy pools", which also lists which built-in tools the pool carries.
- A pooled job is refused (`egress_unavailable`) on the in-process tool runtime and for a naabu SYN scan, whose traffic would not pass the forwarder.
- The pinned sdk-go carries the pool, the credential fetch and the end-of-job report.

### Added: enroll a shared sensor with SENSOR_INSTANCE_ENROLLMENT_TOKEN

- A sensor with no identity and `SENSOR_INSTANCE_ENROLLMENT_TOKEN` set (a single-use token a super administrator issued, or one the install registered for its bundled sensor) pairs with its own key and is enrolled as a shared sensor of the instance, without a further approval (sdk-go `sensorkit`, api RFC-100 §7). The token is never printed, cannot be combined with `SENSOR_PAIRING_CODE`, and is ignored once the sensor is paired.
- sdk-go pinned to the commit that adds it.

### Added: nuclei retests run the check the platform delivers for a finding

- The sensor reports `retest-templates:nuclei`. A retest item that names a custom template delivered with the command is checked with exactly that template instead of the managed template set; other items are unchanged.
- The SDK verifies the template like a scan's custom templates (local policy `allow_custom_templates`, the signed job or the template manifest for this sensor and command, the content check) before the tool sees it. The run keeps the tag exclusions, rate ceiling, web scope and forwarder, adds `-lna` on an unconfined task and a CPU-time cap, and drops nuclei's own signature requirement for that file only.
- A delivered template that nuclei does not load, or that its tags exclude, is `unverifiable` ("the check could not be loaded"), never `fixed`. Verdicts carry the file's `sha256:` digest.

### Added: rule sources (platform, organization or both in one run)

- Scans honor the job's rule sources (sdk-go `ScanOptions.RuleSources`): `both` (default), `platform` or `tenant`. The sensor reports `rule.sources@1`, so the platform sends tenant-only jobs to it.
- nuclei: `both` is now one run with the sensor's templates and the custom templates instead of two. With `-disable-unsigned-templates`, nuclei gets copies of the custom templates signed with a key made for that run only (certificate in `NUCLEI_USER_CERTIFICATE`), so it still loads only templates the sensor checked. `tenant` runs only the custom templates, still with dangerous types excluded.
- betterleaks: with `both` the organization's rules extend the sensor's config (or the default rules) instead of replacing them. A global allowlist, `[extend] useDefault = false` or `disabledRules` is refused in that mode. An `[extend]` path or url is always refused.
- opengrep and semgrep: `tenant` runs only the organization's rules.
- Findings of the organization's rules carry `tenant:`-prefixed rule ids (nuclei, betterleaks, opengrep, semgrep) and nuclei results carry `rule_source: tenant` and the digest of the template as received.

### Added: encrypted local store, job journal and janitor (sdk-go v0.36.0)

- New settings `SENSOR_STORE_DIR`, `SENSOR_STORE_KEY_FILE` and `SENSOR_WORKSPACE_DIR` (defaults `store/` and `workspaces/` next to the outbox). New outbox items are sealed per organization; at start the sensor reports jobs a crash left unfinished as failed, sweeps their workspaces and runs a janitor. The sensor stops claiming work while the outbox is full or storage is low.
- The images create `store/` and `workspaces/` (0700, owned by the sensor user) under `/var/lib/openctem`. Keep them on the same data volume as `outbox/`; mount `SENSOR_STORE_KEY_FILE` as a separate secret to keep the key off the volume. No key is ever built into an image.
- Upgrade: the existing `outbox.key` is adopted, nothing is re-encrypted. Rolling back to an older sensor once sealed items exist refuses to start with `ErrStoreRequired` instead of losing them.

### Changed: base images refreshed

- `debian:bookworm-slim` and `python:3.12-slim` re-pinned to their current digests (Debian security updates). The Go builder and the distroless runtimes were already current.

### Changed: a release no longer opens a pull request in openctemio/openctem

- The release workflow no longer opens a `versions.yaml` pull request in openctemio/openctem. The platform reads new releases from its signed release feed (openctem RFC-037 §12). Nothing changes for users of the sensor.

### Changed: bundled tool versions

- trivy 0.76.0 (was 0.75.0), opengrep 1.31.0 (was 1.30.2), subfinder 2.17.0 (was 2.16.0), katana 1.8.0 (was 1.7.0). Each archive is pinned by its sha256 from the release's checksums; the opengrep binary's signing certificate names its release workflow at `release-v1.31.0`, and the image build still verifies the signature with cosign.
- The flag checks run against the new `-h` output of subfinder and katana: no flag the sensor passes was removed.

### Fixed: nuclei findings report the template's place in its pack, not a path on the sensor
- The template file nuclei prints (a path under the sensor's content directory) is replaced in the report by `<pack>/versions/<release>/<file>`, or the file relative to the templates directory; an unusable path is dropped.

### Fixed: retests of nuclei findings no longer fail on every target of a confined sensor

- The retest's reachability check connected directly, which has no route in a tool sandbox that confines the network, so every target read as down and every item ended with no verdict. It now goes through the task's forwarder (the same way scans reach targets) and a refusal by the forwarder is reported as a refusal.
- An item on a target the sensor could not connect to now carries the reason in its verdict instead of a bare "no verdict".

### Fixed: a retest that cannot run a check says which of three reasons applies

- An item whose check is not in the sensor's template set now ends with the code `template_not_found`, one the sensor's safety policy never runs (templates tagged dos, fuzz, intrusive, brute-force, default-login) with `excluded_by_policy`, and one on a target the sensor could not connect to or that its network confinement refused with `target_unreachable` or `egress_refused`. The platform maps the codes to text and a suggested action; the free-text detail stays for people.
- A retest runs exactly the template id the finding was recorded with: no severity, tag or type filter applies (an info-severity template runs). A test pins this.

### Fixed: a confined tool task dials only addresses the local policy checked

- The daemon's tool admission gives the tool host the addresses the local policy admitted (`AdmittedAddrs`). The host no longer resolves the name a second time with no check, which left a gap for DNS rebinding.

## [v0.23.2] — 2026-10-15

### Fixed: an identification-carrying job runs the tools that send no HTTP to its targets

- On a bug-bounty program target, a job that carried the program's identification (User-Agent, headers) refused subfinder, dnsx and naabu with "cannot send the job's identification". None of them sends HTTP to the program's targets: subfinder queries passive third-party sources, dnsx resolves through the sensor's resolvers, naabu makes TCP connects. They now run, and do not receive the identification.
- A tool that sends HTTP to its targets is unchanged. httpx, katana and nuclei (the scan and the finding check) send the identification on every request. A tool that cannot send it is refused, and the job result now says why: "<tool> sends HTTP to its targets but cannot send the job's identification (User-Agent and headers); refused rather than probing without it".
- The classification comes from each tool's descriptor (network class and capability), using the same rule as the tool host (sdk-go `tool.Manifest.SendsHTTPToTargets`). It applies to tools run out of process and in process.

## [v0.23.1] — 2026-10-15

### Security: a bug-bounty program's identification reaches every request

- nuclei (scans, re-verification and retests), httpx and katana send the job's identification on every request: the organization's User-Agent and headers, such as the header a bug-bounty program requires of its researchers (`-header` / `-H`). A configured header of the same name is replaced. Before, these tools never received the headers, so a program's targets could be probed without them.
- Their descriptors declare `features.http_identity`. The SDK runtime refuses identification-carrying tasks for any HTTP tool that does not (sdk-go: enforced per task). Port scans, host discovery, DNS and tools that reach no target are not affected.
- The sensor advertises `http.identity@1` when its tools run through the tool host. The platform gives jobs that carry an identification only to sensors that report it.

### Removed: the Tenable.sc connector moved to its own image

- The Tenable.sc connector (`connector_sync`, `connector_scan`, the tool `tenable_sc`) is no longer in the sensor. It is now `ghcr.io/openctemio/connector-tenable` (https://github.com/openctemio/connector-tenable), a sensor that runs nothing but the connector, so the Tenable.sc API keys (and the optional administrator key for recycling) never share a process or a container with scanners that parse scanned content. The connector reads the same config file and key files; run it, pair it, and point the Tenable.sc integration at its sensor.
- A sensor started with `-tenable-sc-config`, `SENSOR_TENABLE_SC_CONFIG`, a `TENABLE_SC_*` variable or `/etc/openctem/connectors/tenable-sc.yaml` starts without the connector and prints a notice naming the image. The flag is kept, without effect, so an old command line still starts; tools still cannot read those config paths.
- The unreleased connector changes (scan progress and per-target outcomes, refused imports fail, restart-safe launch, licence guard and repository recycling) ship in the connector image instead.

### Fixed: a web origin is not reported unreached because of another port

- nuclei templates that try a side port of the host (for example 4040) can
  time out and make nuclei skip that host:port. The reach report matched
  that outcome to the job's target by host alone, so an origin such as
  `http://192.0.2.11:8008` that answered every request was reported
  unreached, and the platform failed the run with "No target was reachable".
  An outcome on a port other than the one the target names is no longer
  recorded for that target; host-wide outcomes and outcomes on the target's
  own port still are, and a bare name or address target keeps every port.

## [v0.23.0] — 2026-10-14

### Behaviour change: a Tenable.sc scan whose result is not imported fails

- A `connector_scan` now fails with the reason when Tenable.sc blocks the import (it would exceed the IP licence; the error names the licensed and active counts), when the import errors, or when the scan ends in `Error` with nothing imported. Before, the command completed with no findings, which read as "assessed, nothing found".

### Added: licence guard and opt-in rotation-repository recycling for Tenable.sc coverage

- A `connector_scan` may carry `licence_guard {new_addresses, headroom}`: the sensor launches only when Tenable.sc has that free licence capacity (read from `/rest/status` at launch), and otherwise fails with `LICENCE_CAPACITY` before creating anything. After the import it reports the licence count again (`active_ips`, `active_ips_before`).
- New operation `recycle` with a `recycle` block (rotation repository name with the `openctem-` prefix, administrator key files): a batch with `rotation_repository` scans into that repository, and with `recycle_repository` deletes and recreates it first, which frees its licence count at once. Off unless the owner configures it; no other repository is ever touched. The repository fields sent on create are not yet verified against a real Tenable.sc.
- The Tenable.sc mock serves repository creation and can require administrator keys for repository changes.

### Added: Tenable.sc scans report progress and per-target outcomes, and survive a sensor restart

- While a scan runs, the checks Tenable.sc completed are reported as liveness; at the end each target gets a CTIS outcome (`done`, `failed: unreachable` for a host that did not reply to a completed scan, `unfinished`) and a reach observation, and the result carries `total_ips`/`completed_ips`.
- After a restart the sensor follows the scan it already launched for the same command (found by its name `openctem-<command id>` in the job's repository) instead of launching a second one.
- `cmd/tenablesc-mock`: a Tenable.sc API mock for scratch end-to-end runs (not in the image).

### Changed: nuclei releases a task's hosts wave by wave

- A nuclei task over several hosts runs in up to 4 waves of whole hosts, one after the other. Each wave's findings are delivered and its targets settle when the wave ends, so the platform hands those hosts to the next tool of a pipeline while later waves run. Before, every host of the task stayed held until the whole task ended.
- Measured: nuclei reports no per-host end. With the default template-spray strategy every host's last result came within 0.3 s of the end of the run, so waves are the finest release that never frees a host nuclei is still scanning.
- Cost: one template load per extra wave (about 5 s with 10 000 templates). A wave's hosts get no more request rate than a one-host task.
- A wave that fails keeps the earlier waves' results. Its targets and the later ones are unfinished and go out again.
- Needs sdk-go with `core.RunWaves`.

### Fixed: Tenable.sc scans launched from OpenCTEM no longer fail at admission

- The platform adds its run keys and per-host politeness keys (`scan_run_id`, `scan_run_step_id`, `host_keys`) to every `connector_scan` payload; the connector's strict payload check refused them, so every scan launched from OpenCTEM failed with `unknown field "host_keys"`. They are now accepted and ignored; any other unknown key is still refused.

## [v0.22.2] — 2026-10-14

### Changed: the target guard lives in the sdk-go core

- The guard is the sdk-go scan-target policy (`ByScanner`): the same rules (blocked metadata, loopback, CGNAT, multicast and reserved space; RFC1918/ULA only with `SENSOR_ALLOW_PRIVATE_TARGETS=1`; http/https only; a name that does not resolve is refused; code-scanner paths confined to `SENSOR_SCAN_ROOTS`). Its blocked set is the SDK's, which also covers NAT64, 6to4, Teredo, `192.0.0.0/24` and `198.18.0.0/15`.

### Fixed: one refused target no longer fails the whole scan task

- The sensor's target guard refused a whole task on its first bad target (live: an HTTP probe step failed with `scan target refused by guard: DNS lookup failed for scanner target "104.17.85.188:80"`, and the next step was skipped). The guard now runs per target in the sdk-go executor: a refused target is left out and listed in the result with its reason (`refused_targets`, rule `target_guard`, outcome skipped/refused), the other targets run, and the task fails only when every target is refused.
- `host:port` targets (`203.0.113.7:80`, `[2001:db8::1]:443`) are checked on their host.

## [v0.22.1] — 2026-10-14

### Fixed: probes after a port scan are no longer refused as "no such host"

- A port scan hands the HTTP probe targets such as `203.0.113.7:80`. The sensor's target guard looked the whole string up in DNS and refused the task. It now checks the host part of `host:port` targets (IPv4, names and bracketed IPv6) with the same blocked-address rules.

## [v0.22.0] — 2026-10-14

### Security: inline ignore comments and .semgrepignore no longer hide SAST results

- opengrep and semgrep run with `--disable-nosem` and `--x-ignore-semgrepignore-files`: a comment or ignore file in the scanned repository is the author's claim, not a decision. The results are reported and the platform decides (known false positives, approved exceptions).
- The paths a default ignore file skipped (dependencies, build output, tests) are excluded by the sensor (`DefaultExcludes`).

### Upgrade notes

- Additive: semgrep and its image are unchanged.

- Sensors with semgrep and no rules configuration now run the pack instead of `--config auto`. Set `SENSOR_CONTENT_SEMGREP_RULESETS` to keep registry rules, under the registry's licence.
- The sensor needs HTTPS to `api.github.com`, `github.com` and `release-assets.githubusercontent.com` (already allowed for the nuclei templates), or a mirror.

- Update the platform first (it must accept the ctis `egress_refused` class). An older platform hands such a target out again as unfinished.

### Behaviour change: the OpenCTEM rules pack is the default semgrep-rules content

- Without a local rules path or registry rulesets, the sensor installs the signed OpenCTEM rules pack (`github.com/openctemio/sast-rules`) as its `semgrep-rules` content. It takes the newest release, a policy pin, or `SENSOR_CONTENT_SAST_RULES_VERSION`. opengrep and semgrep scans run it.
- A release is installed only when its cosign keyless signature (`.sigstore.json`) verifies offline (sdk-go `blobsig`) for the archive's SHA-256 and for the pack's release workflow at that tag. The content checks report `sha256, sigstore`.
- `SENSOR_CONTENT_SAST_RULES_URL` points at a mirror of the release downloads. The signature is still checked, so a mirror cannot change the rules.
- Every content source is now always managed. The "unmanaged" state (semgrep fetching `--config auto` per scan when no ruleset was chosen) and the `Unmanaged` source interface are removed.

### Added: opengrep SAST scanner and image

- New native tool `opengrep` (`sast.code@1`), detected when the `opengrep` binary answers `--version`. It runs local rules only: the managed `semgrep-rules` content (which opengrep reads unchanged), the platform's custom rules of a scan, or `SENSOR_CONTENT_SEMGREP_RULES_PATH` for a one-shot run. A registry name (`auto`, `p/...`), a URL or a missing path is refused before the run, and the tool descriptor gives it no network (`permissions.network: none`). A scan with no rules fails with an explicit error.
- Tool settings: `taint_intrafile` (opengrep `--taint-intrafile`), `rule_timeout` (`--timeout`) and `max_target_bytes` (`--max-target-bytes`) per scan. `jobs` (`--jobs`) and `max_memory_mb` (`--max-memory`) are sensor settings only.
- Results are parsed with the ctis `opengrep` format and reported under the tool name `opengrep`. opengrep's match-based id becomes the partial fingerprint `matchBasedId/v1`, and the finding fingerprint stays the one a semgrep run produced, so existing semgrep findings keep their identity.
- When opengrep is installed, the rules content is checked with opengrep (without `--metrics`, which opengrep refuses) and reported under opengrep. Without a managed bundle it reports "none (opengrep runs local rules only)".
- New image variant `-opengrep` (`Dockerfile.opengrep`). It installs the opengrep release binary pinned by version and SHA-256 per architecture, verifies the binary's keyless cosign signature against the opengrep release workflow identity, and unpacks the binary's runtime at build time so the image runs it read-only. The image smoke test runs a local-rules scan on a read-only image with no network.

### Changed: nuclei findings name the target they were run against

- ctis bumped to main (`0af957f`): a nuclei finding carries its scan input as `source_extra.target`, so the platform keys a template's fixed-path matches on one target as one finding (one issue, however many of the template's own paths matched).

### Fixed: a confined port scan finds open ports again

- With the network confinement on (`SENSOR_SANDBOX_NETWORK=auto` or `required`), naabu resolved its target names and dialed the addresses over the task forwarder's SOCKS5, and every connection was refused (`IP is not a target`), so the scan reported "ok" with no ports. The forwarder now admits the addresses a target name was pinned to at admission (sdk-go). Each address is admitted alone, with the name's ports and scope limits.
- A target that the confinement kept a tool from reaching is now reported `failed` with class `egress_refused`, not `done`. The task is partial, and its log says how many targets were not reached.

### Documentation: README and reference match v0.21

- The README quick start pins v0.21.1, adds `--dns-search .` and explains `SENSOR_SANDBOX_NETWORK=required`; the license line says GPL-3.0, as the `LICENSE` file does.
- `docs/REFERENCE.md`: the run, Compose and cosign examples pin a release; the Compose example runs with the seccomp profile and `dns_search: .`; protocol v3 is the default transport; the tool options live on the sensor's **Tool settings** tab; the sensor pages are under Discovery > Sensors; `tools.allow` replaces `SENSOR_TOOLS` in the betterleaks notes.

## [v0.21.1] — 2026-10-14

### Changed: a running task frees each host as soon as its targets finish

- Built on sdk-go v0.31.0. While a task runs, each host is released as soon as its targets settle, and the freed hosts are reported on the heartbeat. The platform can then start the next scan on that host straight away instead of waiting for the whole task. Nothing to configure.

## [v0.21.0] — 2026-10-14

### Behaviour change: the daemon with platform commands is the default mode

- A sensor started with no mode flag runs the daemon and takes platform commands, so a minimal `docker run` needs only `SENSOR_API_URL`, a state volume and (optionally) `SENSOR_PAIRING_CODE` or `SENSOR_API_KEY`. A run is one-shot when `-tool`, `-target`, `-push`, `-json` or `-output` is given, with `-daemon=false`, or in a CI job (`CI=true`, as the per-tool images set).
- `sensor.enable_commands: false`, `-enable-commands=false` and `-standalone` still turn platform commands off. **Upgrade note:** a config-file daemon that left `enable_commands` unset to run scheduled scans only now polls the platform (and pairs on first start when it has no key); set `sensor.enable_commands: false` to keep it scheduled-only. A bare start without `SENSOR_API_URL` now exits 2 with the credentials help instead of "No scanners configured".
- The default image's command is now `-verbose`; a deployment that still passes `-daemon -enable-commands` behaves the same.

### Behaviour change: tools are auto-discovered

- The daemon enables every native tool whose wrapper is in this build and whose binary passes its check, from one table that tool detection, scanner construction and `-list-tools` share. The hard-coded detection list is gone.
- The tools list is no longer passed to the SDK as an allowlist, so `-tools` / `SENSOR_TOOLS` no longer silently drops `reach-probe`, `rdap` and `asn`. Narrow every tool, built-ins included, with the local policy's `tools.allow`.

### Deprecated: `-daemon`, `-enable-commands`, `SENSOR_TOOLS` / `-tools` in the daemon

- They still work for one release, each with a warning. In the daemon, `SENSOR_TOOLS` / `-tools` only narrows the detected tools: a listed tool that is not installed is ignored, named in the log and in a `config.tools_deprecated` check, and never advertised. One-shot runs take the list as before.
- `-enable-recon`, `-enable-vulnscan`, `-enable-secrets`, `-enable-assets`, `-enable-pipeline` and `-bootstrap-token` are now ignored with a warning instead of silently.

### Added: the tools' performance options are declared and settable

- nuclei's manifest declares `rate_limit`, `concurrency`, `bulk_size`, `timeout`, `retries`, `max_host_errors` and `scan_strategy`, each with its default (nuclei's own), bounds and native flag (`x-octm-flag`). `rate_limit`, `concurrency`, `timeout` and `retries` are the common tool options (`x-octm-common`), so the platform's per-job decision and the per-target budget reach them through the SDK (the budget shortens `-timeout`).
- Only the sensor's settings may raise rate, concurrency or retries above the default; a scan or the job's decision may only lower them; `bulk_size` is a sensor setting only. The operator's `SENSOR_NUCLEI_MAX_*` ceilings still cap whatever the settings say.
- Resolved settings replace the command's raw `rate_limit`/`concurrency`/`bulk_size` (the SDK already fitted them into the settings); without settings the arguments are exactly as before.
- naabu's manifest marks `rate` and `retries` as common options and names the native flag of every option.
- New tests check that every option with a native flag in the manifest reaches the tool's argument list as that flag.
- httpx, dnsx, subfinder and katana declare their rate, concurrency, request timeout and retries (as each tool supports them) as common options with native flags; the sensor's settings may raise rate and concurrency, a scan or the job's decision may only lower them, and the recon runner still lowers them to the job's limits. Their existing options name their native flags too.
- trivy declares `parallel` (`--parallel`, a sensor setting).

### Changed: sdk-go with `SENSOR_PAIRING_CODE`

- The sensor's SDK reads `SENSOR_PAIRING_CODE`: a sensor with no identity attaches to that code on first start (ignored once paired; never logged).

### Changed: httpx probes a task's targets as one process

- A task with several targets runs httpx as one process over the whole list (`-l`, `-json -probe`), through the same recon batch mechanism as naabu, instead of one process per target in sequence. httpx probes with its own concurrency (`-threads`) and a per-request `-timeout` from the platform's per-target budget (budget ÷ (retries + 1), at least 2 s), so one host that does not answer costs only its own timeout and the run goes on.
- The batch mechanism settles a target early when the tool says its first record arrived: each httpx target is settled the moment httpx prints its first line for it, so the task's progress moves during the run (each target is reported once). A target with no line when httpx exits is listed in `failed_targets` ("httpx printed no result for the target"); when the job's time budget stopped the run, the targets without a line are `unfinished_targets` and the finished ones are kept. A line naming an input the task does not carry is ignored.
- The between-targets backoff no longer applies to a batched httpx run: its rate (`-rl`) and the task forwarder's per-host limits pace it.

### Changed: naabu scans a target list in one run

- A naabu task with several targets runs one naabu process for the whole list (`-l`) instead of one process per target in sequence: naabu's workers, rate limit and per-probe timeout apply across the list, and a host that does not answer costs only its own probes, not a process start and a per-target kill. Each open port is attributed to the input target that names its host, is its address, or is the range that contains it; a record that belongs to no target is dropped.
- The job's concurrency now reaches naabu as `-c` (it was never passed, so naabu always ran 25 workers whatever the job asked).
- A target naabu prints nothing for (no open port, or a name that does not resolve) settles with no result instead of failing on its own; naabu skips such hosts itself. A run that fails as a whole (bad flag, no valid targets at all) still fails the task.
- When the job's budget ends the run, the targets with records are kept and the others are listed as unfinished.
- Single-target tasks keep the per-target run. The recon runner takes any tool that implements a batch run (`recon/batch.go`), so the other recon tools can follow.

### Fixed: a long nuclei list run is no longer cut at one hour

- nuclei's own process bound was a fixed 60 minutes, so a large target list was killed long before the job's budget ran out and only the output so far was kept. The bound is now the tool manifest's `resources.timeout` (24 h); the job's budget and overrun, which the platform sets, decide how long a run may take.

### Fixed: trivy no longer stops large scans after five minutes

- trivy gets `--timeout` equal to the run's bound; its own five-minute default ended big image and repository scans with "context deadline exceeded" long before the sensor's limit.
- trivy makes no calls to Aqua on a scan: `--disable-telemetry`, `--skip-version-check`, and `--skip-check-update` when the sensor manages trivy's database.

## [v0.20.1] — 2026-10-14

### Behaviour change: one target never fails a recon task

- A target over its time budget, or one the tool could not reach, is that target's outcome: it is listed in the report's `failed_targets` with a `timeout` or unreachable class. The task completes, also when that target is the only one. The task fails only when the tool itself failed on every target, for example a usage error or a binary that does not run.
- When the job's time budget ends a recon run, the finished targets' results are kept: the report is partial and lists the targets not reached in `unfinished_targets`. Out of process this needs sdk-go with partial delivery on a stop. A cancel still discards the run.

### Fixed: recon tasks report progress target by target

- Out of process (the default), a recon tool (httpx, naabu, dnsx, subfinder, katana) settled its targets only after the last one ended, so the task's progress read 0 done for the whole run. The platform took long httpx tasks back as stalled and finally failed them (2026-10-14). Each target is now settled the moment it ends, and the heartbeat's progress moves with it.

## [v0.20.0] — 2026-10-13

### Security: naabu skips the job's excluded hosts

- The scope exclusions a scan job carries (sdk-go `ScanOptions.ExcludeHosts`, from the signed payload) reach naabu as `-exclude-hosts`, ranges written as prefixes. The SDK already cuts the job's ranges around them address by address; naabu now skips them too (api RFC-088).
- An exclusion naabu cannot read refuses the run instead of being dropped.
- sdk-go is bumped to the release with job exclusions.

### Behaviour change: dnsx filters wildcard DNS by default

- dnsx now runs with `-auto-wildcard` unless a scan sets `wildcard_filter: false`. A name that resolves only through a wildcard record of its zone is no longer reported, so a wildcard zone cannot flood the inventory with names that would then be scanned actively (api RFC-088).
- Expect a few extra DNS queries per zone (dnsx resolves random labels to detect the wildcard).

### Behaviour change: host discovery probes only the ports the platform names

- naabu's `discover.hosts@1` run builds its report with sdk-go's `core.LiveHostsReport`, which also drops any address the job did not name.
- The sensor no longer has its own probe port set: a host discovery job without probe ports is refused (`core.ErrNoProbePorts`). The platform names them in every such job (api RFC-088).
- sdk-go is bumped.

### Added: naabu implements discover.hosts@1 (host discovery)

- A `discover.hosts@1` job runs naabu as host discovery: a TCP connect probe of a few common ports (80, 443, 22, 3389, 8080, 8443, unless the job's `ports` param or the scan's settings name others), on addresses and ranges. Each address that accepts a connection on one of them is reported as a live `ip_address` with the probe that answered in `properties.live_by` (`tcp:443`); nothing else is reported. The tool sandbox grants no raw sockets, so ICMP echo is not used.
- `scan.ports@1` jobs are unchanged.
- ctis is bumped to the taxonomy with `discover.hosts@1`.

### Added: recon tools keep to the platform's per-target budget and report progress

- When a scan command carries a task budget, every httpx, naabu, dnsx,
  subfinder and katana run on one target is stopped at the per-target budget
  when that is shorter than the tool's own timeout: one host that never
  answers costs one budget, and the other targets go on. A budget never
  lengthens a configured timeout.
- Each target a recon tool settles counts toward the command's progress,
  which the heartbeat reports, so the platform can tell a slow task from a
  stuck one. Needs sdk-go with task budgets.

### Added: job results say which targets the sensor could not reach

- httpx, naabu, nuclei and dnsx feed what they saw toward each target to the job's reach summary (`reach`, `unreached_targets` in the result metadata, sdk-go `pkg/reach`): no route, timeout, connection refused and names that do not resolve are told apart, and a scan with an unreached target completes as partial coverage instead of "nothing found".
- httpx runs with `-probe`: URLs that did not answer are read for their reason and are never reported as live hosts.
- Only the job's own targets are recorded, and an address only inside an address or range target.

### Added: the reach probe (`reach.probe@1`)

- A daemon that runs commands serves the built-in `reach-probe` scanner and advertises `reach.probe@1`: on the platform's request it tests whether it reaches a job's targets with one TCP connect per address and port (443, 80, 22), no payload, no ICMP, and the result carries the job's reach summary (sdk-go `reach.Probe`, api RFC-089).
- It dials only through the local policy (admitted targets, `targets.allow`/`deny`, `ports.allow`, built-in deny list), at most 10 connects per second and 256 addresses per job. It refuses to run without a policy object, for a T0-only job, a web scope or port limits. A policy with `tools.allow` must list `reach-probe`.
- The probe passes the SDK's reach conformance suite, and the sensor with it passes the sensor conformance suite.

### Fixed: httpx no longer waits about 30 s per target in a confined task

- httpx's JARM probes dial the host directly and do not use `-proxy`. In a task whose network is confined to its forwarder they have no route, so every target with an HTTPS service waited about three times httpx's timeout (30 s) for a fingerprint that never came; a 72-target probe took close to an hour. With a proxy (confined, or an explicit one) httpx is no longer asked for JARM. Unconfined probes keep it.
- Through an explicit proxy, JARM's direct connections went around the proxy; they no longer do.

### Documentation: the network report the sensor sends

- Since v0.19.0 (sdk-go v0.25.0 `pkg/netctx`, api RFC-089) the manifest carries a network report: the host owner's `SENSOR_NETWORK_SITE`, `SENSOR_NETWORK_REACH`, `SENSOR_NETWORK_DNS_SUFFIXES` and `SENSOR_INTERNET`, and the detected on-link prefixes, routes, resolvers and egress address. The platform uses it to route jobs to a sensor that can reach their targets; it never widens what the sensor is given.
- The reference now documents it, and tests prove it on the daemon's wiring: never wider than the local policy (no private prefix on a sensor that may not scan private targets), `summary` by default, `SENSOR_NETWORK_REPORT=off` honoured, an invalid value stops the sensor.

## [v0.19.0] — 2026-10-13

### Added: a confined sensor advertises `net.confined@1`

- When tools run out of process in a sandbox that confines their network to each task's forwarder (the container runs with `docker/seccomp/sensor.json`), the sensor advertises `net.confined@1`. A platform that knows the capability sends jobs that need confinement (a nuclei job with a web scope) only to such a sensor, so they wait for one instead of failing with "nuclei keeps to a web scope only in a tool sandbox that confines its network".
- The setup checklist reports `runtime.sandbox_network` with the detected cause and fix when tools are not confined (sdk-go).

### Added: validation and retest jobs keep to the job's web scope

- The nuclei finding check (`nuclei-validate`, now 1.2.0) declares `features.web_scope`. Validation (`validate`) and retest jobs carry the job's `web_scope` like scans, so the platform no longer has to refuse them on hosts with a path exclusion.
- A web-scoped re-verify or retest runs only confined to the task's forwarder, which checks every request. nuclei goes through the forwarder's relay and leaves out the template types the forwarder cannot read as HTTP. Unconfined, the job is refused, never run unrestricted. An invalid scope fails the job.
- The safe-check validation only opens a TCP connection and requests no path, so the web scope does not change it.

### Changed: the README is short and points at docs.openctem.io

- The deployment and operations guide is docs.openctem.io/sensors (quick start with the seccomp profile, Docker, Kubernetes, binary, upgrade, back-up, security notes, troubleshooting). The README keeps a quick start, the artifacts and links.
- The detailed reference that was the README moved, unchanged, to `docs/REFERENCE.md`.

### Fixed: a re-pair keeps the sensor's name; `-help` lists the subcommands

- `pair -repair` without `-name` or `SENSOR_NAME` now proposes the sensor's current name. Before, it proposed the host name, so an approval that left the name unchanged renamed the sensor. A name given with `-name` or `SENSOR_NAME` still wins.
- `-help` now lists the `pair`, `policy` and `tools` subcommands before the flags.

## [v0.18.0] — 2026-10-13

### Added: nuclei keeps to a job's web scope on a confined sensor

- nuclei declares `features.web_scope`. A vuln.templates job on a host where the tenant excluded a path no longer fails with "nuclei does not keep to a web scope" on a sensor whose tool sandbox confines the network (`SENSOR_SANDBOX_NETWORK`, the container started with `docker/seccomp/sensor.json`). The task's forwarder reads every request, HTTPS included, and refuses each one outside the scope, redirects included; nuclei never reaches an excluded path.
- A web-scoped nuclei run always uses the forwarder's relay as its proxy, runs no headless browser, and leaves out ssl, tcp, javascript, websocket, headless, code, whois and file templates, which the forwarder cannot read as HTTP or would answer for the target.
- On a sensor that does not confine its tools' network, such a job fails before nuclei runs, with "nuclei keeps to a web scope only in a tool sandbox that confines its network". To run these scans, start the sensor container with the seccomp profile in `docker/seccomp`.

## [v0.17.0] — 2026-10-12

### Upgrade notes: every sensor setting is SENSOR_-prefixed; old names stop the sensor

- `API_URL` → `SENSOR_API_URL`, `API_KEY` → `SENSOR_API_KEY`, `REGION` → `SENSOR_REGION`, `PLATFORM_KEY_AUTORENEW` → `SENSOR_KEY_AUTORENEW`.
- `AGENT_ID`, `AGENT_NAME`, `AGENT_ALLOW_PRIVATE_TARGETS` are no longer read as aliases; `OPENCTEM_SDK_ALLOW_PRIVATE_TARGETS` is gone. `SENSOR_ALLOW_PRIVATE_TARGETS` is the one switch for private scan targets (the SDK egress switch no longer widens targets).
- The sensor refuses to start (exit 2) while a removed name is set and names its replacement. **Rename them in your `.env`, compose file, systemd unit or Helm values before upgrading.** Install snippets from a platform that advertises this release use the new names.

### Changed: the default (platform) image is distroless, a third smaller, without Python, git or a shell

- `ghcr.io/openctemio/sensor:<version>` (the `-default` platform image) is now
  built on `gcr.io/distroless/base-nossl-debian13` (glibc, CA certificates,
  time zones) instead of `python:3.12-slim`. It holds the daemon, nuclei and
  the recon tools (subfinder, dnsx, naabu, httpx, katana) and the baked
  nuclei-templates, and nothing else: no Python, no git, no apt/dpkg, no
  shell. amd64: 216.8 MB compressed / 679 MB unpacked before, 145 MB / 460 MB
  after; HIGH/CRITICAL advisories in OS packages 59 to 0.
- Same runtime user (uid/gid 999, now given numerically so Kubernetes
  `runAsNonRoot` can verify it), paths, environment, entrypoint and command:
  an existing data volume stays readable.
- Debugging: there is no shell to `docker exec` into; use `docker debug` or
  `kubectl debug --target=<container>` (an ephemeral container), or run the
  image's own binaries with `--entrypoint`.
- Building the default image no longer installs the CI tools (semgrep,
  betterleaks, trivy) only to discard them: nuclei and the recon tools have
  their own stage, and the full image adds them to the CI tools.

### Changed: the -nuclei and -trivy images are distroless

- `sensor:<version>-nuclei` and `sensor:<version>-trivy` are built on
  `gcr.io/distroless/static-debian13`. They contain only the sensor, the tool
  (static Go binaries), the baked nuclei-templates or trivy DB, CA certificates
  and time zones: no shell, no git, no apt/dpkg. Same uid/gid (1001), `HOME`,
  working directory (`/github/workspace`), environment, entrypoint and command.
  The amd64 nuclei image goes from 119.5 MB to 61 MB compressed.
- Neither image ever ran git: the sensor and both tools read the workspace
  directly. `-betterleaks` (whose history scan runs `git log`) and `-semgrep`
  (Python) keep their Debian bases.
- These are daemon and scanner images, not CI job images: a CI system that runs
  job scripts inside the image (GitLab `image:`) needs a shell. Use
  `ghcr.io/openctemio/ci` for that. To debug, use `docker debug` or
  `kubectl debug`.

## [v0.16.0] — 2026-10-11

### Security: sensor binaries are built with Go 1.26.9

- The five image builders were pinned to a Go 1.26.8 image, so released sensor binaries lacked the Go 1.26.9 `net/http` fixes that govulncheck reports as reachable from sensor code (GO-2026-6611, GO-2026-6612, GO-2026-6613, GO-2026-6617 and others). The builders now use `golang:1.26.9-alpine` (pinned by digest) and `go.mod` names `toolchain go1.26.9`, so local builds and govulncheck use the patched standard library too.

### Upgrade notes: one data volume at /var/lib/openctem

- The install templates now mount ONE volume at `/var/lib/openctem`,
  holding `state/` (identity), `outbox/` (undelivered results) and
  `content/` (the scanner cache): one volume, one backup target. A sensor
  with a volume on each of the three directories keeps working unchanged;
  README "Data volume" has the steps to move to one volume and the backup
  command.
- The images no longer declare `VOLUME` on `/var/lib/openctem/outbox` and
  `/var/lib/openctem/content`: those anonymous volumes would shadow the
  subdirectories of a volume mounted at `/var/lib/openctem`. A container run
  with no volume for the outbox no longer gets an anonymous one: mount the
  data volume (the sensor warns at start when the state or outbox is not on
  a volume).
- `SENSOR_STATE_DIR`, `SENSOR_OUTBOX_DIR` and `SENSOR_CONTENT_DIR` stay as an
  advanced override (e.g. the content cache on other storage).

## [v0.15.0] — 2026-10-11

### Added: protocol v3 gRPC on the platform's own port (no extra port)

- The gRPC binding offers the ALPN id `openctem-sensor/3` (sdk-go `client.SensorALPN`). A platform whose gateway routes that id (openctem api RFC-059 T16) serves gRPC with mutual TLS on the same port 443 as the web UI, also when it is reached by an IP address or a single host name. Nothing to configure on the sensor: it uses the `grpc_alpn_endpoint` the platform's hello names, and keeps the HTTPS binding where the platform offers none.

### Changed

- sdk-go v0.21.0.

### Fixed: a platform restart no longer drops the sensor from protocol v3 to v2

- sdk-go keeps a working v3 binding when the platform does not answer a
  negotiation (a restart, a gateway 502) and retries after about 30 seconds;
  a sensor with no binding yet reports `platform_unreachable`.

## [v0.14.0] — 2026-10-11

### Behaviour change: nuclei's rate adapts per host, and unresponsive hosts are coverage gaps

- A confined nuclei run passes its effective rate limit (the scan's
  `rate_limit`, lowered by scan windows, program rules and the local policy's
  `rate.max_rps`, capped at `SENSOR_NUCLEI_MAX_RATE_LIMIT`) to the task
  forwarder as the ceiling of its adaptive per-host rate: each host starts
  lower, backs off on 429/503, resets and timeouts, and never exceeds the
  ceiling. nuclei is not restarted to change its rate.
- nuclei runs with `-mhe 30` (the bounds table's per-host error budget). A
  host nuclei skips as unresponsive, and a host the forwarder's breaker gave
  up or that blocked the scan, no longer reads as "no findings": the command
  completes with partial coverage and its result lists the host under
  `coverage_gaps` with the reason (`breaker_open`, `rate_floor`, `blocked`).

## [v0.13.0] — 2026-10-11

### Security: a sensor with an API key moves to a key-bound identity by itself

- With sdk-go's self-binding, a sensor started with `API_KEY` makes its own Ed25519 key, binds it once (the platform retires the API key) and signs every request from then on, which also lets it use sensor protocol v3. `SENSOR_KEY_BIND=off` keeps the API key. Back up the state directory: it then holds the sensor's only credential.
- Protocol v3 remembers a failing gRPC binding (back-off from 30 minutes to 4 hours) and never falls back on an identity refusal.

## [v0.12.0] — 2026-10-11

### Security: built-in tools work under network confinement; a seccomp profile that allows it

- Where the sandbox confines a task's network (sdk-go `executor.Config.ConfineNetwork`, api RFC-060), the task's only way out is its forwarder, and the built-in wrappers point their tools at the relay (`OPENCTEM_EGRESS_PROXY`):
  - nuclei, httpx, katana and subfinder through `-proxy`;
  - naabu runs its connect scan through the relay's SOCKS5;
  - dnsx and naabu use the relay as their resolver, since a confined task reaches no other.

  Outside confinement nothing changes.
- One-shot runs read `SENSOR_SANDBOX_NETWORK=auto|required|off` (default `auto`) next to `SENSOR_SANDBOX`, as a daemon does.
- `docker/seccomp/sensor.json`: Docker's default seccomp profile plus `clone`/`unshare` with namespace flags, which confinement needs. See `docker/seccomp/README.md` for `docker run`, Compose and Kubernetes. The tools themselves still cannot create namespaces (the sensor's per-task filter refuses it).
- sdk-go pinned to its `main` commit `9f08dc1` (network confinement in the executor and the tool host, sdk-go#212 and #213).

### Security: the outbound-only rule is enforced by tests; the webhook collector is removed

- A sensor never accepts inbound connections: all control flows over the connection it opens to the platform (api RFC-040 §11.1). New tests fail the build when the sensor binary:
  - links a package that serves over HTTP (`net/http/pprof`, `promhttp`);
  - calls a network listener outside a reviewed allow list (the per-task relays on loopback inside a private network namespace, and the egress forwarder Unix socket).
- The image smoke test fails when an image exposes a port.
- The `webhook` collector is removed. It could listen on `:8080` without a secret, although nothing started it. A configuration that names it now fails with "collector \"webhook\" was removed: sensors accept no inbound connections".

### Security: every bundled tool binary is pinned by hash; images carry an SBOM and provenance

- trivy and nuclei were checked only against the checksums file of the same GitHub release, which is trust-on-TLS: a replaced release asset with a matching replaced checksums file would have been installed. Their archive SHA-256 per architecture is now pinned in the Dockerfiles (`TRIVY_SHA256_*`, `NUCLEI_SHA256_*`), as betterleaks and the recon tools already were.
- semgrep and its whole dependency set install with `pip install --require-hashes --no-deps` from `docker/semgrep-requirements.txt`, the same lock the openctemio/ci images use. pip itself comes from `docker/pip-requirements.txt` (hash-pinned). `docker/semgrep-constraints.txt` (versions only, no hashes) is removed. The build checks the installed pip and semgrep versions.
- Each published image now carries a BuildKit SBOM and a build provenance attestation (`provenance: mode=max`, `sbom: true`), as the ci images do.
- Upgrade notes: bumping trivy, nuclei or semgrep now means bumping the pinned hashes, or re-locking the requirements file, in the same change.

### Security: port- and path-limited targets enforced by the task sandbox

- A sensor whose tools run out of process in a sandbox that confines their network advertises `scope.limits@1` in its manifest. The platform then sends it crawler, template and top-ports jobs on targets that only port- or path-limited scope entries cover, with the limits in the signed job (sdk-go `pkg/scopelimit`).
- The limits come from the verified signed statement only. The task's forwarder refuses other ports of a limited host and every HTTP request outside the path prefixes, terminating TLS. A job with limits is refused for a tool run in the sensor process (`SENSOR_TOOL_RUNTIME=in-process`), a recon tool not on the tool contract, a raw-socket naabu scan, or a sandbox without network confinement.
- The tools are also told to keep inside: naabu scans the limited ports instead of its top-N list, and katana crawls under the limited path prefixes. Enforcement does not depend on these flags.
- sdk-go bumped for `pkg/scopelimit`, the statement limits and the forwarder's path guard.

### Security: new pairings fail closed without a local policy and pin the platform's TLS identity

- The sensor is built with an sdk-go that brings these changes:
  - **No policy, no network jobs (new pairings).** A sensor paired by this release refuses jobs with network targets, custom templates or out-of-band callbacks until a local policy is installed (refusal `no_local_policy`). `SENSOR_REQUIRE_LOCAL_POLICY` overrides this.
  - **Built-in deny list without a policy.** Without a policy, the built-in deny list (loopback, link-local and metadata, private ranges unless allowed) now applies on every target check.
  - **Platform TLS pin.** Pairing pins the platform's TLS identity. Platform requests then refuse any other certificate authority, with no fallback to the trust store. The v3 gRPC certificate authority is kept and replaced only over a pinned channel, and a certificate failure is never answered by falling back to another transport.
  - **Posture reporting.** The sensor reports its posture: local policy required, platform pin, sandbox and network confinement. The platform flags unhardened sensors from it.
  - **SSRF guard.** The guard also refuses the NAT64, 6to4 and Teredo ranges.
  - **Organization HTTP policy.** The organization's HTTP policy narrows the requests of tools.
- **Upgrade note:** sensors paired before this release keep their behavior: no policy required and no pin. To harden one, pair it again, or set `SENSOR_REQUIRE_LOCAL_POLICY=true` and `SENSOR_CA_FINGERPRINT`. A sensor that already holds a gRPC certificate authority refuses a different one sent over HTTPS; pair it again after a deliberate change of the platform's sensor CA.

### Security: signer keys rotate through an offline root; custom templates are trusted through the signed job

- The sensor is built with an sdk-go that can pin the installation's offline job-signing root (api RFC-040 P1.5). Pairing pins the root of the key set the platform serves, or the network owner sets the new `SENSOR_JOB_SIGNING_ROOT`. Job signatures are then accepted only from keys in the current root-signed key set, which is versioned, expires within 30 days and cannot be rolled back (`<state dir>/job-signing-keyset.json`). Signer keys rotate or are revoked without pairing again. With a root pinned and no valid key set, signed jobs are refused with rule `job_keyset`.
- The signed job now lists the SHA-256 of every custom template it carries. The platform's signer lists only templates approved in its scope ledger (api RFC-040 P2). A sensor that verifies signed jobs runs such templates without `SENSOR_TEMPLATE_SIGNING_KEYS`. That setting is now only a fallback for sensors without signed jobs, planned for removal. The local `allow_custom_templates` gate still applies.
- See "Signed jobs" and "Nuclei template trust" in the README.

### Security: sensors verify the platform's signed jobs before they run them

- The sensor is built with an sdk-go that verifies the job signer's signature on every command right after its claim, before the local policy, the command gate and the tool (api RFC-040 §5.6). A command with a bad signature, or one that arrives unsigned while signed jobs are required, is failed with refusal rule `job_signature` and never runs.
- Pairing pins the signer keys the platform's hello lists (`identity.json` `job_signing_keys`). A sensor paired with a platform that signs jobs requires signed jobs.
- New settings: `SENSOR_JOB_SIGNING_KEYS` (key ids or base64 Ed25519 keys) and `SENSOR_REQUIRE_SIGNED_JOBS`. See "Signed jobs" in the README.
- Posture reports `jobs.signed`.
- **Upgrade note:** sensors paired earlier are unchanged. To require signed jobs on one, set `SENSOR_JOB_SIGNING_KEYS` to the signer's key id (`openctem-signer pubkey`) and `SENSOR_REQUIRE_SIGNED_JOBS=true`, or pair it again. Keep `<state dir>/job-signing-seq.json` on the persistent state volume.

### Upgrade notes

- A sensor with a root pinned needs the platform to keep a current key set deployed. An expired key set makes it refuse every signed job until a new one is served. Keep `<state dir>/job-signing-keyset.json` on the persistent state volume.
- A sensor on an older release that verifies signed jobs refuses statements that list templates, so jobs with custom templates fail on it until it is upgraded.

### Added: passive lookup tools rdap and asn; dnsx declares the resolver network

- `rdap` (implements `lookup.rdap@1`, T0): the registrar, registrant organization and country, name servers, registration, expiry and change dates and status of a root domain, from the RDAP service of its registry found through the IANA bootstrap (`data.iana.org/rdap/dns.json`), and from the registrar RDAP service the registry links to (`follow_registrar`, default on). Reported on the domain (`technical.domain`, `whois`).
- `asn` (implements `lookup.asn@1`, T0): the origin autonomous system, holder, country and announced prefixes of an address or network, from the public-domain IPtoASN dataset (PDDL 1.0, `iptoasn.com`), downloaded at most once a day; every lookup is then local. With `include_announced` (default off) the other ranges of the same system are reported as networks, at most `max_ranges` (default 100).
- Both are compiled in (no binary to install), run out of process in the task sandbox with `network: egress-proxy`, and every daemon reports them.
- Security: requests are https only and never go to a task target or a host under one, a redirect included; per-target answers are never cached, only the public bootstrap file and dataset (in `SENSOR_STATE_DIR/lookup-cache/`, 0700); RDAP servers get at most one request per second and Retry-After is honoured once; answers are size-bounded and checked (an answer for another domain is refused). Only the registrant organization and country are kept: no person name, e-mail, phone or street address.
- dnsx declares `network: resolver` (descriptor 2.1.0): DNS questions about its targets and no connection. Under network confinement its forwarder refuses every connection.
- sdk-go pinned to `0fb3365` (network `resolver`, sdk-go#234) and ctis to `e73d19f` (`lookup.rdap`, `lookup.asn`, ctis#47).

### Added: sensor protocol v3 (gRPC over mutual TLS, HTTPS fallback)

- A paired sensor speaks protocol v3 when the platform serves it (openctem api RFC-059, sdk-go `client.EnableTransportV3`): gRPC over mutual TLS with a 7-day client certificate for its own key, pinned to the platform's sensor CA; HTTPS with signed requests where gRPC is blocked (the reason is shown on the platform's Sensors page); protocol v2 against a platform without v3. Jobs are pushed over the control stream instead of waiting for the next heartbeat.
- `SENSOR_TRANSPORT=auto|grpc|https|v2` (default `auto`). Bearer-key sensors stay on v2.
- The identity directory (signing key, certificate, pinned CA) is a protected path of the tool sandbox.

### Changed: sdk-go v0.19.0

- The sensor builds against the released sdk-go v0.19.0 instead of a pseudo-version.

### Fixed: a retest during a template install no longer reads "not installed"

- A nuclei retest or validation that started while the sensor was still
  installing its first nuclei-templates release looked its template up in an
  empty set and ended inconclusive with "not installed". The lookup now waits
  for that install, bounded by the command's own deadline, and uses the
  release it installed. Lookups during a later refresh keep the release they
  took: the swap is atomic and a held release is never removed.
- A template lookup that failed (`nuclei -tl` timing out or exiting non-zero,
  for example while the sensor validates a new release) now says the lookup
  failed instead of "not installed". The outcome is still inconclusive.

### Documentation

- The README is corrected against the code: the default image carries nuclei and the recon tools (not semgrep, trivy and betterleaks), there is no `ci` image variant, `-output` writes the CTIS reports only with `-json`, and the sensor speaks protocol v2 only. It now documents the pairing, proxy, CA and runtime settings, and absorbs `docs/QUICK_START.md`, which is removed.
- A `SECURITY.md` says how to report a vulnerability (security@openctem.io).

### Documentation: links checked in CI

- `docs/LOCAL_POLICY.md` links RFC-040 on the openctem `develop` branch (the
  `main` link was a 404).
- CI checks every docs.openctem.io and GitHub file link in the repository
  (`scripts/check_docs_links.py`, job "Docs links").

## [v0.11.0] — 2026-10-07

### Security

- Hostile scanner output is parsed by one fuzzed library with input, depth, record and text limits, instead of four hand-written converters.
- Credentials a nuclei match carries are masked in every field of the finding and of its asset: user info in a URL, and sensitive query parameter values such as `?api_key=`.
- Request and response bodies are not read.
- Raw secret values reach no field of a report. Tests assert this for betterleaks, trivy and nuclei.
- A code report the sensor cannot file on a repository is refused (`ErrNoAssetForFindings`). It is never filed on a placeholder asset.

- Each schema lives only in the tool's descriptor, so the schema the platform validates against and the one the sensor applies cannot drift.
- Values come from closed sets or tight patterns, so none can become a flag:
  - source names are letters and digits;
  - record types, codeql languages and trivy frameworks are enums;
  - ports are digits, `-` and `,`.
- The sensor checks each value again before mapping it, and refuses settings resolved against another schema.
- A capability param that a tool cannot honor still fails the job: nothing is dropped silently.

- An invalid descriptor compiled into the sensor stops it at start. Invalid means:
  - an unknown key;
  - a capability outside the taxonomy;
  - a tier below a capability's floor;
  - an input or output the capability does not allow.
- A capability job never runs with a setting the tool cannot honor. Each of these fails the job:
  - a param the descriptor does not map;
  - a value outside the capability or the tool's schema;
  - a param that contradicts the scan's own setting;
  - a tool above the job's tier ceiling.
- A scanner that is not on the contract fails a capability job instead of ignoring its params.

### Security: nuclei evidence is kept raw with credentials marked; retests prove a fix

- The sensor speaks CTIS 1.6.
- **Nuclei findings carry typed evidence.** Each finding carries the matched request and response, the curl command and the extracted values as `evidence_items`, raw, with every credential (Authorization, Cookie, Set-Cookie, credential query values) marked sensitive. The platform masks marked values for display and reveals them only to authorized users. Outside the evidence, no credential reaches the report: the web location (`finding.web.url`) keeps parameter names and drops every query value.
- **Retests and re-verification run nuclei with `-ms`.** A template that ran and did not match returns the attempt's HTTP exchange as the proof of the fix. A template whose requests failed is inconclusive, with an error class that never quotes the URL. Each verdict carries the `template_digest` of the template that ran.
- The re-verification run is never verbose: the raw request and response never reach the logs.
- katana reports CTIS 1.6 `endpoints` besides its `discovered_url` assets (descriptor 2.1.0 declares `endpoint`).

- nuclei masks Authorization and Cookie values itself (`***`) and cannot be told not to, so those two headers are never revealable on nuclei evidence; every other credential in the exchange arrives raw and marked.

### Security: katana keeps to the job's web scope

- A job can carry a web scope: hosts, path prefixes, deny paths and methods (sdk-go `pkg/webscope`). katana declares `features.web_scope` (descriptor 2.1.0) and maps the scope onto its flags:
  - each deny path becomes an out-of-scope regex (`-cos`) that matches it in any case and percent-encoded, with repeated slashes or a backslash;
  - path prefixes and hosts become an in-scope regex (`-cs`);
  - the crawl stays on the target's host (`-fs fqdn`) with redirects off;
  - form filling is off unless the scope allows POST.
- The results are filtered with the scope again before they are reported.
- A real katana crawl of a site that links to `/admin` and `/logout` (plain, dot segments, upper case, percent-encoded, a form and a script `fetch`) made no request to either. Without the scope, the same crawl requested both.
- A job with a web scope fails for a recon tool that cannot keep to one (every tool but katana), and an invalid scope fails the job. Neither runs without the scope.

### Security: a secret scanner's raw match no longer survives in the title or other fields

- The betterleaks and trivy parsers mask the raw secret, the match line and each secret-looking word of the match in every field of a secret finding. This covers the title, message, description, the `commit_message` property, tags and fingerprints, not only the snippet. Before, a rule description or a commit message that repeated the secret carried it to the platform.
- sdk-go is re-pinned: the tool runtime's output checks apply the same rule to every out-of-process tool, and the importers mask secrets in every field.

### Security: re-verify results no longer carry the credentials of the matched URL

- A nuclei re-verify (validate) result put the raw `matched-at` URL into its `MatchedAt` and its summary, which the platform shows as the retest reason. A credential in that URL, such as an `api_key` query value or user info, reached the platform. Both now use the redacted URL, as the evidence already did.

### Upgrade notes

- Nuclei findings move their URL from `location.path` to `finding.web.url`, and a URL's query values are dropped (names kept). Fingerprints of findings on URLs with user info, a query or a fragment change once.
- A retest `fixed` verdict needs the attempt's exchange (sdk-go). A nuclei retest whose run gave no exchange is `unverifiable` instead of `fixed`.

- The sensor now pins sdk-go and ctis `main` (CTIS 1.5). Reports are stamped `"version": "1.5"`, with no new member: CTIS 1.4 receivers read them unchanged.
- The older capability words (`portscan`, `dast`, `validate:nuclei`, `retest:<tool>`, ...) are still reported, because the platform routes by them until it routes by capability ids. They will be removed then.

### Behaviour change: `*.domain` in the local policy covers the domain itself

- A `targets.allow` or `targets.deny` entry `*.example.com` now covers `example.com` and every name below it. It used to cover only the names below. This is how the platform reads a scope pattern (api RFC-054 §4.1), so the sensor and the platform agree on what `*.example.com` means.
- To keep the apex out of an allow wildcard, add `example.com` to `targets.deny`. A deny wildcard now refuses the apex too.
- Entries and targets compare case-insensitively, without a trailing dot, in IDNA ASCII form.
- Needs sdk-go with the matching change (sdk-go #192).

### Behaviour change: one refused target no longer fails a scan job

- A scan target the local policy refuses, or cannot check, is skipped, and the job runs on its other targets. "Cannot check" means the name does not resolve or the target is a wildcard pattern. The job completes as partial and lists every skipped target with a reason: `unresolvable`, `wildcard_pattern`, `denied_by_policy` or `invalid_target`. The platform shows "Completed with N targets skipped".
- The job still fails, with the list, when every target is refused or when the single target of a single-target tool is refused. Retest and validation jobs are still refused whole.
- An address the policy cannot check is never scanned.
- The task log now shows the sensor's own lines: received, the policy check and each skipped target, the outcome, and a hand-back to the platform. A job refused before any tool started has a log saying why.
- `sensor policy explain` prints the per-target reason, for example `rule targets (unresolvable)`.

### Removed

- The sensor's own converters: `internal/scanners/{nuclei,semgrep,trivy,betterleaks}/parser.go` and `nuclei/report_parser.go` (about 1,700 lines with their tests).
- The raw-output decoders the scanners use for their own status (`ParseJSONBytes`, the nuclei validation result lines) stay.

### Removed: CI mode (moved to openctemio/ci)

- CI scanning moved to openctemio/ci: the `openctem-ci` binary, the
  `ghcr.io/openctemio/ci-<tool>` and `ghcr.io/openctemio/ci` images, the GitHub
  Action and reusable workflow, and the GitLab templates. They report with the
  CI job's OIDC identity and ask the OpenCTEM gate.
- Removed from the sensor: the CI run (OIDC exchange, central gate), the local
  gate (`-fail-on`), pull request comments (`-comments`), CI detection
  (`-auto-ci`), changed-files scans, SARIF output (`-output-format`), the
  `ci/` templates, the `ci` and `ci-cached` Dockerfile targets and the
  `sensor:*-ci` image, and `scripts/pin-ci-images.sh`. A one-shot run in a CI
  job prints where CI scanning went.
- The default (platform) image no longer carries semgrep, betterleaks or trivy
  (nuclei and the recon tools stay); a daemon that runs them uses the per-tool
  images `sensor:*-semgrep`, `*-trivy`, `*-betterleaks`.
- **Upgrade note:** pipelines that use `openctemio/sensor/ci/...` or
  `ghcr.io/openctemio/sensor:*-ci` move to openctemio/ci (`uses:
  openctemio/ci@v0.3.0`, or `include:` its GitLab templates) and replace the
  `API_KEY` secret with a CI trust configuration in OpenCTEM.

### Added: settings for subfinder, dnsx, httpx, katana, codeql, trivy and betterleaks, mapped from the capability params

- Seven tools gain a settings schema in their descriptor (`tool.yaml`), each applied to one fixed flag or field. The capability standard params map onto them:
  - subfinder (`discover.subdomains@1`):
    - `sources` → `-sources`;
    - `recursive` → `-recursive`;
    - `max_results` keeps at most N names per root domain.
  - dnsx (`resolve.dns@1`):
    - `record_types` → `-a`, `-aaaa`, `-cname`, `-mx`, `-ns`, `-txt`;
    - `wildcard_filter` → `-auto-wildcard`.
  - httpx (`probe.http@1`):
    - `ports` → `-ports`;
    - `follow_redirects` → `-follow-host-redirects` (same host only);
    - `tech_detect` → `-tech-detect`;
    - `tls_grab` → `-tls-grab`.
  - katana (`crawl.web@1`):
    - `depth` → `-depth`;
    - `js_parse` → `-js-crawl`;
    - `max_urls` keeps at most N URLs per start URL.
  - codeql (`sast.code@1`): `languages`, exactly one, → `--language`.
  - trivy:
    - `dev_deps` (`sca.deps@1`) → `--include-dev-deps`;
    - `os_pkgs` (`container.image@1`) → `--pkg-types os,library` or `library`;
    - `frameworks` (`iac.misconfig@1`) → `--misconfig-scanners`.
  - betterleaks (`secrets.code@1`): `history` → `betterleaks git` instead of `betterleaks dir`. This needs the `.git` directory in the scan root, and a scan without it fails rather than reporting nothing.
- semgrep `languages` is not mapped: semgrep cannot restrict a rule-config scan to one language (`--lang` works only with `-e`). A job that sets it fails instead of running every language.

### Added: every built-in tool is described by an embedded tool.yaml that names its capabilities

- **Descriptors.** The 11 built-in tools (subfinder, dnsx, naabu, httpx, katana, nuclei, nuclei-validate, semgrep, codeql, trivy, betterleaks) are each described by a `tool.yaml` embedded in the binary (OpenCTEM Tool Contract v1). The Go literals are gone.
  - Each descriptor names the capabilities the tool implements: `subfinder` → `discover.subdomains@1`, `dnsx` → `resolve.dns@1`, `naabu` → `scan.ports@1`, `httpx` → `probe.http@1`, `katana` → `crawl.web@1`, `nuclei` → `vuln.templates@1`, `semgrep` and `codeql` → `sast.code@1`, `trivy` → `sca.deps@1`, `container.image@1` and `iac.misconfig@1`, `betterleaks` → `secrets.code@1`.
  - Each descriptor also carries its engine, its presentation and its batch shape.
  - The adapter versions are now 2.0.0.
- **Single schema source.** naabu's and nuclei's settings schemas are read from their descriptors, so the schema scans are validated against and the contract cannot drift.
- **Capability jobs.** The sensor runs capability jobs (sdk-go `core.CapabilityScanner`):
  - the job's standard params are mapped onto the tool's settings by the descriptor (naabu: `ports`, `top_n` → `top_ports`, `rate`; nuclei: `severity`, `tags`, `exclude_tags`);
  - the job's tier ceiling is enforced;
  - the runtime checks the output against the capability's contract and stamps the capability in the provenance.
- **Manifest.** The sensor manifest reports each tool's full descriptor by digest, and the tool's capability ids next to its older capability words.
- `tools manifests` prints each tool's capabilities.

### Added: trivy builds software bills of materials (`sbom.generate@1`)

- trivy now implements the `sbom.generate@1` capability (descriptor version 2.1.0). An SBOM job lists every package of a repository or image (`--list-all-pkgs`) and runs only trivy's license scanner, so no vulnerability matching happens and no vulnerability database is needed. Packages are reported as CTIS dependencies with name and version.
- The `dev_deps` param includes development dependencies.
- Other trivy capabilities run as before. The platform routes `sbom.generate@1` once its catalog marks the capability as routed.

### Changed

- sdk-go is pinned to the commit with per-target admission (sdk-go #191).

### Changed: CI refuses openctemio dependencies pinned off main

- A new CI job fails when `go.mod` pins sdk-go or ctis to a commit that is not
  on that repository's `main` branch. A feature-branch pin breaks once the
  branch is squash-merged (the commit then exists on no branch), and a release
  built from it cannot be reproduced.

- Re-pins sdk-go from `3e8d221` (a branch commit of sdk-go #192, squashed on
  main as `3883b87`) to `3883b87`: the same change, now on main.

### Changed: the nuclei finding check declares verify.finding@1

- The nuclei finding check (`nuclei-validate`, descriptor 1.1.0) now implements `verify.finding@1` in retest mode, and no longer reports the old capability words (`validation`, `vulnerability_scanning`).
- It takes no `mode` param, so a job asking for another mode is refused.
- How it runs, and every field of its result (matched_at, matcher_name, severity, response excerpt, template digest, evidence items), is unchanged.
- Folding it into nuclei waits for the platform to route `verify.finding`.

### Changed: nuclei, semgrep, trivy and betterleaks output is read by ctis/importer

The sensor now reads the native output of these four scanners with `ctis/importer`: the same parsers every OpenCTEM component uses, fuzzed, size- and depth-limited, with a field mapping spec per format. The sensor adds only what it alone knows:
- the asset the scan ran on (the target, the repository it checked out, or the CI job's repository);
- the branch context;
- relative paths under the scan root;
- for nuclei, the template provenance it annotates each result with (`template_digest`, `template_path`).

Differences from the previous parsers:

- **Severity**
  - semgrep maps `ERROR` to high and `INFO` to low (was critical and info).
  - betterleaks rates AWS and GitHub keys critical.
- **Titles**
  - semgrep findings are titled with the rule's message.
  - betterleaks titles name the rule.
  - trivy vulnerability titles no longer repeat the CVE id.
- **Secrets**
  - Secret types use the CTIS vocabulary (`aws_key`, `generic_secret`, ...).
  - Masked values keep the first 4 characters of a value of 16 or more.
  - Secret findings have confidence 85.
- **Finding identities**
  - The fingerprints of trivy and nuclei findings are those of `ctis/fingerprint`.
  - nuclei findings are filed on the host they matched, not on the address the result resolved to, and an `http://...` value is no longer stored as a domain.
  - **The first scan after the upgrade reports these findings under new identities.**
- **Corrected output**
  - A nuclei result the old parser dropped is now reported.
  - trivy no longer invents a PURL (`pkg:deb/...`) for packages whose output names none, and no longer uses the image name as a file path.
- **Behaviour**
  - Templates tagged `misconfig` are reported as vulnerabilities, as nuclei classifies them.
  - A nuclei result that names no host is skipped; output in which no result is usable fails the command.

### Fixed

- dnsx no longer claims `host` targets, and katana no longer claims domain and host targets. The capabilities they implement do not take them, so the platform never sends them.

### Fixed: tool and validation lines reach the command's log on the platform

- Every scanner ran on the sensor's own tool host, which had no log sink, so no tool line ever reached the platform: tasks showed an empty log.
- The host now ships through the SDK's command log (`kit.ToolLogSink`):
  - each tool's lines;
  - "Tool <name> <version> started";
  - "Tool <name> finished: <status>", with the exit code, records, duration and error class.

  This covers scans, retests and re-verifications. Lines are redacted (credentials in headers, secret-named parameters, URL user info), bounded per command and batched.
- Validate jobs write "Validation started" and "Validation finished: <outcome>" to the command's log.
- Together with the SDK's own received, admission, refusal and outcome lines, every command now has a readable log.

## [v0.10.0] — 2026-10-07

### Security: CI templates run the sensor image by digest; the GitHub action verifies its signature

- The GitHub and GitLab templates in `ci/` pin every sensor image to a release by digest (`ghcr.io/openctemio/sensor:v0.9.1-<variant>@sha256:...`) instead of the moving `latest-*` tags. Each digest's cosign signature (keyless, issued to this repository's release workflow) was verified when it was pinned.
- `scripts/pin-ci-images.sh vX.Y.Z` resolves, verifies and re-pins the templates for a new release; it refuses a digest whose signature does not verify.
- The composite action (`ci/github/action.yml`) resolves `version` to a digest, verifies its signature (`verify_signature`, default on) and runs exactly that digest. Its `version` default is now a release tag instead of `latest`.
- `ci/README.md` documents verification with cosign v3 and how to enforce the gate (the templates start in rollout mode).

### Security: every task of a ported tool is admitted against the local policy

- Before a ported tool's child starts (httpx, nuclei, subfinder, dnsx, naabu,
  katana, trivy, semgrep and the next ports), the task is admitted against
  the sensor-local policy in force at that moment: the kill switch,
  `tools.allow` (by the tool's name or the name it is configured under, such
  as `trivy-fs`), every target against the target guard, and the run time
  cap. A refused target is removed from the task, so the tool never sees or
  reaches it, and the report lists it under `refused_targets`
  (`refused_by_policy`); a task with no target left fails. A `SIGHUP` reload
  applies to the next task.
- Tasks carry the mode the sensor runs in (daemon, or runner for a CI run).
- sdk-go is pinned to its current main (per-task admission in the tool
  runtime).

### Upgrade notes

- If you copied a template, replace its `latest-*` image references with the pinned digests, or run `scripts/pin-ci-images.sh` on your copy.

- A local policy that lists `checks.allow` must add `retest` for the sensor to accept retests (see `docs/sensor-policy.example.yaml`).

- Run an OpenCTEM API that serves sensor protocol v2 (every API since
  2026-10-02; the API removed protocol v1). Upgrade the API first if it is
  older.
- `SENSOR_PROTOCOL=v1`, `-protocol v1` and `server.protocol: v1` are refused at
  start-up: remove the setting (`auto` and `v2` are the same).

### Behaviour change

- A server-controlled daemon without `API_KEY` no longer exits with code 2:
  it pairs. Without `API_URL` it still exits with code 2.

### Behaviour change: the local policy admits each re-verification

- The re-verify target is admitted against the sensor-local policy in force
  before nuclei starts (kill switch, target rules), like every ported tool.
- `tools.allow` admits `nuclei-validate` exactly when it admits nuclei (by
  name, by the name nuclei is configured under, or by `nuclei-validate`). A
  policy whose `tools.allow` leaves nuclei out now refuses re-verifications.

### Removed: sensor protocol v1

- The sensor speaks protocol v2 only (sdk-go without the v1 fallback client).
  Against a platform that does not serve protocol v2 every call fails with
  "the platform does not serve sensor protocol v2" instead of falling back to
  the retired `/api/v1/agent/*` routes.

### Removed: the unused CodeQL SARIF parser

- `internal/scanners/codeql` no longer has its own SARIF parser (`Parser`, `ParseToCTIS` and the SARIF types): nothing called it, CodeQL output already went through the SDK SARIF parser. `assetctx.SARIFProvenance`, used only by it, is removed too.

### Deprecated: API keys in CI

- A one-shot run in CI with `API_KEY` and no OIDC identity prints a
  deprecation warning.

### Added

- **Setup & health checklist on the platform** (api RFC-033, config report).
  The daemon reports its preflight checks to a
  platform that lists the `config_report` feature (sdk-go config report):
  a tool that cannot run and why (missing or broken), a state directory
  that does not persist, scanners inheriting the proxy, an unreadable
  `SSL_CERT_FILE`, legacy names, and this sensor's own checks below. Only
  each setting's presence is reported, never a value. Every setting the
  sensor reads is declared, so an unknown `SENSOR_*` variable is named with
  a "did you mean" (`config.env_unknown`).
- **No more silent configuration mistakes.** An unknown key in the
  `-config` file (`max_job:` for `max_jobs:`), dropped silently before, is
  now a start-up warning with the key it was probably meant to be and a
  `config.file_unknown_key` check; a `${VAR}` whose variable is unset
  (expanded to an empty value) is a warning and a `config.file_unset_var`
  check; `-daemon` without `-enable-commands` (a daemon that never runs a
  platform scan) is a warning and `config.commands_disabled`; a retired
  scanner name (`gitleaks`) is `config.tool_retired`. The file still loads
  as before: none of these stops the sensor.

- httpx keeps what it learns about the server: the TLS
  leaf certificate (`-tls-grab`), the favicon hash (`-favicon`), the JARM
  fingerprint (`-jarm`) and the CDN/WAF in front (`-cdn`) are on by
  default and reach the platform. The certificate becomes a `certificate`
  asset linked from the HTTP service. `-asn` stays off by default: httpx
  looks ASNs up at ProjectDiscovery's API, which would send every scanned
  address to a third party.

### Added: CI jobs authenticate with their OIDC identity and follow the platform's gate (api RFC-051)

- With `-push` in a GitHub Actions job allowed `id-token: write`, or a GitLab
  CI job with an `id_tokens` variable (`OPENCTEM_ID_TOKEN`), and
  `OPENCTEM_TENANT_ID` set, the one-shot run exchanges the job's OIDC token
  for a run token (at most 15 minutes, one repository) instead of using
  `API_KEY`. No token is printed.
- After the scans it asks the platform's gate for the verdict, prints the
  blocking findings (file:line) and the run link, and exits 1 on `fail`.
  `-fail-on` only decides when the platform cannot be reached; without it an
  unreachable gate exits 2.
- Pull request runs compare findings with the default branch through the run
  (repository and base branch decided by the platform).
- CI templates (`ci/github`, `ci/gitlab`) grant or request the job's token and
  take the organization id; push no longer turns off without `API_KEY` when
  `OPENCTEM_TENANT_ID` is set.

### Added: every scanner runs in a sandbox

The daemon confines each tool run (sdk-go `pkg/sensorkit/executor`): a private
throwaway directory, resource limits (memory, processes, file size, open
files), no_new_privs, Landlock (writes only in its directory and the paths its
wrapper declares; no read of the sensor's credentials file, outbox and key,
local policy, `-config` file, Tenable.sc connector configuration), a seccomp
filter, and a non-dumpable sensor. `SENSOR_SANDBOX=auto` (default for the
daemon), `required`, `off`; one-shot runs sandbox only when it is set. Each
scanner declares what it writes (its report directory, nuclei's private
configuration, the CodeQL database). Checked with every bundled scanner in
the image: the same templates, assets and findings with the sandbox off and
required.

### Added: httpx and nuclei run out of process, on the tool contract

httpx and nuclei are ported to the tool contract (sdk-go `pkg/tool`,
docs/rfcs/sensor-sdk-v2.md). Each scan re-executes the sensor as
`openctemio-sensor __openctem-tool <name>` inside the task sandbox; the tool
runs there and speaks adapter protocol v1 to the sensor, which checks every
record again (CTIS validity, the tool's declared output types, record and
byte limits, control characters) and stamps the provenance
(`metadata.properties.provenance`: tool, adapter version, manifest digest,
sandbox status, task). The CTIS output is the same as before (golden tests
compare both paths). nuclei's interactsh token and proxy credentials reach
the tool as declared credentials only. The manifests are compiled into the
binary and reported to the platform by digest (`tools[].contract`);
`openctemio-sensor tools manifests [--json]` prints them.
`SENSOR_TOOL_RUNTIME=in-process` runs both tools in the sensor's process as
before (rollback switch).

### Added: local policy commands, SIGHUP reload, schema v2

- `openctemio-sensor policy validate|digest|explain|install`: check a policy
  with the sensor's own loader, print the digest the sensor reports, ask
  whether a job would be admitted and by which rule it is refused, and
  install a reviewed file (`--expect-sha256`, refused on a mismatch, an
  invalid policy, a symlink destination or a directory anyone can write;
  atomic 0644 write; `-pid` sends SIGHUP). Local files only.
- SIGHUP reloads the local policy. A file that does not
  load engages the kill switch until a later reload loads a valid one; the
  sensor never keeps the previous policy silently. The validating executor
  and the Tenable.sc scan executor follow the reload.
- Local policy schema v2 (sdk-go): every v1 key plus `managed.accept`; v1 is
  frozen. The sensor reports the schemas it reads.
- The absent-policy warning says what actually happens: jobs may enable
  out-of-band callbacks, and custom templates run only when
  `SENSOR_TEMPLATE_SIGNING_KEYS` is set.

### Added: the platform's retests of nuclei findings

- The sensor serves the platform's `retest` command for nuclei findings and advertises `retest:nuclei` (with `validate:nuclei`). In its sandboxed child, the `nuclei-validate` tool first checks each address with a TCP connect, then re-runs each finding's own template with the re-verification's safety flags (one signed template, destructive classes excluded, rate ceiling). A finding whose template matches again is `still_present`. One whose template ran against the reachable address and did not match is `fixed`. Anything else (an unreachable address, a template that is not installed or is excluded, a nuclei error) is `unverifiable`, never `fixed`. The platform closes or reopens findings from these verdicts.
- Every address passes the local policy (as for a scan) and the validate guard (no loopback, link-local or cloud-metadata target) before nuclei runs.

### Added: run one job and exit (-job, SENSOR_JOB_ID)

- `-job <command id>` (or `SENSOR_JOB_ID`) runs the one platform command with that id and exits: one sensor pod per job (Kubernetes Job). It implies `-daemon -enable-commands`, sets up as a daemon does, claims the command by id, runs it with every check a polled command gets, waits for its results to be delivered, and exits 0. It exits non-zero when the claim is refused, the job is not run (it is released for another sensor), or results are not delivered in time. Mount the outbox on a persistent volume for such pods.

### Added: pair the sensor instead of pasting an API key (api RFC-052)

- `openctemio-sensor pair [CODE]`: the sensor creates its own Ed25519 key
  (`<state dir>/identity/`, 0600 files in a 0700 directory) and prints a code
  and a fingerprint; an administrator compares the fingerprint and approves
  it under Sensors > Pair a sensor. With a code from "Expect a sensor" it
  attaches to that code instead. `pair -repair` replaces a lost or
  compromised key.
- A daemon started without `API_KEY` pairs on first start, then signs every
  request with its key. `SENSOR_CA_FINGERPRINT` and `SENSOR_PLATFORM_KEY`
  from the install snippet pin the platform at first contact (`API_URL` must
  then use a host name).

### Added: betterleaks and codeql run out of process, on the tool contract

- Dispatched betterleaks scans and codeql scans run in the task sandbox as
  `openctemio-sensor __openctem-tool <name>`, like trivy and semgrep: the
  report comes back as a checked artifact and the sensor parses it with the
  scan's asset, branch and commit as before (parity tests compare both
  paths). betterleaks declares no network at all.
- A configured CodeQL database path is resolved by the sensor and is the
  child's only extra write path.
- Both manifests are listed by `openctemio-sensor tools manifests [--json]`.

### Added: naabu and katana run out of process, on the tool contract

- naabu and katana join httpx, subfinder and dnsx: each scan runs in the
  task sandbox as `openctemio-sensor __openctem-tool <name>`, and the sensor
  checks and stamps every record. The CTIS output is unchanged (golden
  parity tests compare both paths).
- naabu runs as a TCP connect scan and declares no Linux capabilities (the
  sandbox grants none). A scan configured as a SYN scan, which needs raw
  sockets, stays in the sensor process as before. A scan's naabu settings
  (ports, rate, retries) are applied by the sensor before the child starts.
- Both manifests are listed by `openctemio-sensor tools manifests [--json]`.

### Added: nuclei re-verification runs out of process, on the tool contract

- A `validate` command that re-runs a finding's nuclei template runs in the
  task sandbox as `openctemio-sensor __openctem-tool nuclei-validate`, with the
  same safety flags as before (one signed template, one target, destructive
  tag classes excluded, rate ceiling). Outcomes, summaries, template digests
  and evidence are unchanged (parity tests compare both paths).
- `SENSOR_TOOL_RUNTIME=in-process` runs it in the sensor process again.
- The manifest is listed by `openctemio-sensor tools manifests [--json]`.

### Added: subfinder and dnsx run out of process, on the tool contract

- subfinder and dnsx are ported to the tool contract like httpx: each scan
  re-executes the sensor as `openctemio-sensor __openctem-tool <name>` in the
  task sandbox, and the sensor checks and stamps every record (declared
  output types, limits, provenance). The CTIS output is unchanged (golden
  parity tests compare both paths).
- The sensor reads its DNS resolvers (`SENSOR_DNS_RESOLVERS` or
  `/etc/resolv.conf`) and hands them to the child, so the tools still never
  use their built-in public resolver lists.
- Both manifests are compiled in and listed by
  `openctemio-sensor tools manifests [--json]`; `SENSOR_TOOL_RUNTIME=in-process`
  still runs them in the sensor process (rollback switch).
- Each ported tool now registers itself in its own package, so porting the
  next tool touches only that package.

### Added: trivy and semgrep run out of process, on the tool contract

- Each trivy and semgrep scan runs in the task sandbox as
  `openctemio-sensor __openctem-tool <name>`. The scanner's report comes back
  as a checked artifact (confined to the task directory, size and digest
  verified) and the sensor parses it with the scan's asset, branch and commit
  exactly as before, so the findings are unchanged (parity tests compare both
  paths).
- A report larger than 64 MiB now fails the scan instead of being ingested;
  `SENSOR_TOOL_RUNTIME=in-process` restores the previous path.
- Registry credentials (`TRIVY_USERNAME` / `TRIVY_PASSWORD`) and `SEMGREP_*`
  settings still reach the tools only through the scanner environment, never
  through the task.
- trivy reports list their capabilities in a stable order.
- Both manifests are listed by `openctemio-sensor tools manifests [--json]`.

### Changed

- httpx follows redirects on the same host only (`-follow-host-redirects`).
  It used to follow any redirect, so a scanned host could point the probe
  at another host.
- katana crawls the target host only (`-fs fqdn`, was `rdn`: every host
  under the registrable domain), and URLs on any other host are dropped
  from its results.

### Changed: built with sdk-go v0.18.0

- The sensor now pins the released sdk-go v0.18.0 (tool builder, retest
  command, per-command logs, run one job, SARIF through the ctis importer)
  instead of a pre-release commit.

### Changed: SARIF results convert through the ctis importer

- SARIF written by a scanner without its own parser (CodeQL in one-shot mode) and by tools on the tool contract (`output.format: sarif`) converts with the SDK's `core.SARIFParser`, which now runs on the ctis importer, the conversion the platform uses. The findings, their asset and the report branch are unchanged; the input gets the importer's hostile-input limits, and a user and password in a SARIF `versionControlProvenance` URL no longer reach the asset.

### Changed: built against the sdk-go importer release candidate

- The sensor builds against sdk-go `main` with `pkg/importtool` (the file importer as a parser-class tool) and the tool adapters running on `ctis/importer`. The sensor does not register the import tool yet: no runtime delivers task input files, so a registered parser would be inert.

### Fixed

- Recon tools (subfinder, dnsx, naabu, httpx, katana) run at the scan's
  rate limit (the command's `rate_limit`, capped by the local policy's
  `rate.max_rps`). It was dropped and every run went at the tool's default.

### Fixed: pin sdk-go v0.18.0

- go.mod pointed at an sdk-go branch commit that is not on sdk-go main (the SARIF importer change, squash-merged as sdk-go #187). It now requires the released sdk-go v0.18.0, which contains that change; behaviour is unchanged.

### Fixed: recon stays on the target's host and backs off when throttled

- katana runs with `-dr` (no redirects). Measured on katana v1.7.0 against
  two scratch hosts: with `-fs fqdn` alone, an in-scope link that redirected
  to the second host was still fetched there; filtering the results
  afterwards does not undo the request. In-scope links are still crawled.
- A scan's `rate_limit` and `concurrency` (capped by the local policy's
  `rate.max_rps`) only lower a recon tool's own limits: a scan asking for
  more than the tool's default no longer raises it, and `concurrency` now
  reaches the tool (`-threads` / `-c` / `-t`).
- A target answering 429 or 503 halves the rate of the job's later targets
  (down to 1 request/s) and waits 2 s, then 4 s, up to 30 s before the next
  one. The report says so: `target_throttled: true`, `throttled_targets`,
  `throttled_rate_limit`. No rotation or evasion.
- Extra args that would send a recon tool to other hosts are refused:
  `-fr`/`-follow-redirects`, `-fs`/`-field-scope`, `-cs`/`-crawl-scope`,
  `-ns`/`-no-scope`, `-dr`/`-disable-redirects` (any spelling).

## [v0.9.1] — 2026-10-05

### Fixed: dnsx, naabu and subfinder resolved through public resolvers; dnsx "completed, 0 records"

- dnsx, naabu and subfinder now run with `-r` set to the sensor's resolvers:
  `SENSOR_DNS_RESOLVERS` (new, IP or IP:port only), else the nameservers of
  `/etc/resolv.conf`. Before, dnsx and subfinder asked their built-in public
  resolvers (Cloudflare, Google, …) first, so every enumerated name went to
  a third party and names only the sensor's network knows did not resolve.
  naabu already passed `-sr` (v0.9.0) and now gets the
  same list.
- A dnsx run that resolves none of its hosts fails, naming the resolvers
  (`dnsx resolved none of the N host(s) through resolvers …`), instead of
  completing with 0 records. A job whose targets all fail is failed; one
  where some resolve completes and lists the others in `failed_targets`.

### Fixed: nuclei scans ran default-login and intrusive templates

A scan passed no `-etags`, so a default nuclei scan of a customer's host ran
the template set's default-login (credential guessing) and `intrusive`
templates; only managed template sets had the release's `.nuclei-ignore`
(`dos`, `fuzz`, `bruteforce`, …), and a scan could select `default-login` or
`bruteforce` in its `tags` setting (api RFC-036 T1).

- Every nuclei run now passes `-etags` with `intrusive`, `default-login`,
  `dos`, `fuzz`, `fuzzing`, `bruteforce`, `brute-force`, `local` and
  `txt-service`, plus the operator's and the scan's own exclusions: the
  sensor's own templates and custom templates, with or without managed
  content. Measured on nuclei v3.11.1, `-etags` drops a template however it
  was selected (directory, explicit `-t` file, `-id`, `-tags`).
- A scan whose `tags` setting names one of these classes fails with the
  reason (before: only `dos`, `fuzz`, `fuzzing`, `intrusive` were refused).
- `-itags` / `-include-tags`, which re-admit an excluded template, are
  refused in extra args.
- Re-verifications (`validate`) exclude `default-login` too.
- The `NewDAST` preset no longer selects `default-login`.
- `-disable-update-check` and `-disable-unsigned-templates` are unchanged.

There is no intrusive mode: it needs an approved, owner-ceilinged grant on
the command (RFC-036 T2), which does not exist yet.

## [v0.9.0] — 2026-10-04

### Fixed: nuclei ran without 262 templates, its release's exclusion list and its version

Every scan of the managed nuclei-templates set (v0.8.0, nuclei v3.11.1,
templates v10.4.9) logged `Could not read nuclei-ignore file` twice,
`Found 262 templates with runtime error` and `nuclei-templates version:
(unknown)`.

- **Root cause.** nuclei reads its templates directory, the release version
  and `.nuclei-ignore` from its own configuration directory, not from `-t`.
  The managed set was passed with `-t` from outside nuclei's configured
  directory, so nuclei refused every helper file the templates load
  ("access to helper file ... denied"; 261 payload wordlists and 1 helper in
  a pre-condition) and never ran those templates; the release's
  `.nuclei-ignore` was never installed, so the denial-of-service, fuzzing and
  brute-force templates it excludes ran by default.
- **Fix.** Each nuclei run over a managed set gets a private configuration
  directory (`XDG_CONFIG_HOME`, 0700, removed after the run) naming the set
  and its release, with the release's `.nuclei-ignore` plus the baseline
  tags `dos`, `local`, `fuzz`, `bruteforce`, `txt-service` (always excluded,
  even if a release drops one). The ignore file is read only as a regular,
  bounded file; entries outside the set are dropped. Re-verifications and
  the refresh check use the same configuration.
- **Coverage of a default scan** (critical/high/medium/low, signed only):
  7052 templates before, 7036 after: 18 restored (8 critical, 6 high,
  4 medium; the other 244 of the 262 are info-level technology detections
  that run when a scan includes info), 34 now excluded by the release's own
  list (23 fuzz, 7 dos, 1 bruteforce, 3 weak-matcher files). 0 runtime
  errors, 0 `[ERR]` lines.
- **Refresh gate.** A downloaded release must pass `nuclei -validate`
  (signed templates) for all but `SENSOR_CONTENT_NUCLEI_MAX_TEMPLATE_ERRORS`
  (default 10) templates, or it is refused and the current set stays.
- **A forced refresh of the installed content is no rollback** whatever
  dates the two copies carry.
- **No update checks at scan time.** Every nuclei scan runs with
  `-disable-update-check`, managed set or not (one-shot runs without managed
  content used to let nuclei check for and download templates).

### Added: a pinned, gated nuclei-templates release in the images; template digests on findings

- The `default`, `full` and `nuclei` images bake nuclei-templates v10.4.9,
  pinned with its archive SHA-256 and gated at build by
  `scripts/nuclei-templates-bake.sh` (validation with the pinned nuclei
  against `docker/nuclei-templates-allowlist.txt`, a scan run with the
  sensor's flags, the release's exclusion list). The `nuclei` image no longer
  runs `nuclei -update-templates` (an unpinned download) at build. The
  templates are root-owned and read-only to the sensor. CI checks that both
  Dockerfiles pin the same release, and the image smoke test checks the
  baked set as shipped.
- The sensor adopts the baked set as its managed content with its release,
  archive digest and release date (`openctem-templates-release.json`), so
  heartbeats and results name it from the first scan.
- Findings carry `template_digest` (`sha256:` of the template file that
  matched, read only inside the run's template directories) and
  `template_path`. Nuclei re-verifications report `template_digest`,
  `templates_version` and `templates_digest` in their evidence (a
  different digest makes a retest inconclusive).

### Added: Tenable.sc connector (api RFC-047)

- **Pull from Tenable.sc, keys stay on the sensor.** `connector_sync`
  commands read hosts, open and mitigated vulnerabilities (`/rest/analysis`
  `vulndetails`, incremental `lastSeen`/`lastMitigated` windows) and plugin
  metadata, and push them as CTIS reports (tool `tenable_sc`, coverage
  `incremental`, at most 2000 findings each) bound to the command. The
  sensor reports the tool `tenable_sc` when the connector is configured.
- **Owner-written config, fail closed.** `-tenable-sc-config`,
  `SENSOR_TENABLE_SC_CONFIG` or `/etc/openctem/connectors/tenable-sc.yaml`
  (or the `TENABLE_SC_*` shorthand) holds the URL, key files, CA file or SPKI
  pins and an allow-list of operations and repositories the platform cannot
  widen. No skip-verify option; redirects refused; loopback, link-local and
  metadata addresses refused; caps on response size, records, fields and
  request rate. See `docs/TENABLE_SC.md`.
- **Scan launch from OpenCTEM.** `connector_scan` commands create, launch and
  poll one Tenable.sc scan on checked targets with an allowed policy,
  repository and zone, push its results (coverage `full` only for a completed
  and imported scan, else `partial`) and delete the scan definition they
  created. Targets are refused unless they are single IPs, narrow ranges or
  host names outside loopback, link-local and metadata, within
  `max_targets_per_scan` and the sensor-local policy. Registered only when an
  instance allows `scan`.
- **Catalog for the platform.** `connector_sync` reports the repositories,
  scan repositories, policies and zones the owner allowed (ids and names).

### Security: sensor-local policy (api RFC-040 §5.7)

- **The network owner's policy is the last word.** A read-only file
  (`-local-policy`, `SENSOR_LOCAL_POLICY`, default
  `/etc/openctem/sensor-policy.yaml` when it exists) sets the targets
  (CIDRs, IPs, names, `*.domain`, allow and deny), private ranges, ports
  (named in targets or in a job's `ports` setting),
  tools, job types, custom templates, interactsh, rate, maximum run time and
  a kill switch. Every job is checked after the claim and before any tool
  runs (sdk-go `LocalPolicy.AdmitCommand`). Host names are resolved and
  every address must pass. A refused job is reported failed with
  `refused by local policy: <rule>: <detail>`. Nothing the platform sends
  widens the policy. Template and docs for the install dialog:
  `docs/sensor-policy.example.yaml`, `docs/LOCAL_POLICY.md`.
- **Fail closed.** A policy with an unknown key or a malformed entry, an
  empty or world-writable policy, or a configured path that does not exist
  stops the sensor (exit code 2).
- **Validate jobs too.** The safe-check connects only through the policy's
  guarded dialer: it dials the checked addresses and never resolves the name
  a second time. A nuclei re-verification runs at most at `rate.max_rps`.
- **Kill switch.** While `kill_switch_file` (or `SENSOR_KILL_SWITCH_FILE`)
  exists, the sensor claims nothing and stops running jobs. Heartbeats
  continue with the message "paused by local policy".
- **No policy, no change**: the sensor works as
  before, logs warnings and reports `local_policy: absent` to a platform that
  reads it. Custom templates and interactsh stay allowed there, with a
  warning. In a policy they are off unless it turns them on.
- `timeout_seconds` of a scan is capped at 24h.
- sdk-go pinned to the main commit with the local policy
  (openctemio/sdk-go#140, a pseudo-version until the next sdk-go tag).

### Fixed

- **A nuclei re-verify that did not run its template is inconclusive, never
  "not detected"** (#124). With nuclei 3.x the "is it installed" check
  counted the `Listing available nuclei templates for <dir>` header and said
  yes for every id, and a run whose selection kept no template (tagged
  `intrusive`/`dos`/`fuzz`/`brute-force`, unsigned, or missing) exits 1 with
  `no templates provided for scan`, which was read as "ran, no match". A
  retest could then close a live finding as fixed. The check now lists with
  the same `-etags` as the run and counts only template files; a non-zero
  exit or that message is inconclusive (no state change on the platform).
  Confirmed with the real nuclei 3.11.1.
- **semgrep: a partially parsed file no longer drops every finding** (#122).
  semgrep writes `errors[].type` as an array (`["PartialParsing", [...]]`)
  when a file only partially parses; the parser expected a string, so the
  whole document failed to parse and the scan reported nothing.
- **dnsx falls back to the system resolver** (#123). Hosts the public
  resolvers do not answer (an internal zone, a Docker or Kubernetes service
  name) are queried once more through the nameservers in
  `/etc/resolv.conf`, as naabu (`-sr`), httpx and nuclei already reach them.
  Names the public resolvers answer keep their public answer.
- **CI mode pushes with the run's context** (#125), not
  `context.Background()`: Ctrl-C/SIGTERM stops an in-flight push, and a
  command id on the context reaches the SDK, which binds the results to it.
- **CodeQL findings carry their CWE.** CodeQL puts a rule's CWE only in its
  tags (`external/cwe/cwe-079`); the parser read a `cwe` property CodeQL does
  not emit, so every CodeQL finding reached the platform with no CWE. The
  tags are now read, and CWE ids are normalized to `CWE-<n>` (no leading
  zeros, no duplicates).

## [v0.8.0] — 2026-10-03

### Upgrading

- **Custom nuclei templates need the tenant's template-signing key.** Pin
  the tenant's public key in `SENSOR_TEMPLATE_SIGNING_KEYS` (base64 Ed25519,
  comma-separated during a key roll), fetched by a tenant admin from
  `GET /api/v1/scanner-templates/signing-key` on a platform API that
  includes openctem#869 (older APIs neither serve the key nor sign the
  templates). Set `SENSOR_ID` as well to bind manifests to this sensor.
  Without the key, a scan that carries custom templates fails before nuclei
  starts. Scans without custom templates are unaffected.
- **New nuclei rate ceilings.** `SENSOR_NUCLEI_MAX_RATE_LIMIT`,
  `SENSOR_NUCLEI_MAX_CONCURRENCY` and `SENSOR_NUCLEI_MAX_BULK_SIZE` (default
  150, 25, 25: nuclei's own defaults) cap `-rate-limit`, `-c` and `-bs`,
  which are now always passed. A scan may ask for less, never more. A
  value outside 1..1000000 stops the sensor at start, so check these
  variables if you set them. Rate-limit flags in a scan's extra args are
  now refused.
- **Pipeline step config is honored.** A platform pipeline step's settings
  now reach the tool: naabu `ports`, `top_ports`, `exclude_ports`, `rate`,
  `retries` and nuclei `tags`, `exclude_tags`, `severity` (see Fixed
  below). Steps that set them used to run with the tool's defaults; after
  the upgrade they scan what the step says (for example only `ports: "80"`).
  An invalid value now fails the command instead of being ignored.
- **`-dut` (`-disable-unsigned-templates`) is always on** for the sensor's
  own nuclei templates (managed content, the image's templates and
  `validate:nuclei` re-verification), also in a scan that carries custom
  templates, which now run in a separate nuclei run. `-dut`,
  `-disable-unsigned-templates` and `-dut=false` in a scan's extra args are
  refused (sdk-go), so the check cannot be turned off per scan; an unsigned
  or locally modified template in the sensor's template directory is
  skipped.

### Security: nuclei template trust and rate-limit ceilings

- **Signed templates only, always.** Every nuclei run of the sensor's own
  templates passes `-disable-unsigned-templates`, also without managed
  content (the image's templates) and for `validate:nuclei` re-verification.
  Before, a scan that carried custom templates dropped the flag for the whole
  run, so the official set ran unchecked next to them.
- **Custom templates run apart.** A scan with custom templates is two nuclei
  runs: the sensor's own set (signature-checked), then the custom templates
  alone with `-exclude-type code,file,headless,javascript` and never
  `-headless`. Before nuclei starts, `CheckCustomTemplates` refuses a custom
  template that uses the `code`, `javascript`, `file` or `headless` protocol
  or is self-contained.
- **Custom templates must carry the platform's signed manifest** (sdk-go:
  a DSSE envelope binding tenant, sensor, command, expiry and every
  template's SHA-256): pin the tenant's key in `SENSOR_TEMPLATE_SIGNING_KEYS`
  (and set `SENSOR_ID` to bind manifests to this sensor). **Upgrade note:** without
  it, scans with custom templates fail; scans without custom templates are
  unaffected.
- **Rate-limit ceilings.** `SENSOR_NUCLEI_MAX_RATE_LIMIT`,
  `SENSOR_NUCLEI_MAX_CONCURRENCY` and `SENSOR_NUCLEI_MAX_BULK_SIZE` (default
  150, 25, 25) cap `-rate-limit`, `-c` and `-bs`, which are now always
  passed. A scan can ask for lower values (`rate_limit`, `concurrency`,
  `bulk_size`), never higher; rate-limit flags in extra args are refused.
  An invalid ceiling stops the sensor at start.

### Changed

- sdk-go v0.17.0 (the tag), which carries the signed custom-template
  manifests, more refused nuclei flags, capped scan limits and typed scan
  settings this release uses, and removes the SDK copies of the tool
  wrappers (this repository has owned them since v0.7.0; nothing here
  imported them).

### Fixed: a pipeline step's settings reach naabu and nuclei

A platform pipeline step's config (for example `ports: "80"` for naabu, or
`tags` for nuclei) had no effect: the SDK's command executor dropped every
config key but `allow_interactsh` and `exclude`, so every step ran with the
tool's defaults. With sdk-go's typed settings (api RFC-038) naabu and nuclei now declare what a scan
may set, and each value maps to one specific flag of a per-scan copy of the
tool:

| Tool | Key | Flag | Rules |
|---|---|---|---|
| naabu | `ports` | `-p` / `-top-ports` | a port list (`80,443,8000-8100`, ports 1-65535) or `top-100`, `top-1000`, `full` |
| naabu | `top_ports` | `-top-ports` | 100 or 1000; not together with `ports` |
| naabu | `exclude_ports` | `-exclude-ports` | a port list |
| naabu | `rate` | `-rate` | can only lower the sensor's rate, never raise it |
| naabu | `retries` | `-retries` | 0-10 |
| nuclei | `tags` | `-tags` | lowercase tags; `dos`, `fuzz`, `fuzzing`, `intrusive` refused |
| nuclei | `exclude_tags` | `-etags` | added to the sensor's exclusions, never replacing them |
| nuclei | `severity` | `-severity` | `info` to `critical`, `unknown` |

A value outside these rules fails the command before the tool runs (no
flag, separator or newline can get through). Template paths, protocols
(code, file, headless), proxies, interaction servers, output paths, the
naabu scan type and nmap are not settable. Other config keys are reported
in the result's `ignored_config_keys` instead of vanishing.

## [v0.7.0] — 2026-10-03

### Changed: sdk-go v0.16.0 (the tag)

The sensor builds against the sdk-go v0.16.0 tag instead of the
pre-release commit c82fe0d it was pinned to. Over that commit v0.16.0 adds
only API the sensor does not use yet (the conformance suite
`conformance.RunSensorSuite`, `Client.PlatformSupports`, the tool settings
schemas of api RFC-038) and the deprecation of the sdk-go copies of the
tool wrappers this repository now owns; it changes nothing the sensor runs.

### Added

- **Recon tools for EASM discovery** (api RFC-036 P0). The full and platform
  images ship subfinder 2.16.0, dnsx 1.3.1, naabu 2.6.1, httpx 1.12.0 and
  katana 1.7.0 (SHA-256 pinned per architecture, each must answer `-version`
  at build time, non-root, no libpcap or CAP_NET_RAW: naabu runs a TCP
  connect scan). The daemon detects them like the other tools, reports them
  only when the binary answers its version flag, and runs dispatched jobs for
  them: each target is scanned and the hosts, IPs, services and URLs found go
  to the platform as assets (one CTIS report per job, converted by the SDK's
  `ctis.ConvertReconToCTIS`). Non-intrusive defaults (RFC-036 O3): naabu top
  100 ports, katana without form filling or a headless browser. The tool
  wrappers live in `internal/recon` (moved from sdk-go `pkg/scanners/recon`,
  with their flags checked against each pinned tool's `-h` and their output
  parsing fixed against real output).

### Changed: the tool wrappers live in the sensor (sdk-go keeps the runtime and safety layer)

The scanner wrappers and parsers the sensor runs moved from sdk-go into the
sensor: `internal/scanners` (nuclei, trivy, semgrep, betterleaks, codeql,
and their report helpers; the scanner registry now registers the recon
tools from `internal/recon`, which #111 already moved),
`internal/handler` and `internal/strategy` (CI mode), and `internal/assetctx`
(with `internal/cirepo`, its CI repository detection). They were copied
unchanged from sdk-go `main` (c82fe0d, so they include sdk-go#129's recon
fixes and #130's Interactsh-off default) and keep calling sdk-go `core` for everything
security-relevant: `ExecuteScanner` / `StreamScanner` (process group,
output caps, scanner priority), the scanner environment allow-list and
`core.ValidateExtraArgs`. The move itself changes no behaviour (the moved
tests run here); the sdk-go bump below brings the SDK fixes made since the
previous pin (v0.15.0: bounded scanner output, extra-args guard in every
scanner, outbox key refusal; then the recon and Interactsh fixes above).
The sdk-go copies are deprecated in sdk-go v0.16.0 and removed in v0.17.0.

- sdk-go is pinned to c82fe0d (after v0.15.0): the copied wrappers call
  `core.ValidateExtraArgs` and use `core.ScanOptions.AllowInteractsh`.

### Security: tool probes get the scanner environment

`<tool> --version`, run by `-list-tools` and, in the daemon and one-shot
runs, to explain why a configured scanner is unavailable, inherited the
sensor's whole environment, `API_KEY` included. It now gets the same allowlisted
environment as scans (`core.ScannerEnviron`): no `API_KEY`, `SENSOR_*` keys,
tokens or passwords. The interactive `-install-tools` installers still run
with the operator's environment, as before.

### Removed: platform mode (`-platform`)

`-platform` spoke `/api/v1/platform/register`, `lease` and `poll`, which the
API no longer serves, so a `-platform` sensor could never connect. It and the
code only it reached are gone: `platform.go`, the `platform` build tag, the
platform executors in `internal/executor` (vulnscan, recon, secrets, the
Tenable runner, the router), `internal/security/targetguard` and
`internal/config`. Without the recon executors' `hybrid` build, the
projectdiscovery libraries (subfinder, dnsx, naabu, httpx, katana) leave
`go.mod`. The server-controlled daemon (`-daemon -enable-commands`, the
image's default command) is unchanged.

- `-platform` now exits with code 2 and says what to run instead.
  `-bootstrap-token`, `-enable-recon`, `-enable-vulnscan`,
  `-enable-secrets`, `-enable-assets` and `-enable-pipeline` are still
  accepted and ignored, so an old command line reaches that message
  instead of "flag provided but not defined".
- `-name` / `SENSOR_NAME` now names the daemon. Only platform mode read it
  before; the daemon called itself `sensor-<hostname>` whatever was set.

### Changed: hardened images (no package installer, pinned bases, non-root CI images)

- **No pip in any runtime image.** The python images deleted-and-replaced
  pip only to patch its CVEs; they now delete it (and ensurepip's bundled
  wheel) after copying semgrep's site-packages. semgrep does not need it.
  apt/dpkg stay: the Debian base cannot run without dpkg.
- **Base images pinned by digest** (`image:tag@sha256:...`) in all five
  Dockerfiles. Dependabot cannot query ECR Public, so digests are bumped by
  hand; the Dockerfile header has the command.
- **CI images run as a non-root user.** `-ci`, `-semgrep`, `-betterleaks`,
  `-trivy` and `-nuclei` (and `trivy-ci`) now run as `openctem`, uid/gid
  1001, the GitHub-hosted runner's user that owns `/github/workspace`.
  git trusts only `/github/workspace` (system config) instead of every
  directory (`safe.directory '*'`). The trivy cache and nuclei templates
  moved under `/home/openctem`.
  - **Upgrade note.** On a runner whose checkout is owned by another user
    (GitLab, self-hosted runners), git refuses the checkout as "dubious
    ownership". The GitLab templates in `ci/gitlab/` now trust the job's
    checkout through `GIT_CONFIG_COUNT=1`, `GIT_CONFIG_KEY_0=safe.directory`,
    `GIT_CONFIG_VALUE_0=$CI_PROJECT_DIR`; elsewhere, set the same variables
    or run the container as the checkout's owner
    (`docker run --user "$(id -u):$(id -g)"`, GitLab `image:docker:user`).
    The checkout must be writable by uid 1001 (or that user) for report
    files.

### Fixed: platform-mode scanners and content refresh run as scanners (api RFC-035 B6)

With sdk-go openctemio/sdk-go#113. The platform-mode tools (nuclei, trivy,
semgrep, and the recon CLI tools) and the content refresh (trivy DB
download, nuclei template update) now start through the SDK's scanner
process handling (`internal/scanproc`):

- **Own process group.** A canceled or timed-out scan kills the whole
  group, including the children of a wrapper script; before, only the
  direct child was killed. Leftover background children are killed when
  the tool exits.
- **Scanner priority.** They run at `SENSOR_SCANNER_PRIORITY` (default
  `low`: nice +10, lowest best-effort I/O, `oom_score_adj` 500). When
  memory runs out, the kernel kills a scanner before the sensor. Platform
  mode (`-platform`), which does not run on sensorkit, now reads
  `SENSOR_SCANNER_PRIORITY` too (an invalid value exits with code 2).

Error reporting is unchanged: a failed nuclei or trivy run still reports
its standard error.

### Added: proxy settings per outbound path (api RFC-034 Phase 0)

With sdk-go openctemio/sdk-go#111:

- **Two new settings:**
  - `SENSOR_CONTROL_PROXY` for traffic to the platform;
  - `SENSOR_CONTENT_PROXY` for content and feeds.

  Each takes a proxy URL or `direct`. When it is unset, traffic follows
  `HTTP(S)_PROXY` / `NO_PROXY`, as before.
- **Scanners and the proxy.** `SENSOR_SCAN_PROXY=inherit|direct` says
  whether scanner processes get the sensor's proxy variables.
  - `inherit` stays the default.
  - The sensor now warns at start when scanners inherit a proxy, because
    internal targets would go through it.
- **Content downloads work behind a proxy-only egress.** nuclei templates
  and semgrep rules from upstream sources used to ignore the proxy.
  - The target is checked before the proxy is used.
  - Content tools (trivy's DB download) follow the content proxy.
  - `SENSOR_CA_CERT_FILE` is trusted for content too.

### Fixed: nuclei version, per-tool capabilities and the reported concurrency

With sdk-go openctemio/sdk-go#106:

- nuclei's version is reported (`v3.11.1`). nuclei prints it only to
  stderr, in color, and the probe read stdout.
- Each tool on the heartbeat says what it serves (`nuclei` → `dast`,
  `validate:nuclei`; `semgrep` → `sast`), so the platform shows which tool
  provides each capability.
- Without `SENSOR_MAX_JOBS` the heartbeat no longer reports
  `max_concurrent_jobs: 64` (the SDK's upper bound). It reports what the
  sensor can run now (`capacity.slots_total`, from its CPU and memory),
  and the operator's cap only when one is set.

### Changed: the renewed API key survives a restart; renewal on by default on persistent state

- With sdk-go's sensorkit (openctemio/sdk-go#104) the daemon reads and
  writes its API key in the state directory (`SENSOR_STATE_DIR`, default
  `/var/lib/openctem/state`): a renewed key is saved there and preferred
  over `API_KEY` on the next start, unless `API_KEY` was changed to a
  regenerated key (api RFC-032 Phase 0). A
  `~/.openctem/sensor-credentials.json` from an earlier version is moved
  there. The tool cost history moves to the state directory too.
- Key auto-renewal defaults to **on when the state directory is on a
  persistent volume** (or outside a container) and off otherwise, with the
  reason logged. `PLATFORM_KEY_AUTORENEW=true|false` or `-key-autorenew` /
  `-key-autorenew=false` force it.
- The images create `/var/lib/openctem/state` (0700, the sensor user) and
  declare `/var/lib/openctem/content` a volume next to the outbox; state is
  deliberately not a `VOLUME` (an anonymous volume is lost with the
  container). Mount a named volume or a PVC at
  `/var/lib/openctem/state`.
- Every heartbeat carries the process's `instance_id` (sdk-go), so the
  platform flags a key running in two places.

### Changed: the daemon runs on the SDK's sensor runtime (sdk-go `pkg/sensorkit`)

- The platform plumbing moved into sdk-go `pkg/sensorkit`: settings
  resolution, `AGENT_*` migration, heartbeat, doorbell, key renewal, startup
  auth wait, command poller and slots, outbox, and drain. Any sensor gets it
  with one call, so this repository keeps only its tools: scanners,
  executors, scanner content and image tool probing.
- **Nothing changes for operators.** Flags, environment variables, exit
  codes, log lines and the v1/v2 wire are the same. A recorded fake
  platform shows the same requests and heartbeat bodies before and after,
  in 14 scenarios.
- One small difference: a scanner whose name was retired (`gitleaks`) logs
  its "replaced by" note once instead of once per internal lookup.
- New, optional: `SENSOR_CA_CERT_FILE` names a PEM file with the platform's
  private CA. That CA is then trusted for platform requests, in addition to
  the system roots.


### Changed: the sensor finds its own tools; `SENSOR_TOOLS` is optional

- A server-controlled daemon (`-daemon -enable-commands`) given no tool list
  (no `-tool`, `-tools`, `SENSOR_TOOLS` or config-file scanners) probes the
  native scanners (semgrep, betterleaks, trivy, nuclei) at start-up and
  runs the ones that are installed. It logs them ("Tools: ... (detected; set
  SENSOR_TOOLS to limit)") and reports them on every heartbeat. The image
  variant decides the tool set. The platform needs no tool list for a
  sensor (api RFC-029 §4.3.1).
- `SENSOR_TOOLS` / `-tools` still works, now as an optional operator
  allowlist: only those scanners run and are reported. The `-default` image
  no longer sets it. An explicit list behaves exactly as before.
- The heartbeat inventory is the SDK's tool registry (`BaseSensor.Tools`,
  sdk-go#99) instead of the daemon's own reporter. The report is the same,
  and each tool also carries `kind: scanner`.
- `-content-status` / `-content-refresh` without a list use the installed
  tools.

### Security: signed images and release archives

- Every image `docker-publish.yml` pushes is signed by digest with cosign
  keyless signing (`--recursive`: the multi-platform index and each
  platform's manifest), then verified in the same job; the Docker Hub copies
  are signed too. `release.yml` signs `checksums.txt`
  (`checksums.txt.sigstore.json`). The certificate names the workflow at the
  release tag, so `cosign verify --certificate-identity ...` proves an image
  or archive was built by this repository's release pipeline (README,
  "Verifying images and releases"). This is the trust root the platform's
  managed sensor updates rely on (api RFC-031).

### Added

- **The daemon reports what it really has** (api RFC-029 §4.3.1). Every
  heartbeat lists every configured scanner, with its version from the
  scanner's own install check (`installed: false` when it is missing or
  fails to run) and its content. It also lists the capabilities the daemon
  serves: each installed tool's name, its sast/sca/secrets/iac/container/dast
  category, `validate`, and `validate:nuclei` with nuclei, when commands are
  on. When an operator cap is set (`sensor.max_jobs`, `-max-concurrent`,
  `SENSOR_MAX_JOBS`), the heartbeat reports it as `max_concurrent_jobs`.
  The platform dispatches by the report: a scan for a tool goes only to
  sensors that have it, and its administrator can only narrow the report.
  Tools are probed at start and at most every 10 minutes.
- **Managed scanner content** (api RFC-031). The daemon refreshes the trivy
  vulnerability DB, the nuclei templates and (when rulesets are chosen) the
  semgrep rules on a schedule and on the platform's `refresh_content`
  command; verifies each download (OCI digest and trivy metadata,
  release-checksum sha256 and a nuclei load check, a semgrep load check),
  swaps it in atomically and keeps the previous version. Scans use exactly
  the current version (`--cache-dir … --skip-db-update`, `-t … -disable-update-check
  -disable-unsigned-templates`, `--config <rules>`), so trivy no longer
  downloads its DB mid-scan and nuclei no longer updates its templates by
  itself. The heartbeat reports each tool and its content
  (`tools[].content`), results carry `tool.properties.content`. Mirrors and
  local files for air-gapped hosts; the platform's policy can pin versions
  and set a maximum age but never a source. `SENSOR_CONTENT=off` restores
  the old behaviour. See "Scanner content updates" in the README.
- `-content-status`, `-content-refresh` and `-content-force`.
- Content reports `checked_at` (the last check that confirmed it is the
  newest or pinned version); old content whose source has nothing newer is
  no longer stale (sdk-go `ContentInfo.Stale`). A pinned nuclei-templates
  release carries its publication date; a pin added, changed or removed
  moves the content; every `refresh_content` result lists each content in
  exactly one of refreshed/unchanged/skipped (with a reason)/failed; one-shot
  and scheduled results carry `tool.properties.content` too.

### Upgrading to protocol v2 (read this)

The OpenCTEM platform (api v0.9.0) serves the whole sensor protocol under
`/api/v2/sensor/*` and deprecates the old `/api/v1/agent/*` routes
(`Deprecation`, `Sunset: Thu, 01 Apr 2027 00:00:00 GMT`; api RFC-029). This
release speaks v2 for everything such a platform offers.

- **Running our sensor:** use this release (`ghcr.io/openctemio/sensor:v0.5.0`,
  or `go install github.com/openctemio/sensor@v0.5.0`). No configuration
  change. Against an older platform it falls back to v1 by itself.
- **Check:** the platform's Sensors page shows the sensor on protocol v2, or
  `GET /api/v1/sensors/{id}` returns `"protocol": {"version": 2, ...}` after
  its next heartbeat. A sensor still on v1 is shown as deprecated.
- `SENSOR_PROTOCOL=v1` keeps the old requests byte for byte (and logs a
  deprecation warning once when the platform deprecated them).

### Changed

- **Protocol v2 for the whole sensor surface** (sdk-go v0.9.0, api RFC-029):
  heartbeat, command poll and claim/start/complete/fail, suppressions (the
  `-fail-on` gate), fingerprint check and PR baseline-diff, and key renewal
  (`-key-autorenew`) use `/api/v2/sensor/*` when the platform lists them on
  `GET /api/v2/sensor/hello`; results did since v0.4. The sensor is
  identified by its key alone: no `X-Agent-ID` on v2. Command transitions are
  idempotent on v2, so a completion whose answer was lost no longer fails the
  command.
- `-protocol` / `SENSOR_PROTOCOL` / `server.protocol` now name the sensor
  protocol, not only the results protocol; values are unchanged.
- Requests carry `User-Agent: openctemio-sensor/<version> openctem-sdk-go/<version>`,
  which the platform shows per sensor next to its protocol.

### Fixed

- **No duplicate scans from over-claiming** (api RFC-030 Phase 0, sdk-go
  #92). The daemon takes a free slot before it claims a command, asks the
  platform for no more commands than its free slots, and does not run a
  command whose start the platform refused. Before, it claimed up to 10
  commands with 5 slots; the platform re-queued the waiting ones after 10
  minutes and another sensor scanned the same assets.
- **Concurrency follows the resources, no fixed 5** (sdk-go #93). The daemon
  sizes its slots from the CPU and memory it may use (cgroup v2/v1 aware)
  and its tools' learned cost, halving after OOM kills, timeouts or CPU
  throttling; the cost history is kept in `tool-costs.json` in the state
  directory (`SENSOR_STATE_DIR`, default the outbox's parent,
  `/var/lib/openctem` in the images). `-max-concurrent`, `SENSOR_MAX_JOBS`
  or `sensor.max_jobs` (1-100) is now a cap, not a count; unset means no
  cap (platform mode keeps 5). The heartbeat reports the cap
  (`max_concurrent_jobs`), the live slots and per-tool costs (`capacity`),
  the resources (`resources`), the local queue (`queue`) and the held
  command ids (`running`).
- **SIGTERM really drains** (api RFC-030 E2E F3/F4). The daemon exited at
  once on SIGTERM, before the poller could drain: running scans were left
  `running` on the platform and their processes outlived the sensor. It now
  waits for the drain (`SENSOR_DRAIN_GRACE`, default 30s): running scans
  finish, or are stopped (their whole process group, sdk-go #97) and
  released to the platform. A second signal stops at once. Orchestrators
  should allow the grace plus ~15 s before SIGKILL (Docker
  `stop_grace_period`, Kubernetes `terminationGracePeriodSeconds`; Docker's
  default is 10 s).
- **The first heartbeat precedes the first poll** (F2) and carries the
  capacity report, so the platform knows the sensor's cap before handing
  it work. A command's slot is reused only after its result reached the
  platform (sdk-go #95, F1).
- **Graceful stop** (sdk-go #93): on SIGTERM the daemon stops claiming,
  lets running scans finish for 30 s, then cancels them and releases them
  to the platform so another sensor takes them at once; a command the
  platform cancels is stopped and released. Per-host politeness: one
  command per target host at a time unless the command allows more.
- **Platform mode: a failed scan is reported failed** (api RFC-030 B12). A
  nuclei/trivy/semgrep run that exited with an error, timed out or was
  killed was reported `completed` with 0 findings, i.e. "scanned clean";
  findings that could not be delivered were also reported `completed`.
- **Sensors report their version and hostname** (sdk-go v0.8.1). The heartbeat
  never filled them, so the platform's Sensors page showed "No host info".

### Changed

- **Results use protocol v2 when the platform offers it** (sdk-go v0.8.0,
  api RFC-026). `SENSOR_PROTOCOL` / `-protocol` / `server.protocol`:
  `auto` (default; asks on the heartbeat, falls back to v1 against an older
  platform), `v1` (byte for byte the old requests) or `v2`.
- **The Go module is `github.com/openctemio/sensor`** (was
  `github.com/openctemio/agent`; the repository was renamed), so
  `go install github.com/openctemio/sensor@latest` works. Docs, CI
  templates and image source labels point at `openctemio/sensor`; the frozen
  `ghcr.io/openctemio/agent:*` images are unchanged.
- sdk-go v0.8.0 (the tag).
- `-retry-queue` / `RETRY_QUEUE=true` now turn the outbox on (also for a
  one-shot run); `RETRY_DIR` is imported from once. The old retry queue is gone.

- **Betterleaks replaces gitleaks as the secret scanner.** Betterleaks is
  gitleaks' successor by its original author: v1 keeps the gitleaks CLI,
  config format and JSON report, and adds BPE-token filtering, Expr filters
  and validation, recursive decoding and archive scanning. The images bundle
  betterleaks 1.9.0 (SHA-256 pinned per architecture), the `-gitleaks` image
  variant is now `-betterleaks` (old `-gitleaks` tags stay pullable, frozen),
  the `-default` image's `SENSOR_TOOLS` is `semgrep,betterleaks,trivy,nuclei`,
  and the CI templates use `betterleaks`. A command, config or template that
  says `gitleaks` runs betterleaks (sdk-go `core.CanonicalScannerName`).
  Fingerprints of secrets both tools report do not change. See
  [Upgrading: gitleaks → Betterleaks](docs/REFERENCE.md#upgrading-gitleaks--betterleaks).
- **The scanner no longer prints raw secrets into the sensor log.** In
  verbose mode the tool ran with `--verbose`, which prints each finding with
  its secret; it no longer does.
- The repository's own secret scan (Security workflow, pre-commit, `make
  security-scan`) uses betterleaks; the workflow job runs on every push and
  pull request and uploads SARIF (the gitleaks-action job was opt-in behind a
  licence and never ran).

### Fixed

- **The retry queue was never on**: `-retry-queue` / `RETRY_QUEUE=true`
  created nothing (the SDK ignored the setting) and the daemon logged
  "Could not start retry worker". Replaced by the outbox (Added).
- **A command was reported complete before its results arrived**, or even
  when they failed. The command result now waits behind its results and
  turns "failed" when the platform refuses them.
- **Scheduled daemon scans and platform-mode scans file findings on the
  scanned repository.** Their findings had no asset, which protocol v2
  rejects; dispatched and one-shot scans already named it.

- **A rejected API key no longer restart-loops the daemon.** It exited on a
  401 at start-up, and the container restart policy relaunched it at once (12
  restarts and 12 requests in 3 minutes under `docker --restart=always`, each
  repeating the plain-http warning). The daemon now stays up, stops polling
  and re-checks with a capped backoff (30 s doubling to 10 min), logging one
  actionable line per attempt without `-verbose`, and resumes on its own once
  the key is accepted. Mid-run rejections (revoked, regenerated or deleted
  sensor) back off the same way instead of a heartbeat and a poll every
  interval. A 401 `API key required` says that `API_URL` points at the web UI
  or a header-stripping proxy.
- **One-shot runs exit with code 78 (`EX_CONFIG`) on a rejected key**, with
  the same message.
- **Daemon start-up sends one heartbeat, not two**: the first heartbeat is the
  connection check.
- **semgrep works in the images again.** Every v0.3.0 image that bundles
  semgrep (`-default`, `-ci`, `-semgrep`) shipped semgrep 1.93.0, whose
  opentelemetry-instrumentation 0.46b0 imports `pkg_resources`; setuptools
  81 removed it, so `semgrep --version` died with `ModuleNotFoundError` and
  the sensor skipped semgrep ("Scanner semgrep not installed, skipping").
  The images now install semgrep 1.178.0 against a pinned dependency set
  (`docker/semgrep-constraints.txt`), and the build runs `semgrep --version`.
- **The `-default` image connects with its own defaults.** Its command was
  `-platform -verbose`, a mode that uses `/api/v1/platform/register`,
  `lease` and `poll`, which the API does not serve. The default is now the
  server-controlled daemon, `-daemon -enable-commands -verbose`, running the
  tools in the new `SENSOR_TOOLS` variable (the image sets
  `semgrep,gitleaks,trivy,nuclei`; `-tool`/`-tools` still win).
- **A server-controlled daemon without `API_URL`/`API_KEY` says so.** It
  used to start, never poll, and never say why. It now exits with code 2,
  names the missing variables and shows how to set them.
- **A broken tool is no longer reported as "not installed".** The sensor
  tells a missing binary from one that is installed but fails to run, and
  prints the tool's own error ("Scanner semgrep skipped: installed but fails
  to run: ... ModuleNotFoundError: No module named 'pkg_resources'").
  `-check-tools` shows `INSTALLED BUT BROKEN`, and `-list-tools` now shows
  each native scanner's state (`available: <version>`, `not installed`,
  `BROKEN: ...`) and lists nuclei.

### Added

- **Durable outbox (on by default with `-daemon`).** Every result is written
  to `/var/lib/openctem/outbox` (else `~/.openctem/outbox`) before it is
  sent and deleted only once the platform accepted it: a crash, `kill -9`,
  an API outage or a restart loses nothing, and the backlog is delivered
  oldest first as soon as a heartbeat gets through. Refused results go to
  `dead/` with the reason; a 1 GiB / 7 day cap drops the oldest with a
  warning. Files are 0600, encrypted (AES-256-GCM, key created on first
  start), one sensor per directory. Settings: `SENSOR_OUTBOX` (on/off),
  `SENSOR_OUTBOX_DIR` / `-outbox-dir`, `SENSOR_OUTBOX_MAX_BYTES`,
  `SENSOR_OUTBOX_MAX_AGE`, `SENSOR_OUTBOX_KEY_FILE`, or the `outbox:`
  config block. `-outbox-status` and `-outbox-requeue-dead` inspect it.
  The heartbeat reports its state to the platform.
- **The `default`, `full` and `slim` images declare
  `VOLUME /var/lib/openctem/outbox`**, owned by the image's non-root user.
  Mount a named volume there (README and QUICK_START show `docker run` and
  Compose).

- **Image smoke test.** `scripts/image-smoke-test.sh` runs every bundled
  tool's version command and checks `-list-tools` reports each one
  available (and, for `-default`, the default command and the missing-
  credentials error). It runs for every variant on pull requests that touch
  the images (`image-smoke.yml`) and gates `docker-publish.yml` before any
  image is pushed.

## [v0.3.0] — 2026-10-01

First release under the *sensor* name (binary `openctemio-sensor`, images
`ghcr.io/openctemio/sensor:v0.3.0-<variant>`). The previous release was
v0.2.2 (2026-08-20, still named *agent*).

### Renamed: agent → sensor (RFC-023 §9.5)

The binary, images and settings move to the *sensor* vocabulary. Existing
installations upgrade in place with no manual step; the sensor refuses to
start only when an old and a new name are set to different values (the error
names both, never the values).

| Before | After | Upgrade |
|---|---|---|
| binary `agent` | `openctemio-sensor` (archives `openctemio-sensor_<version>_<os>_<arch>`) | — |
| images `ghcr.io/openctemio/agent:*` | `ghcr.io/openctemio/sensor:*` | old tags stay pullable and **frozen**: never re-pushed, never deleted |
| `AGENT_ID`, `AGENT_NAME`, `AGENT_ALLOW_PRIVATE_TARGETS` | `SENSOR_ID`, `SENSOR_NAME`, `SENSOR_ALLOW_PRIVATE_TARGETS` | old name applied, startup `WARN deprecated configuration` naming both |
| `-agent-id` | `-sensor-id` | old flag applied, warning |
| `-config` file `agent:` block, `server.agent_id` | `sensor:`, `server.sensor_id` | old keys applied, warning |
| `~/.openctem/agent-credentials.json` | `~/.openctem/sensor-credentials.json` | moved on first start by the SDK: written 0600 with fsync, read back and compared, then the old file removed; same identity and key, no re-registration; used in place if it cannot be moved (read-only mount); `-credentials <path>` used as is |
| `API_URL`, `API_KEY`, `BOOTSTRAP_TOKEN` | unchanged | — |
| CI templates (`ci/`) | image `ghcr.io/openctemio/sensor:latest-<variant>`, command `openctemio-sensor` | — |

Built on sdk-go's sensor release (v0.7.0; until it is tagged, a pseudo-version
of its `refactor/sensor-rename` branch). The protocol v1 wire is unchanged, so
this sensor works with platforms from before and after the rename. The Go code
was renamed by `scripts/rename/sensor-rename.sh` (re-runnable, type-aware).
The repository itself keeps the name `openctemio/agent` until its owner renames
it.

### Added

- **Heartbeat doorbell** (API RFC-023 §9.2a, sdk-go v0.7.1). A daemon
  (`-daemon -enable-commands`) no longer polls for commands every 30 s when
  the platform supports the doorbell: it polls when a heartbeat reports
  waiting work (`pending_jobs`), plus a safety poll every 5 minutes, and
  heartbeats as often as the platform advises. `pause` (a disabled sensor)
  stops it taking new jobs while running jobs finish and heartbeats go on
  (logged as "paused by platform"); the first heartbeat without `pause`
  resumes it; `drain` is final until restart. Against an older API it polls
  every `command_poll_interval` as before. Opt out with `-disable-doorbell` /
  `sensor.disable_doorbell: true`.
- `-key-autorenew` now works in daemon mode too: the key is renewed at half
  its lifetime and at once when the platform's heartbeat asks (`rotate_key`),
  and saved to the `-credentials` file, whose key the next start uses.

- **Executors** — safe-check validation executor (RFC-011), Tenable runner mode
  (RFC-007 §3.10), and a risk-aware CI gate that blocks on actively-exploited
  findings below the configured threshold.
- **PR-scoped scanning** — baseline-diff so a pull-request scan reports only what
  the PR introduces, with results posted back as comments (RFC-008 Phase 3).
- **Auto-resolve for manual scans** — a full-repo scan outside CI now closes
  findings it no longer sees, matching the CI path.
- **Agent API-key auto-renewal** (RFC-014 Phase 2) — the agent renews its own
  credential before expiry rather than failing closed at rotation time.
- **Asset-name normalisation in recon parsers** (RFC-001), so discovered assets
  correlate with what the platform already knows instead of arriving as
  near-duplicates.
- **`--allow-private-targets`**, opt-in, for scanning internal networks. Off by
  default; see the SSRF guard below for what it relaxes and what it cannot.
- Multi-arch Docker publish and image security scanning.

### Security

- **Scanner target SSRF guard.** Two tiers: a hard block that no flag can open
  (cloud metadata endpoints, loopback, CGNAT, multicast, broadcast, IPv6
  link-local) and a soft block for RFC1918 + IPv6 ULA that
  `AGENT_ALLOW_PRIVATE_TARGETS` opts out of. Shared design with
  `api/pkg/httpsec` and `sdk-go/pkg/httpsec`; CI asserts the three CIDR tables
  stay in parity.
- **`dangerousToolFlags`** — an explicit deny-list of scanner flags that would
  turn a scan into arbitrary execution or a file read on the agent host.
  Completeness is CI-enforced.
- **Runner target-guard** (RFC-007 §8 R1) — blocks metadata and loopback
  targets and bounds scan ranges, so a runner cannot be pointed at the host it
  runs on.
- **`ExtraArgs` validation and bounds checking**, closing the gap where
  operator-supplied arguments reached a scanner unchecked.
- **Supply-chain verification in the image build** — gitleaks, trivy, nuclei and
  semgrep binaries are SHA-256 verified against published checksums at build
  time, so a compromised upstream download does not silently become part of the
  image.
- **Agent audit fixes** — SSRF guard, gate now fails closed rather than open, a
  secret leak in output, and scan bounds.
- **Go toolchain kept current for stdlib CVEs** — 1.25.7 (GO-2026-4337), 1.25.8,
  then 1.26 (five stdlib vulnerabilities). Currently `go 1.26`.

### Fixed

- **The sensor connects to a platform on a private network again** (sdk-go
  v0.7.2). Since v0.2.x a platform on loopback, a Docker or Kubernetes
  network, RFC1918, ULA or Tailscale/CGNAT addresses was refused with
  `ssrf guard: blocked IP` on every heartbeat unless
  `OPENCTEM_SDK_HTTPSEC_ALLOW_PRIVATE=1` was set. That setting is no longer
  needed to reach the platform; remove it unless you want scanners to reach
  private targets too (that is `SENSOR_ALLOW_PRIVATE_TARGETS=1`).
  `HTTPS_PROXY` / `NO_PROXY` are honored for platform traffic again.
- **A misread scan-target setting stops the sensor at startup** (sdk-go
  v0.7.3). `SENSOR_ALLOW_PRIVATE_TARGETS` only accepts `1`; `true`, `yes` or
  `on` used to be ignored silently, refusing every private target. The
  sensor now exits with a message naming the variable, as it does when the
  sensor and pre-rename (`AGENT_*`) names disagree.

- **Scans dispatched by the server now deliver their findings.** Before, the
  command lifecycle completed but no results arrived:
  - nuclei output had no parser and the SARIF fallback read it as 0 findings
    (or failed). The nuclei parser is registered, and output no parser reads
    now fails the command instead of reporting 0 findings.
  - gitleaks, semgrep and trivy fs targets were refused ("DNS lookup failed for
    scanner target /…/repo"): the SSRF guard resolved filesystem paths as
    hosts. Targets are now checked by scanner type; code-scanner paths are
    confined to the scan workspace (`SENSOR_SCAN_ROOTS`, default the working
    directory) instead.
  - every custom-template scan failed with a hash mismatch (sdk-go hashed the
    base64 text; the platform hashes the template).
  - chunked uploads attributed later chunks to tool `unknown` on a placeholder
    asset (sdk-go now makes every chunk self-describing).
  - a dispatched filesystem scan's findings now land on the repository asset
    (its git remote) rather than a placeholder.
- A daemon with `-enable-commands` no longer scans its working directory with
  every configured scanner at start and hourly; it scans only what the server
  dispatches, plus targets configured explicitly.
- CI templates referenced Docker Hub images that were never published
  (`openctemio/sensor:ci` and others). They now use
  `ghcr.io/openctemio/sensor:latest-<variant>`, and the release pipeline
  publishes a `ci` variant (semgrep + gitleaks + trivy) for the full-scan job.
  GitLab jobs override the image entrypoint, which is the sensor binary.
- pgx bumped to v5.11.0 (CVE-2026-33815, CVE-2026-33816, CVE-2026-41889; an
  indirect dependency). x/crypto stays at v0.57.0, the latest: GO-2026-5932
  has no fixed release yet.
- The weekly security sweep never scanned the container image: the job was
  gated on `event_name == 'push'`, so the scheduled run skipped it and reported
  green. It had been reporting green without scanning for weeks.

### Tools invoked

`gitleaks`, `httpx`, `nuclei`, `semgrep`, `subfinder`, `trivy` — each behind the
target guard and flag deny-list above.

---

## Before this file

The agent has no tagged history. Commits before this point are visible with
`git log`, and the platform components it talks to have their own tags —
`api` and `ui` at v0.3.0, `sdk-go` at v0.5.2, `ctis` at v1.1.0.
