# Edge mode: check your public attack surface from outside

Edge mode runs the sensor on a host outside your network (a small cloud
server, for example). It looks at your public names and addresses the way
anyone on the internet can, and hands the results back to the platform
inside your network. Nothing internal ever goes to that host, nothing on
that host listens for the internet in the default setup, and the platform
still never connects out.

Contents:

- [How it works](#how-it-works)
- [Pick a mode](#pick-a-mode)
- [Mode 1: a bucket (default)](#mode-1-a-bucket-default)
- [Mode 2: an outbox inside WireGuard](#mode-2-an-outbox-inside-wireguard)
- [Mode 3: a public outbox](#mode-3-a-public-outbox)
- [A folder carried across](#a-folder-carried-across)
- [Pairing](#pairing)
- [What the edge runs](#what-the-edge-runs)
- [Security notes](#security-notes)
- [Troubleshooting](#troubleshooting)

## How it works

```
 Internet                                     Your network
 ┌──────────────────────────┐                 ┌──────────────────────────┐
 │ edge host                │                 │ relay sensor             │
 │  openctemio-sensor edge  │   mailbox       │  (an ordinary sensor     │
 │  keys stay here          ├──► bucket  ◄────┤   with SENSOR_EDGE_      │
 │  writes sealed pages     │   or outbox     │   MAILBOXES set)         │
 │  reads sealed scope      │                 │  holds no key of the     │
 └──────────────────────────┘                 │  link, carries bytes     │
                                              │        ▲                 │
                                              │        │ signed jobs     │
                                              │  platform (opens pages,  │
                                              │  checks signatures)      │
                                              └──────────────────────────┘
```

- The **platform** decides the scope: your public names and ranges, the
  names you allow active checks on, and the pace. It sends only that, as a
  **scope document** sealed to the edge. Internal names and private ranges
  are left out before anything is sealed, and the edge refuses any document
  that holds one.
- The **edge** works only inside that scope. It seals each batch of results
  as a **page**: signed with the edge's key and encrypted to the platform.
- A **mailbox** carries the sealed objects: a bucket you own, or a small
  HTTPS outbox on the edge host. It sees only ciphertext. It can delay or
  lose objects; it cannot read, change, replay or reorder them unnoticed.
- The **relay sensor** inside your network moves the sealed objects between
  the mailbox and the platform, in jobs the platform signed. It has no key
  that opens a page. The relay dials out; nothing dials in.

## Pick a mode

| Mode | Use when | Open ports on the edge host |
|---|---|---|
| 1. Bucket | you have object storage (any service with the S3 API) | none |
| 2. Outbox inside WireGuard | no bucket; you can run WireGuard from your network to the edge host | the WireGuard UDP port only (silent to anyone without a key) |
| 3. Public outbox | no bucket and no WireGuard | **one TCP port, open to the addresses you list** |
| Folder | an air-gapped site; the folder is carried on a disk | none |

Every container below runs as a non-root user with a read-only root
filesystem, no capabilities and no privilege escalation. `<version>` is the
release you run (pin it; never `latest` in production). Write the sensor's
seccomp profile once on the edge host:

```bash
docker run --rm ghcr.io/openctemio/sensor:<version> seccomp-profile > /etc/openctem-edge/sensor-seccomp.json
```

## Mode 1: a bucket (default)

**On the edge host.** Make a folder for the bucket settings, readable only
by the sensor's user (999):

```bash
install -d -o 999 -g 999 -m 0700 /etc/openctem-edge
```

`/etc/openctem-edge/mailbox.json` (mode 0600, owner 999) names one bucket;
the two key files hold the edge's own bucket credentials (one line each,
0600):

```json
{
  "mailboxes": {
    "edge": {
      "type": "s3",
      "endpoint": "https://s3.eu-west-1.amazonaws.com",
      "region": "eu-west-1",
      "bucket": "openctem-edge",
      "prefix": "site1",
      "access_key_file": "/etc/openctem-edge/access_key",
      "secret_key_file": "/etc/openctem-edge/secret_key"
    }
  }
}
```

Start the edge with the code from the console (one command; it pairs,
prints the check, and starts once you approve it):

```bash
docker run -d --name openctem-edge --restart unless-stopped --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --security-opt seccomp=/etc/openctem-edge/sensor-seccomp.json -v openctem-edge:/var/lib/openctem -v /etc/openctem-edge:/etc/openctem-edge:ro -e SENSOR_EDGE_MAILBOX=/etc/openctem-edge/mailbox.json --env-file /dev/stdin ghcr.io/openctemio/sensor:<version> edge run <<'EOF'
SENSOR_EDGE_PAIR_CODE=XXXX-XXXX-XXXX-XXXX
EOF
```

`docker logs openctem-edge` shows the 12-digit check to type in the console.

**On the relay sensor (inside your network).** Add the bucket to its
mailbox file with `edge-relay add`. It asks for the relay's own bucket keys at
the terminal (there is no flag for them), writes the file and the keys 0600,
keeps the other entries and says whether the sensor must restart. `--name` is
the mailbox name of the link in the console.

```bash
sudo install -d -o 999 -g 999 -m 0700 /etc/openctem/edge
docker run --rm -it --network none --read-only --cap-drop ALL --security-opt no-new-privileges -v /etc/openctem/edge:/etc/openctem/edge ghcr.io/openctemio/sensor:<version> edge-relay add --name edge --type s3 --endpoint https://s3.eu-west-1.amazonaws.com --region eu-west-1 --bucket openctem-edge --prefix site1
```

Add `--path-style` for a server that names buckets in the path, as most
self-hosted ones do, and `--allow-private-endpoint` when the storage has a
private address. The file it writes:

```json
{
  "mailboxes": {
    "edge": {
      "type": "s3",
      "endpoint": "https://s3.eu-west-1.amazonaws.com",
      "region": "eu-west-1",
      "bucket": "openctem-edge",
      "prefix": "site1",
      "access_key_file": "/etc/openctem/edge/edge_access_key",
      "secret_key_file": "/etc/openctem/edge/edge_secret_key"
    }
  }
}
```

Then point the sensor at it and restart it:

```bash
-e SENSOR_EDGE_MAILBOXES=/etc/openctem/edge/mailboxes.json -v /etc/openctem/edge:/etc/openctem/edge:ro
```

The relay refuses to start when the file or a key file is readable by
others or does not parse.

### Bucket policy

Give each side its own credentials and only what it needs. No side may
delete; a lifecycle rule removes old objects. Replace `openctem-edge` and
`site1` with your bucket and prefix, and the two principals with yours:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EdgeWritesItsOwnObjects",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:user/openctem-edge" },
      "Action": "s3:PutObject",
      "Resource": [
        "arn:aws:s3:::openctem-edge/site1/l/*/r/*",
        "arn:aws:s3:::openctem-edge/site1/l/*/h/*",
        "arn:aws:s3:::openctem-edge/site1/l/*/i/*"
      ]
    },
    {
      "Sid": "EdgeReadsScopeOffersAndItsPages",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:user/openctem-edge" },
      "Action": "s3:GetObject",
      "Resource": [
        "arn:aws:s3:::openctem-edge/site1/l/*/s/*",
        "arn:aws:s3:::openctem-edge/site1/p/*",
        "arn:aws:s3:::openctem-edge/site1/l/*/r/*"
      ]
    },
    {
      "Sid": "RelayReadsEdgeObjects",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:user/openctem-relay" },
      "Action": "s3:GetObject",
      "Resource": [
        "arn:aws:s3:::openctem-edge/site1/l/*/r/*",
        "arn:aws:s3:::openctem-edge/site1/l/*/h/*",
        "arn:aws:s3:::openctem-edge/site1/l/*/i/*"
      ]
    },
    {
      "Sid": "RelayWritesScopeAndOffers",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:user/openctem-relay" },
      "Action": "s3:PutObject",
      "Resource": [
        "arn:aws:s3:::openctem-edge/site1/l/*/s/*",
        "arn:aws:s3:::openctem-edge/site1/p/*"
      ]
    },
    {
      "Sid": "RelayListsThePrefix",
      "Effect": "Allow",
      "Principal": { "AWS": "arn:aws:iam::111122223333:user/openctem-relay" },
      "Action": "s3:ListBucket",
      "Resource": "arn:aws:s3:::openctem-edge",
      "Condition": { "StringLike": { "s3:prefix": ["site1/*"] } }
    }
  ]
}
```

Lifecycle rule (30 days; the platform applies pages within minutes, so this
only clears what nobody needs):

```json
{ "Rules": [ { "ID": "openctem-edge-30d", "Status": "Enabled", "Filter": { "Prefix": "site1/" }, "Expiration": { "Days": 30 } } ] }
```

Turn on versioning or object lock where your storage has it: then even a
stolen credential cannot overwrite an object unnoticed (the platform would
refuse a changed page anyway, because each page is signed and chained).

## Mode 2: an outbox inside WireGuard

Use this when there is no bucket. A second, separate container on the edge
host (`openctem-outbox`) serves the edge's sealed pages to the relay and
accepts sealed scope documents from it. It runs no tool, holds no key of the
link, and listens only on the WireGuard address (`10.77.0.1:8443` by
default). The edge host exposes only the WireGuard UDP port; the relay host
brings the tunnel up from inside your network.

**1. Folders on the edge host.** The two mailbox folders and the outbox's
own key folder; the edge keeps its state (its keys) on its own volume, which
the outbox container never mounts:

```bash
install -d -o 999 -g 999 -m 0700 /srv/openctem-edge/outbox /srv/openctem-edge/inbox /srv/openctem-outbox
```

**2. The outbox's TLS key** (once; prints the certificate the relay pins):

```bash
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges -v /srv/openctem-outbox:/etc/openctem-outbox ghcr.io/openctemio/sensor:<version>-outbox init --tls-key-file /etc/openctem-outbox/tls.key
```

**3. The relay's key** (on the relay host; prints the pin for step 4):

```bash
docker run --rm -v openctem-sensor-data:/var/lib/openctem ghcr.io/openctemio/sensor:<version> edge relay-key
```

**4. Start the outbox** with the relay's pin (host network, so it can bind
the WireGuard address; the outbox folder read-only):

```bash
docker run -d --name openctem-outbox --restart unless-stopped --network host --read-only --cap-drop ALL --security-opt no-new-privileges -v /srv/openctem-outbox:/etc/openctem-outbox:ro -v /srv/openctem-edge/outbox:/srv/outbox:ro -v /srv/openctem-edge/inbox:/srv/inbox ghcr.io/openctemio/sensor:<version>-outbox --outbox-dir /srv/outbox --inbox-dir /srv/inbox --tls-key-file /etc/openctem-outbox/tls.key --client-pin <relay pin>
```

**5. Start the edge** (writes into the outbox folder, reads scope documents
from the inbox folder, which it mounts read-only):

```bash
docker run -d --name openctem-edge --restart unless-stopped --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --security-opt seccomp=/etc/openctem-edge/sensor-seccomp.json -v openctem-edge:/var/lib/openctem -v /srv/openctem-edge/outbox:/srv/outbox -v /srv/openctem-edge/inbox:/srv/inbox:ro -e SENSOR_EDGE_MAILBOX=outbox:/srv/outbox -e SENSOR_EDGE_INBOX=/srv/inbox --env-file /dev/stdin ghcr.io/openctemio/sensor:<version> edge run <<'EOF'
SENSOR_EDGE_PAIR_CODE=XXXX-XXXX-XXXX-XXXX
EOF
```

**6. The relay's mailbox file** (0600) names the outbox by its WireGuard
address, its key file from step 3 and the certificate from step 2. On the
relay host (the command prints the pin again):

```bash
sudo install -d -o 999 -g 999 -m 0700 /etc/openctem/edge
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges -v /etc/openctem/edge:/etc/openctem/edge -v openctem-sensor-data:/var/lib/openctem ghcr.io/openctemio/sensor:<version> edge-relay add --name edge --type outbox --url https://10.77.0.1:8443 --server-cert '<certificate printed by init>'
```

The file it writes:

```json
{
  "mailboxes": {
    "edge": {
      "type": "outbox",
      "url": "https://10.77.0.1:8443",
      "key_file": "/var/lib/openctem/state/edge-outbox.key",
      "server_cert": "<certificate printed by init>"
    }
  }
}
```

Both sides are pinned: the outbox refuses any client whose key is not
listed with `--client-pin` during the TLS handshake, and the relay accepts
only the certificate it was given. No public certificate authority is
involved, so the edge host's name is in no public certificate log.

The outbox refuses to start when:

- `--listen` is reachable from outside a private network (all interfaces or
  a public address) without `--public` and at least one `--allow-from`;
- the TLS key file is readable by others (it must be 0600);
- the outbox and inbox folders are the same folder, or one is inside the
  other;
- either folder holds a file named like a key (`*.key`), or the TLS key is
  inside one of them (a served folder never holds keys).

## Mode 3: a public outbox

> **Warning: this opens a port to the internet.** Use it only when there is
> no bucket and no WireGuard. Unknown clients are refused at the TLS
> handshake (pinned client keys), every request is signed, and only the
> addresses you list may connect; still, the port is visible to anyone in
> the list's ranges.

Steps 1 to 3 and 5 to 6 are as in mode 2. Start the outbox on a published
port with `--public` and your relay's public address range (the outbox
prints the warning again when it starts):

```bash
docker run -d --name openctem-outbox --restart unless-stopped -p 443:8443 --read-only --cap-drop ALL --security-opt no-new-privileges -v /srv/openctem-outbox:/etc/openctem-outbox:ro -v /srv/openctem-edge/outbox:/srv/outbox:ro -v /srv/openctem-edge/inbox:/srv/inbox ghcr.io/openctemio/sensor:<version>-outbox --listen 0.0.0.0:8443 --public --allow-from 198.51.100.0/28 --outbox-dir /srv/outbox --inbox-dir /srv/inbox --tls-key-file /etc/openctem-outbox/tls.key --client-pin <relay pin>
```

> **Publishing the port (`-p 443:8443`).** Docker's userland proxy can make
> the outbox see the bridge gateway (for example `172.17.0.1`) as the source
> of every connection instead of the relay's address. `--allow-from` then
> refuses the relay: it fails closed. Do not add the gateway's range to
> `--allow-from`: that would admit every local container and any process
> that can reach the published port. Restrict the relay's address in the
> host firewall, or run the outbox with `--network host` and
> `--listen <address>:443`, so the outbox sees the real source address.

The relay's mailbox file then names `https://<edge host address>` as the
`url`. Allow the same ranges in the edge host's firewall too.

## A folder carried across

For a site with no network path at all: the edge writes into a folder, the
folder is carried to the relay host, and back. Both sides use
`"type": "dir"` (the relay) or `SENSOR_EDGE_MAILBOX=dir:<folder>` (the
edge). The edge deletes the pages the platform confirmed it applied.

## Pairing

1. Add the edge in the platform. The console has no page for this yet: a
   person who can manage integrations creates the link through the API
   (`POST /api/v1/integrations/edge-links`). The answer holds the code, shown once, and
   the commands to run.
2. Run that command (`edge run` with `SENSOR_EDGE_PAIR_CODE` in the
   environment, passed through `--env-file /dev/stdin` so it is not in the
   shell history or the process list; use a pinned image version or digest,
   never `latest`). `openctemio-sensor edge pair --code ...` also works but
   puts the code in the command line, which every user of the host sees in
   `ps`; the command warns about it. The edge makes
   its own keys (files 0600 in a 0700 folder), and prints one block:

   ```
     Check: 1234-5678-9012

     Type this check in the console to approve this edge.
   ```

3. Approve the link by sending the check this host printed
   (`POST /api/v1/integrations/edge-links/{id}/approve`). Read it from this host, not
   from anywhere the platform or the mailbox shows it. The first scope
   document follows and the edge starts.

Codes expire after 30 minutes and work once. With
`SENSOR_EDGE_PAIR=deny` on the edge host, a code from the environment (the
console's command) is refused: a person must type it in a terminal on the
edge host (`edge pair` without `--code` prompts for it).

`openctemio-sensor edge status` prints the edge's counters and the scope's
expiry, never a key.

## What the edge runs

- **Passive discovery**, every `passive_every_s` of the scope's plan (at
  least an hour, ±20 %): subfinder on your root names (public sources, never
  your hosts), then dnsx on the names it found inside the scope.
- **Active checks**, every `active_every_s` (at least six hours, ±20 %),
  only while the scope document is in force and only on names the scope
  allows active checks on: httpx (and naabu's top ports, a TCP connect scan,
  when the image has it). A name is skipped when it is excluded, outside the
  active list, does not resolve, resolves to any private, loopback,
  link-local or metadata address, or the host's local policy refuses it.
- The rate is the scope's `max_rate`, through each tool's own rate option
  and the sensor's per-host budget.
- Tools run in the sensor's [tool sandbox](REFERENCE.md#tool-sandbox): no
  tool can read the edge's keys or the bucket credentials. Where the host
  cannot enforce the sandbox, active checks are refused and passive
  discovery still runs.
- The host's [local policy](LOCAL_POLICY.md) applies and can only narrow:
  its target rules, tools and kill switch. While the kill switch is on,
  nothing runs.
- When a scope document expires (30 days by default, 90 at most) the edge
  stops active checks and keeps passive discovery until a new one arrives.
- When the platform revokes the edge, it deletes its keys and state and
  stops.

## Security notes

- **What leaves your network:** only the scope document: public root names,
  public ranges, exclusions, the active list, the pace. No internal name, no
  private range, no finding, no identifier of yours.
- **What the edge sends:** sealed pages to the mailbox, and the requests its
  tools make inside the scope. No telemetry, no error reports, nothing to
  anyone else.
- **What the edge reports:** each result is rewritten into a new report
  holding only public assets inside the scope; the tool's own metadata (the
  edge host's name, the targets it ran on) is not copied. A detail that
  names an internal address or name (a public name whose DNS record points
  at a private address, for example) is removed before sealing, and an
  address or name outside the scope is dropped and counted (`edge status`).
- **If the edge host is compromised:** an attacker learns what the edge
  already had: your public scope and the results about it, which anyone on
  the internet could gather. They cannot read anything from your network,
  reach the platform, or widen the scope: the platform treats edge results
  as evidence, never as permission to scan more, and refuses pages not
  signed by the paired key. Revoke the edge in the console.
- **If the mailbox is compromised** (a stolen bucket credential, the outbox
  container): it holds ciphertext only. It can delay or drop objects; the
  platform notices gaps.
- **The outbox container** mounts the outbox folder read-only and never the
  edge state; it refuses to start if a served folder holds a key file. It
  serves only names of the sync format, through a confined folder root (no
  path outside it, no symbolic link out).
- The edge sensor never listens on any port. The outbox is a separate
  program in a separate image so that the scanner and the server never share
  a process.

## Troubleshooting

| What you see | Why, and what to do |
|---|---|
| `no pairing offer for this code in the mailbox yet` | The relay has not put the offer there yet (it does within a few minutes), the code expired, or the two sides use different buckets or prefixes. Check the relay's mailbox file, then run again. |
| `waiting for the first scope document` | The edge is paired but not approved. Approve it with the check the edge printed. |
| `scope document not read` | The mailbox could not be read, or a document did not verify (another link's, or changed). The last good document stays in force. |
| `a tool sandbox control is missing on this host` | Run the container with the sensor's seccomp profile (above) on Linux 5.13 or newer; until then only passive discovery runs. |
| `subfinder is not in this image` | Use the default sensor image, not `-passive`, `-relay` or a per-tool image. |
| The outbox exits with `reachable from outside a private network` | You gave an all-interfaces or public `--listen`. Use the WireGuard address, or add `--public` and `--allow-from` (mode 3). |
| The outbox exits with `holds a key file` | A `*.key` file is in the outbox or inbox folder. Keys belong in the edge state folder or the outbox's own key folder only. |
| The relay logs `HTTP 403` from the bucket | The relay's credentials lack the actions in the policy above (a missing object is fine: it answers 403 without list permission). |
| `The platform revoked this edge` | The edge deleted its keys and state. Remove the container (`docker rm -f openctem-edge`); to start again, add the edge in the console and run its new command. |
| `SENSOR_ALLOW_PRIVATE_TARGETS=1: an edge checks public addresses only` | Edge mode refuses the switch that lets a sensor scan private ranges. Unset it on the edge host. |
| `this edge is already paired` | `edge status` shows the link. To pair again, revoke it in the console first (the edge then deletes its state). |
