# porthmos-node

The server the [Porthmos](https://github.com/Tolmon/porthmos) desktop app talks to. So far it answers Hello, checks who is asking, records requests, reports its server and keeps its figures' history, sends notifications, reads manifest repositories and applies their blueprints, apps and routes once approved, serves the control plane, lets operators change it and runs queued tasks.

## What it does

`porthmos-node <socket path> <database path>` listens on a local Unix socket. It opens no network port.

- One JSON message per line, from [`porthmos-api`](https://github.com/Tolmon/porthmos-node/tree/main/crates/api). The client sends Hello, the Node answers with its own, and closes if they share no version.
- Who is asking comes from the socket's peer credentials. A later `asking` message must name that same user, with no roles, device or `on_behalf_of`; it gets no reply.
- A `request` (owner only) must pass the same check, carry an `operation_id` not used before and `epoch` 0. The ids are kept in the database, so a restart does not forget them; only the newest 100000 are kept. No operation exists yet: an accepted request does nothing but be audited (it counts against the user's writes) and gets no reply: a peer that sends nothing after it is closed without a `refused`. `revision` is not checked.
- A refused claim, request, role or unknown peer (but not a successful read) is written to `audit.jsonl` beside the database: a hash-chained log that rotates at 10 MiB and keeps five old files. So that nobody can rotate older entries away, at most 10 refusals per user are written in an hour; the rest are counted, and the count is written as `node.refusals_suppressed` when the hour ends (it is lost if the Node stops first). A module's handler (no module exists yet) also checks the caller's roles and the input, limits time and concurrency, answers `node.unavailable` while a module keeps failing, and audits each call before and after.
- Anything else gets `refused` with the error code (and the `operation_id`, for a request) and the connection closes. A peer's `refused` is not answered.
- A message is at most 64 KiB, a connection lasts at most 10 seconds, and 256 run at once, 64 of one user.
- The socket is mode 0660 in a directory that must be closed to other users.
- Data is one SQLite file, mode 0600 in a directory closed to everyone but the Node (the service uses `/var/lib/porthmos-node/node.db`). Starting a newer Node upgrades it, whole or not at all; a database from a newer Node is refused.
- Secrets (`secret://project/environment/name`) are encrypted in that file with `node.key`, made at the first start in a folder of its own, named as the database's with `-key` added (the service uses `/var/lib/porthmos-node-key`); a key found beside the database is moved there. Never back the two folders up to the same place. Keep a copy of the key somewhere else: without it the secrets cannot be read, and the Node does not start rather than make a new one, or take one that is not the database's. Inside the Node, a value is read only through a reader limited to an exact list of references, and only the newest value. Every read, set and delete goes into the audit log with who, the reference and the outcome, never the value, and fails if it cannot be written; a change is written as `requested` before it is made and as done after. A refused read of a name that is neither granted nor stored is logged with a keyed fingerprint instead of the text. Past 10 reads of one secret by one reader in an hour, further reads are only counted (`node.reads_suppressed`); refusals are counted as above, separately for each name and outcome. Owners set and delete them over the socket (see [Users and roles](#users-and-roles)); only `notify` and `repo` are sent the ones their entries name (see [Notifications](#notifications) and [Manifest repository](#manifest-repository)), and `porthmos-deploy` those of an approved app (see [Deploy](#deploy)).

## Control plane

A single copy of the inventory and the desired state, in the Node's database, on whichever server you record them on. Only what a [manifest repository](#reconcile) says is reconciled. They are written on the server:

```sh
db=/var/lib/porthmos-node/node.db
echo '{"address":"10.0.0.2"}' | sudo -u porthmos porthmos-node control $db set server web-1
echo '{"replicas":2}' | sudo -u porthmos porthmos-node control $db set desired shop/prod/web
sudo -u porthmos porthmos-node control $db status    # the current revision, the inventory and the desired state
sudo -u porthmos porthmos-node control $db remove desired shop/prod/web
sudo -u porthmos porthmos-node control $db queue control.summary   # a task for the running Node
```

A body is a JSON object of at most 32 KiB, stored as it is: put `secret://` references in it, never a secret. Each change gets the next revision and an entry in a change log (what later replicas will be fed), and is written to `audit.jsonl` with who ran it; if that fails, nothing changes. Recording the same body again changes nothing, and is audited as `unchanged`. The change log keeps its newest 1000 entries. There are at most 1000 `server` entries and 1000 `desired` ones. It opens no port and needs no running Node.

A client reads them over the socket (capability `control` in `hello`): `control` gives the inventory and the desired state, `tasks` the queued work and its results, one page per connection. Every account with a role can read all of it. Operators change it and queue tasks over the socket (capability `write`, see [Users and roles](#users-and-roles)); the `control` command stays and needs no role.

The running Node runs queued tasks one at a time, whether or not a client is connected, and keeps the result. So far the only operation is `control.summary` (the revision and how many items there are). No role is granted to a task, so only operations that read are allowed. A task runs at most once: one cut off by a restart is marked failed (`node.task_interrupted`). At most 100 wait; the newest 1000 are kept.

## Discovery

`porthmos-module-discovery` reads the server every 5 seconds with the same scripts and parser the desktop uses over SSH ([`porthmos-monitor`](https://github.com/Tolmon/porthmos-node/tree/main/crates/monitor)). A client reads the newest report with `discovery` (the capability `discovery` in `hello`): OS, kernel, uptime, CPU, load, memory, disks, network interfaces, listening sockets, and, as the [privileged helper](#privileged-helper) lists them, interface addresses, systemd's services (merged by the desktop's parser) and Docker's containers. Every account with a role can read it. The process list is [read apart](#processes).

It does not report **which process owns a socket**, which would need more than these requests. Established connections are left out too. A report holds at most 64 disks, 64 interfaces (64 addresses each), 256 listening sockets, 256 containers and 2000 services, and must fit in one message of 64 KiB: if it does not, services that are not running (`inactive`) go first, then half of the sockets, containers or services at a time, and `truncated` is set. What the helper cannot list is named in `problems` (`containers`, `services` or `addresses`) and asked for again a minute later. If the module loses the helper it ends, and systemd starts it again.

### Processes

`processes` (the capability `processes`) answers **operators and above** with what the module last read of the server's processes, as the desktop's parser picks them: the 200 that use the most CPU and the 200 that use the most memory, over as many `processes_page` messages as it takes. The Node puts the user names to them from `/etc/passwd`, which the module may not read.

Command lines can hold secrets. Before they leave the module they lose what the log search's patterns see, and everything after a password-like flag (`--password`, `--token=`, `PGPASSWORD=`, `mysql -p`, `sshpass -p`, `redis-cli -a`, `docker login -p`, `curl -u name:`); such a process has `redacted` set. The patterns miss some: a secret given as a plain argument is sent as it is, which is why viewers get none of the list.

## Metrics

`porthmos-module-metrics` records one sample a minute of what [discovery](#discovery) reads: CPU and each interface's traffic averaged over the minute; load, memory, disks and each container's name, state and memory as last read, and its CPU and network traffic averaged. A running container's figures are those of discovery: CPU in thousandths of one CPU, memory without reclaimable file cache, and bytes received and sent a second over all of its networks (left out for one Docker counts none for, such as one on the server's own network). It reads nothing from the server itself (the Node passes it discovery's reports) and has no access of its own. Loopback and `veth` interfaces are left out; a sample holds at most 16 disks, 16 interfaces and 64 containers, the running ones first, and says so when some were left out.

A client reads a time range with `metrics` (the capability `metrics` in `hello`), and with a `step` in milliseconds one sample for each such stretch (rounded up to whole minutes, averaged as the minutes are), oldest first, one page per connection: a `next` in the answer is the `from` to ask with for the rest. Every account with a role can read it, and nothing can be changed over it. While the module is away the answer is `refused` with `node.metrics_unavailable`.

The samples are in the module's folder, one file a day, only for itself to read. It keeps today and the 7 days before by the minute. An older day is averaged into one sample an hour before its minutes are removed, and those are kept for 365 days; a query returns them like any others, further apart. All of it takes at most 64 MiB, of which the hours get at most 8 MiB, dropping the oldest first (so a server with much to record keeps less than a week of minutes, or less than a year of hours). History from before this version becomes hours as it ages; nothing has to be converted. The minute being read is lost when the module stops. It records only while the Node runs, and records nothing about a container that is not running but its name and state.

### Prometheus endpoints

`porthmos-module-scrape` reads the Prometheus endpoints that the server's owner lists, on the server's own loopback addresses only, so that their figures are in the history too. It does nothing until there is a list: `/etc/porthmos-node/scrape.conf`, a file only root can write (mode 0644; one that others could have written is ignored). Nothing sent to the Node changes it. One endpoint a line, an IP address (not a name), port and path, then the metrics to keep:

```
# at most 8 endpoints
127.0.0.1:9100/metrics node_load1 node_filesystem_avail_bytes
[::1]:8080/metrics process_resident_memory_bytes
```

After a change: `sudo systemctl restart porthmos-module-scrape`. A line it does not take (any other address, no metric named) is said in its log. Endpoints are read every 30 seconds over plain HTTP, without authentication or redirects, at most 1 MiB and 5 seconds each. A sample keeps at most 32 series, in the list's order, each with its labels and its last value of the minute (never an average), and is marked `truncated` when some were left out. Keep the list short: each series is written every minute, within the history's 64 MiB.

## Routes

`porthmos-module-proxy` serves the routes of the [desired state](#control-plane) with the Caddy of the built-in `caddy` blueprint (version 2 or later; without it the module does nothing). Every desired body with a `routes` object counts, written as in the manifest:

```sh
echo '{"routes":{"shop.example.com":{"app":"web","port":8080}}}' |
  sudo -u porthmos porthmos-node control $db set desired shop/prod
```

`port` is the port the app is published on at `127.0.0.1`. `"tls":"off"` serves plain HTTP; without it Caddy gets a certificate. A change is served within a few seconds. The set is taken whole or not at all: with a bad host name or port (80, 443, 2019), a host in two bodies, or a configuration Caddy refuses (such as a host that a file in `/etc/caddy/sites` also serves), the last good routes stay and a `proxy.refused` event says why. They are in `/var/lib/porthmos-caddy/routes.caddy`, which Caddy reads itself, so they are served with the Node stopped and after a reboot.

Caddy asks for and renews the certificates over ACME by itself, and tries again by itself; the Node only tells when it could not. The logs module follows Caddy's journal, and a certificate that could not be got or renewed, for a route or a file in `/etc/caddy/sites`, is a `certificate.failed` event, such as `shop.example.com: dns - NXDOMAIN looking up A for shop.example.com`: the host and the authority's cause, cut in the middle to fit, with secrets and control characters removed. A host is told of once an hour at most; the whole cause is in the [journal](#log-search). What Caddy says while the module is not running is not told until it says it again.

- A route publishes a port of the server's loopback under a host name, so only an owner may add, change or remove a `routes` table over the socket, also by removing the entry that holds it (`node.needs_owner`). Operators may change the rest of such an entry. The `control` command, run on the server, is not limited.
- The module posts the server's Caddyfile, with the routes in it, to Caddy's admin socket. **Whoever can open that socket controls Caddy**: any configuration, which includes serving any file Caddy can read, its certificates' keys among them. Only Caddy, root and the `porthmos-caddy` group can.
- Landlock cannot say which Unix socket a process connects to. So the module's unit shows it, of `/run`, only that socket's folder and systemd's notification socket; it has a network of its own and, by Landlock, no abstract sockets outside it. A socket elsewhere on disk that all may write to would still be open to it.

## Notifications

`porthmos-module-notify` tells ntfy, a webhook, email, Discord, Slack or Telegram when a module stops, when a certificate fails (`certificate.failed`, see [Routes](#routes)), and of every `owner.*` (see [Owner recovery](#owner-recovery)), `check.*` and `reconcile.*` event (see [Checks](#checks) and [Reconcile](#reconcile)). A channel is an entry written on the server:

```sh
db=/var/lib/porthmos-node/node.db
read -rs token; printf %s "$token" | sudo -u porthmos porthmos-node secret set $db secret://node/notify/ntfy-token
echo '{"type":"ntfy","url":"https://ntfy.sh/my-topic","token":"secret://node/notify/ntfy-token"}' | sudo -u porthmos porthmos-node control $db set channel phone
echo '{"type":"webhook","url":"secret://node/notify/hook"}' | sudo -u porthmos porthmos-node control $db set channel hook
echo '{"type":"email","server":"smtp.example.com:587","from":"porthmos@example.com","to":"you@example.com","user":"porthmos","password":"secret://node/notify/smtp"}' | sudo -u porthmos porthmos-node control $db set channel mail
# Discord and Slack: the address of an incoming webhook, stored as a secret. Telegram: the bot's token, stored as one.
echo '{"type":"discord","url":"secret://node/notify/discord"}' | sudo -u porthmos porthmos-node control $db set channel discord
echo '{"type":"slack","url":"secret://node/notify/slack"}' | sudo -u porthmos porthmos-node control $db set channel slack
echo '{"type":"telegram","token":"secret://node/notify/telegram","chat_id":"-1001234567890"}' | sudo -u porthmos porthmos-node control $db set channel telegram
```

- **Secrets:** `secret set` reads the value from stdin (one line break at its end is dropped), never from an argument. A channel may name only `secret://node/notify/<name>`; tokens, passwords and Discord and Slack webhook addresses must be secrets, and an address that is itself the credential can be one, unless the channel also has a token. The Node passes the values to this module only, which keeps them in memory: they are in none of its files, log lines or events. Reads are audited. Anyone who can write a channel decides where its secrets are sent, so channels are written with `control` on the server only, not over the socket.
- **Addresses:** `https`, or `http` to loopback. Email is SMTP submission with TLS required: from the start on port 465, by STARTTLS on any other, `AUTH PLAIN`. Certificates are checked against the server's authorities. Redirects are not followed. Link-local and multicast addresses are never reached, so no cloud metadata service at `169.254.169.254` is.
- **Chat services:** Discord and Telegram messages are cut to their limits of 2000 and 4096 characters. A name in a message pings nobody on Discord or Slack. `api` in a Telegram entry names a self-hosted Bot API server instead of `https://api.telegram.org`.
- **Test:** a new or changed channel sends a test message; raise its `test` number to send another. The result is a `notify.sent` or `notify.failed` event.
- **Delivery:** each channel has its own queue of 32, so one that fails holds up no other. Three tries, then `notify.failed` (which is not itself sent) and a line in the journal. A `check.*` message is acknowledged to the checks module only once every channel has taken it, so a channel with no room holds back what follows of that group for the others, for up to a day. A `check.*` or `owner.*` message is then kept in the module's folder and tried again every 5 minutes for a day, ahead of what came after it, so a channel that is down or a restart of the Node does not lose it; it may arrive twice. The rest is best effort: it is dropped after its tries, and lost when the Node or the module stops. At most 30 messages per channel an hour; further `check.*` and `owner.*` messages wait for their turn, the rest are counted and told in one. `check.*` is only taken from the checks module, `certificate.failed` only from the logs module and `reconcile.*` and `owner.*` only from the Node itself. A new channel, value or entry takes effect within seconds, without a restart. At most 16 channels.

## Checks

`porthmos-module-checks` asks an address on a schedule and says when it stops answering, watches the server's CPU, memory and disks and says when one is nearly full, or counts the lines of the journal or a log file that hold a text. A check is an entry written on the server (or over the socket, see below):

```sh
db=/var/lib/porthmos-node/node.db
echo '{"type":"http","target":"https://shop.example.com/health","group":"shop"}' | sudo -u porthmos porthmos-node control $db set check web
echo '{"type":"tcp","target":"127.0.0.1:5432","group":"shop","interval":30}' | sudo -u porthmos porthmos-node control $db set check database
echo '{"type":"certificate","target":"example.com:443"}' | sudo -u porthmos porthmos-node control $db set check certificate
echo '{"type":"cpu","interval":300}' | sudo -u porthmos porthmos-node control $db set check cpu
echo '{"type":"memory","above":85}' | sudo -u porthmos porthmos-node control $db set check memory
echo '{"type":"disk"}' | sudo -u porthmos porthmos-node control $db set check disks
echo '{"type":"log","target":"Out of memory"}' | sudo -u porthmos porthmos-node control $db set check oom
echo '{"type":"log","target":" 502 ","source":"file:nginx","above":20,"group":"shop"}' | sudo -u porthmos porthmos-node control $db set check bad-gateway
sudo -u porthmos porthmos-node control $db remove check database
```

- **Kinds:** `http` gets the address and wants a 2xx status, or the one in `status`; redirects are not followed. `tcp` wants a connection to `host:port`. `certificate` wants a TLS connection to `host:port` with a certificate the server trusts, of that name, with 14 days or more left.
- **Figures:** `cpu`, `memory` and `disk` miss while the server is `above` that percentage (90, 1 to 99). CPU is of all cores over the few seconds before the try, memory what is not available, disk the space used of its size. `disk` takes a mount point as `target`; without one it judges every disk but loop devices, such as snaps. A named disk that is not mounted misses, and so does one mounted under `/tmp` or `/var/tmp`, which the discovery module does not see. They are judged by what the discovery module read in the last minute; without that they stay as they were. They recover after three passes in a row, so that a figure near its limit is not told of back and forth, and take no `timeout`. To be told only of a lasting load, raise `interval`: three tries in a row must miss.
- **Times:** every `interval` seconds (60, at least 10), each try at most `timeout` seconds (10, at most 60). Three misses in a row make it failing, one success passing again (three for [figures](#checks); a [log check](#log-checks) has its own). At most 100 checks, 16 tried at once.
- <a id="log-checks"></a>**Log checks:** `target` is a fixed text of at most 256 bytes, not a pattern, and case matters. `source` is `file:<name>` of a file listed for [log search](#log-search), or the journal without one; containers cannot be counted. Every `interval` the logs module counts the lines added since the last count, after removing secrets as for a search, and only the number leaves it. More than `above` (0 to 255, 0 without it) is failing at once; three counts within it end that. At most 16 log checks. A source that cannot be read, or an interval with too much to read whose part read is not over the limit, makes a passing check unknown, and three in a row make it failing (`could not be counted`). A journal search that fails is made again for the same time. What is written while the logs module is down, or to a file just before it is rotated, is not counted.
- **Groups:** checks with the same `group` are told of as one: `check.failed` when the first of them fails, `check.recovered` when all pass again. A check without one is its own group, under its name. [Notifications](#notifications) sends both.
- **Silence:** `"silence_until":"2026-12-31T06:00:00Z"` on a check. It runs and shows as before and causes no message; what still holds when the time passes is told then.
- **State:** a client asks the Node `checks` for how each stands and why it last missed; the journal has each miss (`journalctl -u porthmos-module-checks`). It is kept, so a restart tells nothing again; a new target starts over. A `check.failed` or `check.recovered` is announced again every 5 minutes, and at a restart, until [notifications](#notifications) has queued it, for at most a day; so none is lost while the Node or notify is down. The event list and a channel may then show it twice, and its time is that of the announcement notify got.
- **Addresses:** any but link-local and multicast ones, so private and loopback ones can be checked. A target is stored as written, so put no password or token in one.
- **Over the socket:** an owner, and no other role, may set and remove a check (`set_item` and `remove_item` of kind `check`), judged as by `control`: whoever writes one can have the server probe private addresses. Reading the control plane does not list checks.
- **Silence over the socket:** an owner may send `silence_check` with a check's name and `until`, at most 7 days ahead (capability `silence`). It changes only `silence_until`, also shortening a longer one, and is audited; a name that is no check is refused.
- A server cannot report its own death: check it from a second one.

## Manifest repository

`porthmos-module-repo` reads a project's [manifest repository](https://github.com/Tolmon/porthmos-node/tree/main/crates/manifest) over SSH with the server's own `git` and `ssh`, with a deploy key kept in the secret store, and keeps the last checkout that validated. Its routes can be [applied](#reconcile). On the server:

```sh
db=/var/lib/porthmos-node/node.db
ssh-keygen -t ed25519 -N '' -f deploy          # add deploy.pub to the repository as a read-only deploy key
sudo -u porthmos porthmos-node secret set $db secret://node/repo/shop < deploy && rm deploy
echo '{"url":"ssh://git@github.com/you/shop.git","branch":"main","host_key":"ssh-ed25519 AAAA...","key":"secret://node/repo/shop","check":1}' |
  sudo -u porthmos porthmos-node control $db set repo shop
```

- **The entry** is recorded under the project's name, which the repository's `project.toml` must say too. `url` is `ssh://user@host[:port]/path` only. `host_key` is the server's public host key (type and base64): compare it with what your provider publishes. No other key is accepted, and nothing is trusted on first use.
- **The key** has no passphrase. Make it for this one repository and give it no write access. The Node passes it to this module only, which writes it to a folder in memory for as long as a fetch takes; `ssh` reads it from there. It is in no argument, environment variable, log line or event, and what `git` and `ssh` print is not copied anywhere. Reads are audited. Entries are written with `control` on the server only.
- **When:** when the entry or the key changes; raise `check` to read again. There is no polling and no webhook.
- **Result:** a `repo.read` or `repo.failed` event with the project's name; the journal has the commit id, or a code: `repo.no_key`, `repo.auth`, `repo.host_key`, `repo.unreachable`, `repo.no_branch`, `repo.invalid`, `repo.other_project`, `repo.unsafe_file`, `repo.too_large`, `repo.timeout`, `repo.broken`, `repo.local`, `repo.interrupted` (the module was killed twice while reading it, such as by a manifest too big to parse within its memory), and for a [polled](#reconcile) one `repo.no_host` or `repo.no_environment`. After a failure the last good checkout stays. An entry without `environment` and `host` is read only when it, its key or its `check` changes; one with them is polled (see [Reconcile](#reconcile)).
- **The repository is not trusted:** a shallow fetch of the one branch, over SSH only, into a throwaway bare repository with no configuration or hooks. Nothing is checked out: only `project.toml`, `env/*.toml` and `blueprints/*.toml` are written, from their blobs; a symbolic link or submodule in their place is refused, and submodules are never fetched. A fetch takes at most 2 minutes, 64 MiB of disk and 32 MiB a file, within the module's memory limit, so a large repository cannot be read; the manifest's files are at most 1 MiB each and 8 MiB together. At most 8 repositories.

## Reconcile

The [blueprints](#blueprints), [apps](#deploy) and routes of a manifest repository are applied to this server, one approval at a time. Add to the `repo` entry which environment and which of the manifest's `hosts` this server is; both are set here, so the repository cannot choose them:

```bash
echo '{"url":"ssh://git@github.com/you/shop.git","branch":"main","host_key":"ssh-ed25519 AAAA...","key":"secret://node/repo/shop",
  "environment":"prod","host":"web1"}' | sudo -u porthmos porthmos-node control $db set repo shop
sudo -u porthmos porthmos-node control $db status | jq .reconcile   # the pending plan and its id
sudo porthmos-node approve 3f9a0c1d2e4b5a69                 # shows what will be allowed to run, asks, and approves
```

- **Poll:** every `every` seconds (60; 5 to 86400) the branch is looked at (`git ls-remote`) and fetched only when it has moved. After a failure to reach it the wait doubles each time, up to 15 minutes.
- **Plan:** the routes to apps on `host` are compared with those of the desired entry `<project>/<environment>`. The plan lists what is added, changed and removed; read every host name and port, as each publishes a port of the server. It fails, instead of being offered, when another entry serves one of its hosts, the proxy would refuse it, or the manifest does not have the environment or host.
- **Approve:** every plan, whatever `apply` in the repository says: commits are not signed yet, so a push proves nothing about who made it. The id covers the commit and the entry before and after. A newer commit, or a change to the entry or the `repo` entry, gives another id, and the old one approves nothing. `sudo porthmos-node approve` is for the server only, not the socket, and only root may run it (see [Approval](#approval)).
- **Order:** blueprints, then apps, then routes.
- **Applied:** the entry's `routes` are replaced (its other keys stay), and `applied` is said once the proxy says Caddy serves them. If it cannot, the plan is `failed`; the desired entry keeps the new routes and the proxy keeps trying them, so **no route change of any project is served** until that is put right by a new commit and approval, or `control set desired`. Without the [caddy blueprint](#routes) it stays `applying`.
- **Not applied by this version:** blueprints that are not built in, and apps that need what [deploy](#deploy) lacks, are named in the plan under `not_applied`. Nothing undoes a change made by hand; `drifted` says that the entry's routes or apps are no longer the approved ones.
- **Events:** `reconcile.pending`, `reconcile.applied` and `reconcile.failed` go to [notification](#notifications) channels. Removing the `repo` entry stops polling and leaves the routes.

### Approval

Approving takes root on the server. `porthmos-blueprints` and `porthmos-deploy` do not take the Node's word that a plan was approved: they run only what `sudo porthmos-node approve <plan>` has recorded in `/var/lib/porthmos-approvals` (root's, closed to everyone else, one file for each project). A compromised Node, or anyone who controls its user, cannot write there.

- **Read what is shown.** The Node makes the plan, so treat it as a claim: the command prints exactly what it will record (blueprints with their versions, every app's image, ports and variables, and what is removed), in printable ASCII with anything else escaped, and records it only on `yes`.
- **Secret values are not covered.** The record binds each secret's name and version, not its value: **a compromised Node can hand an approved app a different value for an approved variable**.
- **What else it can still do:** hold work back, apply an approved app again, or remove again what the record lists as removed. Routes are not root's work and stay the Node's.
- **A new approval replaces the record**, so nothing older can be used again.
- **Upgrading:** a plan approved by an earlier version has no record, so what it had still to run is refused (`approval.missing`) and is planned again. Running containers are left as they are.
- `control … approve` alone only tells the Node: its blueprints and apps are then refused.
- **Built apps:** the record holds the repository, commit and folder, and `porthmos-deploy` has `porthmos-build` build exactly those, so the Node cannot put another image in their place. It covers the source, not what `FROM`, `apt` or `npm` fetch on the day (see [deploy](#deploy)).

Codes: `approval.missing` (no record), `approval.not_approved` (not what the record says), `approval.used` (a blueprint already run under it), `approval.untrusted` (the record or its folder is not root's alone).

## Blueprints

A manifest may name the [blueprints](https://github.com/Tolmon/porthmos-node/tree/main/crates/blueprint) that come built into the Node, by name and version:

```toml
[blueprints.web]
hosts = ["web1"]
source = "builtin:caddy"
version = 2
```

- **Which:** `docker-host`, `caddy`, `k3s-server`, `k3s-agent`, `argocd`, `vm-host` and `ssh-ca`, run in this order. Not `node` or `node-remove`, which replace the Node. **A blueprint file of the repository is never run** (`blueprint.own_refused`): it would be any command as root. Another name or version is refused too (`blueprint.unknown`, `blueprint.version`).
- **Plan:** under `blueprints`, each that will run with its version and the title of every step; the commands are those in `crates/blueprint/blueprints`. It runs once: again only when its name or version changes, after it failed, or for another environment. One that leaves the manifest is left as it is.
- **Failure:** the first step that fails stops the approval. The later blueprints, the apps and the routes of that plan are left alone (`reconcile.not_run`), **nothing is reverted**, and `status` names the failed step and those that changed something (`changed`). It is offered again under `blueprints`; only a new approval runs it. A step's error output is not kept: apply the blueprint from the desktop to see it.
- **Time:** 15 minutes a command and 30 a blueprint, then its processes are stopped (`blueprint.timeout`). A package installation cut off this way may need `dpkg --configure -a`.
- **Limits of some:** `docker-host`'s `ssh-keys-only` refuses when run here unless password login is already off: it cannot see that a key login works. `k3s-agent` and `ssh-ca` need their files in place on the server first.

### porthmos-blueprints

A third root service (`porthmos-node blueprints`, units `porthmos-blueprints.socket` and `.service`) is all that runs them.

- **Who:** `/run/porthmos-blueprints.sock` is mode 0600 and the Node's user's; the kernel's peer user id is checked again. No module reaches it.
- **What:** one line naming a project, a blueprint, its version and the approved plan's id. There is no field for a command or a file. One runs at a time. After `caddy` changed something it also restarts the proxy module.
- **Audit:** each run is written to `/var/lib/porthmos-blueprints/audit.jsonl` before it starts and after it ends, and refusals too.
- **Trust:** it is not contained, being root that installs packages. It runs only a blueprint that root's [approval](#approval) of that plan lists, once for each approval, and no command of anyone else's.

`sudo scripts/blueprint-check.sh` checks this on a throwaway server without Caddy. CI runs it in the Debian and Ubuntu virtual machines.

## Deploy

An app of the manifest for this host runs as a Docker container once its plan is approved. It needs Docker (the `docker-host` blueprint).

```toml
[apps.web]
image = "ghcr.io/acme/shop:1.4.2"
hosts = ["web1"]
ports = ["8080:80"]            # 127.0.0.1:8080 to the app's port 80; a route names 8080
env = { LOG_LEVEL = "info", DATABASE_URL = "secret://shop/prod/database-url" }
```

In place of `image`, an app may be built on the server from a Dockerfile (see [builds](#builds) for what that needs):

```toml
build = { git = "https://github.com/acme/shop.git", commit = "0123456789abcdef0123456789abcdef01234567", folder = "web" }
```

`git` is a public repository over HTTPS, `commit` the full hash (a branch or tag is refused), `folder` the one that holds the `Dockerfile`, if not the top one. **Approval covers the source, not the image:** `FROM`, `apt` or `npm` fetch what is there on the day, so the same commit built later may differ; pin `FROM` by digest where that matters. An approved app is `building` before it is `pulling`; a change of ports or variables alone builds nothing, as long as the image is still here. Builds run one at a time and hold up no other project, removal or route of one; the routes of the same approval wait. A failed build fails the app with its `build.*` code; without Docker on the server the Node asks again. The last 5 logs of each app are kept, and the newest is printed, control characters removed, by:

```bash
sudo -u porthmos porthmos-node control $db build-log shop web
```

The value of a secret is set on the server or by an owner, and is never in the repository:

```bash
read -rs value; printf %s "$value" | sudo -u porthmos porthmos-node secret set $db secret://shop/prod/database-url
```

- **Plan:** the same plan and id as the routes, under `apps_added`, `apps_changed` and `apps_removed`, with every image, port and variable name; `warnings` names images without a digest. Only a change of the manifest's text is a change: a tag that moves in the registry is not noticed. `status` and reading the control plane over the socket show variable names only, of the desired entries too; plain values are kept in them as they are. A desired entry whose `env` is not a map, such as one copied from either, is refused.
- **Secrets:** a variable whose value is `secret://<project>/<environment>/<name>`, of the project (the `repo` entry's name, whatever the manifest says) and environment this server applies; another's is refused (`deploy.secret_refused`), and one that is not set waits (`deploy.secret_missing`). `warnings` names each with its version. The approval covers the versions: a new value is a new plan, and one set after the approval is not deployed (`deploy.secret_changed`). The Node reads the value when it deploys, and keeps it out of its database, the audit logs, plans, `status` and errors. **Docker keeps a variable on disk in clear, and anyone who can talk to Docker (root, the `docker` group) can read a container's environment** (`docker inspect`), as can the app itself, which may print it in its log. A deleted secret stays in a container that already runs.
- **Order:** apps first, then the routes, so a route does not appear before its app. A route to an app that failed stays as it was. An app that leaves the manifest is taken away, after the rest unless a new app needs its port.
- **Replacing:** the image is pulled, the old container stopped and the new one started. It counts as applied when it still runs 10 seconds later; otherwise it is removed and the old one started again. A few seconds of downtime.
- **One try for each approval:** an app that failed, or whose container is gone (`deploy.missing`), is in the next plan under `apps_changed`. While the service or Docker cannot be had, the Node asks again. An old container that cannot be started again after a failed replacement (`deploy.recover_failed`) fails the app like any other error: it is kept, stopped, and the other apps go on.
- **State:** `status` shows each approved app as `pending`, `pulling`, `applied` or `failed` (with a code), what Docker calls it now and the image digest it runs. Events: `deploy.applied` and `deploy.failed`. Over the socket any role may ask `apps` (capability `apps`) for the same, in pages: each project's pending plan and failure code, and each app's image, ports, state, code and environment names, never values. Approving stays on the server.
- **What cannot be deployed yet** is listed under `not_applied` and never partly run; an app that already runs is left as it is: secret files, a host port below 1024 or 2019, images that declare a volume, private registries. No health checks, limits of its own, Compose or logs in the desktop.
- **Running:** Docker starts apps again after a reboot (`unless-stopped`); they run with the Node stopped. Removing the `repo` entry leaves them.
- **Disk:** where Docker's logging driver is `json-file` (its default) or `local`, each app's log is kept to 3 files of 10 MiB; with another driver it is left to that. After each change, images are removed that the service's own pulls brought and that no container, running or not, uses; they are pulled again when needed. An image that was there before, or that got another name since, stays, and volumes are never removed. A `docker pull` by hand of the very name an app used cannot be told apart. Both apply from this version on: containers made earlier keep their settings until replaced, and images pulled earlier stay.

### porthmos-deploy

A second root service (`porthmos-node deploy`, units `porthmos-deploy.socket` and `.service`), apart from the read-only helper, is all that changes Docker.

- **Who:** `/run/porthmos-deploy.sock` is mode 0600 and the Node's user's; the kernel's peer user id is checked again. No module reaches it.
- **What:** `apply` (project, environment, app name, image, ports, variables, and the values of those that are secrets), `remove`, `report` and `build` (project, environment, app name, repository, commit and folder), one line of at most 64 KiB. An unknown operation or field is refused. It builds every Docker request itself: there is no way to ask for a mount, device, capability, host network, privileged mode or command.
- **Refused:** names other than a-z, 0-9 and `-` (at most 63); an image that is not a plain reference, or whose registry has a port, no dot, is an address or ends in `localhost`, `local`, `internal`, `lan`, `home` or `arpa` or `invalid`; host ports below 1024, 2019, or one twice; more than 16 ports, 64 variables or 16 KiB of them, or a `secret://` value left without one; more than 32 apps; images that declare a volume; a name held by a container it did not make.
- **Built images:** `docker load` takes an image's names from its archive, which here comes from a build that ran a stranger's code. So the archive is never passed on: the service reads it, keeps the configuration and the layers, and writes a new one that names them `porthmos.invalid/<project>/<environment>/<app>:<commit>-<hash of the build>` and nothing else. No manifest may name `porthmos.invalid`, so no app runs another's build. Refused: over 4 GiB or 128 layers, less free disk than twice the archive and 1 GiB, a link or any path `docker save` does not write, a declared volume. These images are removed like pulled ones once unused.
- **Every container:** bridge network, ports on 127.0.0.1, `no-new-privileges`, 512 processes, 512 MiB of memory without swap, of Linux capabilities only `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `KILL`, `NET_BIND_SERVICE`, `SETGID` and `SETUID` (no raw sockets, device nodes or `chroot`), the label `porthmos.app`. Pulls are without a login.
- **Audit:** each change is written to `/var/lib/porthmos-deploy/audit.jsonl` before it is made (variable names, not values), and refusals too. A secret's value goes to Docker and nowhere else.
- **Trust:** it applies only an app exactly as root's [approval](#approval) records it (secret values apart), and removes only what that lists. No approval gets root through it; the reader of built archives is root's code that reads a build's output, so a flaw in it would be root's. An image is untrusted code: it has outbound network, the cloud metadata address included, and reaches what listens on Docker's bridge. A public registry name that resolves to a private address is not caught: the service has no network, and a lookup of its own would not bind Docker's, which resolves again and follows the registry's redirects.

`sudo scripts/deploy-check.sh` checks this against a real Docker and systemd. CI runs it in the Debian and Ubuntu virtual machines.

## Builds

`porthmos-build` builds an image from a Dockerfile in a public Git repository, with a rootless Docker of its own, for an [app](#deploy) that names one. Only `porthmos-deploy` can ask it, and only for the repository, commit and folder that root's [approval](#approval) records; the image goes from one to the other and passes nothing the Node or its user can write. It needs the distribution's packages, which the Node's package only suggests:

```sh
sudo apt install docker.io docker-buildx uidmap slirp4netns rootlesskit   # Debian: also docker-cli
```

- **Request:** one connection to `/run/porthmos-build.sock` (mode 0600, root's; the peer is checked again), one line naming project, environment, app, repository, commit and folder, each checked again. The answer is a line (`{"log":N,"image":M}` or `{"error":"build.…","log":N}`), the end of the log (at most 1 MiB) and the image as `docker save` writes it. One build at a time; the next waits. `porthmos-deploy` takes nothing of it as a name or a path, and hands the Node only the code and the log.
- **`# syntax=` is ignored:** every Dockerfile is read by the frontend in `PORTHMOS_BUILD_SYNTAX` (`docker/dockerfile:1`, pulled from Docker Hub like a base image; `sudo systemctl edit porthmos-build` names a mirror's).
- **Where it runs:** systemd starts the unit for that one build and everything ends with it: Docker, BuildKit, every step. It runs as `porthmos-build`, which the package gives one range of 65536 subordinate ids in `/etc/subuid` and `/etc/subgid`; a build step is never root on the server. The Node's folders and the other services' sockets are hidden from it.
- **Network:** public addresses only. Private, link-local (cloud metadata) and carrier-grade NAT ranges are denied to the whole unit, and so are the server's loopback and every address the server itself holds, public ones included: an nftables rule for the build user (`inet porthmos_build`, loaded before each build; the build does not start without it) rejects them, except port 53 on loopback. A `nft flush ruleset` during a build removes the rule until the next one. Names are resolved through the server's `systemd-resolved` stub, a resolver on loopback or a public one; a resolver on a private address, or on another address of the server, is denied and builds fail.
- **Limits:** 30 minutes (`build.time_limit`), an image of 4 GiB (`build.image_too_large`), 2 GiB of memory without swap (`build.memory_limit`), one CPU, 10 GiB for everything in `/var/lib/porthmos-build`, and one file for each 4 KiB of that (`build.disk_limit`, also when the folder cannot be measured after a build). The folder is measured every 5 seconds, so a fast write can pass the limit by what it writes in between. `sudo systemctl edit porthmos-build` changes them.
- **Cache:** kept between builds, one Docker data root for each app in `roots/`, so one app's build cannot read or change what another's cached, and each pulls its base images itself. Each keeps up to about half of the folder's limit. Before a build, while the folder is more than half full, the other names' roots are removed, the longest unused first, A built image is removed once it is sent. A folder over the limit loses every root.
- **Log:** the Node keeps each app's (see [deploy](#deploy)); the last build's whole output is also in `/var/lib/porthmos-build/build.log`; requests are in `audit.jsonl` beside it. A build runs as the user that owns both, so one that broke out of Docker could change them.
- **Less shut in than our other units.** Rootless Docker needs the setuid `newuidmap`, so this one unit has `NoNewPrivileges=no`, may make namespaces and has no system call filter. A hole in `newuidmap` or in the kernel's user namespaces is within reach of Docker's daemon here, not of a build step.

`sudo scripts/build-check.sh` checks this against a real Docker and systemd. CI runs it in the Debian and Ubuntu virtual machines.

## Log search

`porthmos-module-logs` searches a server's logs when asked: the journal, the files its owner lists and Docker's containers. Nothing is copied, stored or indexed. A file is listed on the server:

```sh
db=/var/lib/porthmos-node/node.db
echo '{"path":"/var/log/nginx/error.log"}' | sudo -u porthmos porthmos-node control $db set logs nginx
# one server or more, over your own ssh, merged by time
scripts/logs-search.py --source journal --source file:nginx --source container:web --contains timeout \
  ssh://anna@web-1 ssh://anna@web-2
```

- **Who:** the **operator** role (capability `logs` in `hello`). Lines hold more than the rest of the socket shows: every user's messages, and whatever a program was careless enough to write. Each request is audited with who, the source and the times, never the text searched for or a line. One search at a time, 300 pages an hour for one user.
- **Question:** one source, a time range, a plain text (case and all, at most 256 bytes; empty for all) and a cursor. The answer is newest first, at most 500 lines and one message of 64 KiB, with a `next` when there may be more. It works for at most 5 seconds, so a page can be empty and still have a `next`.
- **Secrets:** [`porthmos-redact`](https://github.com/Tolmon/porthmos-node/tree/main/crates/libs/redact) removes what its patterns see, and a line that is only a long run of base64 (a private key's) is removed too. The text is looked for in what is left, so a search cannot be used to guess at a secret. **It will not catch every secret.**
- **Lines are hostile:** escape sequences and control characters are removed, and a line is cut at 2 KiB (of which the first 8 KiB are looked at).
- **Journal:** all of it, read by `journalctl` as a member of `systemd-journal`.
- **Files:** under `/var/log` only, readable by the group `adm` (or anyone), at most 32. Links are followed only within `/var/log`. Only the file itself, not what was rotated away. A line has a time only if it starts with one written as RFC 3339; others are not filtered by time.
- **Containers:** through the [privileged helper](#privileged-helper), by name. Docker with a log driver it can read back.

## Supported systems

- Debian 13
- Ubuntu Server 26.04

CI boots each one's official cloud image (x86_64), installs the `.deb`, reaches the Node through sshd and checks what a test module cannot do, by its own sandbox and by its systemd unit. It boots Ubuntu 24.04 too, to see that its older kernel is refused. arm64 is built and not run.

The Node needs Linux 6.12 or later with Landlock enabled, and refuses to start without it, saying so (`journalctl -u porthmos-node`); there is no weaker sandbox for older kernels. Other distributions may work and are not tested. A container has its host's kernel, so it is the host's that counts.

## Modules

Each module (discovery, metrics, proxy, scrape, notify, checks, repo and logs) is a systemd service and socket of its own, shipped in the package as `porthmos_node::module::units` writes them; what a module may access is what its unit says (`systemctl cat porthmos-module-<name>`).

- **User and files:** its own system user, and one folder, `/var/lib/porthmos-modules/<name>`, closed to everyone else. It cannot read the Node's key, database or audit log, or another module's folder.
- **Network:** none, but for scrape's loopback and the connections out of notify and checks (`Access::Outbound`: the host's network, anything but link-local and multicast addresses, TCP and UDP, nothing listens). Repo's is the same (`Access::Fetch`), with reading `/etc/passwd` (`ssh` looks its user up; the module restarts when that file is replaced, as by `useradd`) and a folder in memory besides. Proxy reaches [Caddy](#routes) through a Unix socket. Nothing root-equivalent (the Docker socket, installing packages, restarting services) is ever granted to a module. What the discovery and logs modules may ask the [privileged helper](#privileged-helper) grants none of them.
- **Reading the host** (`Access::ReadHost`, only discovery): it may read `/proc`, `/sys/class/net`, `/sys/devices`, `/sys/module/kvm_intel` and `/sys/module/kvm_amd` (for whether KVM nests), and shares the host's network namespace to see its interfaces and sockets. It still can open no socket. Its unit alone has `ProtectProc=default`, so that it sees every user's processes, with their command lines, for the [process list](#processes); the other modules have `invisible`. A server whose `/proc` is mounted with `hidepid` still hides them, and the list then says `processes.hidden`.
- **Loopback** (`Access::Loopback`, only scrape): it shares the host's network namespace, and systemd has the kernel drop every packet between its processes and any address but loopback (`IPAddressDeny=any`, `IPAddressAllow=localhost`). By its own Landlock and seccomp it makes only TCP sockets (no UDP, raw or MPTCP), connects only to the ports in its list and never listens. It may turn a Unix socket it already has towards another local one, which the others may not. No other access to the network can be declared yet.
- **Caddy** (`Access::Caddy`, only proxy): see [Routes](#routes).
- **Logs** (`Access::Logs`, only logs): the journal and `/var/log` as a member of `systemd-journal` and `adm`, of `/proc` only the boot id, and no network. It runs `journalctl`, held to the same rules, and also to follow Caddy's (see [Routes](#routes)). See [Log search](#log-search).
- **Limits:** 64 MiB of memory and no swap, 32 tasks, a quarter of one CPU.
- **Itself:** at its start (`module::run`) it also applies Landlock and seccomp: it writes only its folder, reads and runs what is under `/usr`, reads what it declared, and can open no socket (scrape, notify, checks and repo: only those above; proxy: only Unix stream sockets).
- **Restarts:** systemd restarts a module that fails, or whose watchdog stops for 10 seconds, after a pause that grows from 100 ms to 30 seconds.

The Node connects to `/run/porthmos-modules/<name>.sock`, which only the `porthmos` user can, and that starts the module (`supervisor` in the library). It publishes `module.stopped` when it loses one.

Modules tell each other what happened over the event bus (`bus` in the library): an event has a `kind` such as `service.stopped` and what it is `about`, each at most 128 bytes. A module writes it on its stdout and gets the others' on its stdin, both the Node's connection; the Node stamps the sender and announces `module.stopped` itself. A subscriber more than 256 events behind loses the oldest.

A client reads events with `events` (the capability `events` in `hello`), and gets at most 64 at once with a cursor for the next request. With nothing new the Node waits up to 7 seconds, unless 32 requests are waiting already, then answers and closes. It keeps the newest 512 events, at most 128 from one source, in memory: a restart forgets them, and `lost` in the answer tells the client to re-read the current state. Every account with a role sees every event, so `about` is a name, never a path with credentials, a command or a value (`certificate.failed` also gives the cause, redacted as a log line is).

A module is a crate named `porthmos-module-*`. CI fails if one depends on another.

To add one: its crate in `modules/<name>`, its line in `scripts/layers.py`, a `src/bin/porthmos-module-<name>.rs` in `porthmos-node` that passes its work to `module::run` (with its `Access`), its name in `MODULES`, its `.service` and `.socket` in `crates/node/debian/` (a test keeps them equal to what `units` writes; `WRITE_UNITS=1 cargo test --test units` rewrites them), its user in `porthmos-node.sysusers`, and both its binary and `unit-name` in the package's metadata. A module hands the Node its current state with `bus::report`; the Node keeps the latest until the module goes.

## Privileged helper

Docker's socket is as good as root. A small helper of its own (`porthmos-node helper`, units `porthmos-helper.socket` and `.service`) reads it for the modules; only [porthmos-deploy](#porthmos-deploy) and [porthmos-blueprints](#porthmos-blueprints) change anything. It answers five questions:

```
-> {"operation":"containers.list"}
<- {"containers":[{"id":"…","name":"web-1","image":"nginx:1","state":"running","status":"Up 2 hours",
                   "ports":[{"ip":"0.0.0.0","private":80,"public":8080,"protocol":"tcp"}]}]}
-> {"operation":"containers.usage"}
<- {"usage":[{"id":"…","cpu_ns":81234,"system_ns":912345678,"cpus":2,"memory_bytes":10485760,"rx_bytes":1024,"tx_bytes":512}]}
-> {"operation":"services.list"}
<- {"services":{"units":[{"name":"ssh.service","load":"loaded","active":"active","sub":"running","description":"…"}],
                "files":[{"name":"ssh.service","state":"enabled"}]}}
-> {"operation":"interfaces.list"}
<- {"addresses":[{"index":2,"address":"10.0.0.2","prefix":24}]}
-> {"operation":"containers.logs","container":"web-1","since_ns":0,"until_ns":1798711200000000000,"lines":500}
<- {"logs":["2026-12-31T09:59:59.000000001Z GET / 200"]}
```

- **Who:** the socket `/run/porthmos-helper.sock` is mode 0660, owned by `porthmos-module-discovery` with the group `porthmos-helper`, which the logs module's unit adds it to. The helper checks the peer's user id from the kernel too, and answers discovery the first four questions and logs the fifth, never the other's. The Node and the other modules cannot reach it. Both modules connect before they shut themselves in.
- **What:** only those five. The first four take no arguments. Another operation or any extra field is refused, the connection closes, and the refusal is written to `/var/lib/porthmos-helper/audit.jsonl` (rate limited like the Node's). Of the answered requests only `containers.logs` is logged, with the container's name, before the lines are sent: past 10 reads of one container in an hour further ones are only counted, and a read that cannot be recorded is refused.
- **A container's log:** the name must be one Docker allows and is only compared with the list; the request line holds the id Docker gave, two times and a count (at most 500). At most 2 KiB of each line is kept and 5 seconds spent. Docker cannot give the newest lines before a time, so for a range that ends before now it sends the whole range and the helper keeps the newest: of a very large log, ask for a narrower range (`logs.too_slow`).
- **Usage:** that list again, then `GET /containers/{id}/stats?stream=false&one-shot=true` for each running one (at most 256; ids of hex digits only, as Docker gave them), all within 5 seconds or nothing. Only the CPU counters, the memory figures and the network byte counts (summed) are kept.
- **Containers:** one fixed `GET /containers/json?all=true` on `/run/docker.sock`. Labels, the environment and the command line are never read. Podman and other runtimes are not supported.
- **Services:** `ListUnits` and `ListUnitFiles` on systemd over `/run/dbus/system_bus_socket`, spoken by the helper itself: `systemctl` is not run.
- **Addresses:** one `RTM_GETADDR` dump on a netlink route socket that systemd makes in the host's network namespace and passes in (`ListenNetlink=route`). The helper stays in a network of its own and cannot make such a socket; with no capability it can change nothing over this one. It could still use it to read the host's links, addresses and routes, or to listen for their changes.
- **Limits:** each answer within 4 MiB and 5 seconds, one at a time. What cannot be had is answered `{"error":"helper.docker_unavailable"}` (or `services_`, `interfaces_`), never part of a list.
- **Held by systemd, not contained:** uid 0 with Docker's socket and systemd's bus is as good as full root, so what limits the helper is its code (fixed questions, arguments for one only). Its unit narrows the rest: root with no capabilities, no network but that one socket, a read-only system, filtered system calls, and only its own program and `/usr/lib` executable. It never starts a program or a shell.

`sudo scripts/helper-check.sh` checks this against a real Docker and systemd. CI runs it in the Debian and Ubuntu virtual machines.

## Install

```sh
cargo deb -p porthmos-node
sudo apt install ./target/debian/porthmos-node_*.deb
sudo usermod -aG porthmos "$USER"   # who may connect, as a viewer
python3 scripts/hello.py /run/porthmos-node/node.sock   # after logging in again
```

## Users and roles

One Linux account per person. Its role is the groups root puts it in; SSH keys and certificates only decide who may log in to it.

| Role | Groups | May |
| --- | --- | --- |
| viewer | `porthmos` | read what the socket offers |
| operator | `porthmos`, `porthmos-operator` | also set and remove desired state (but not [routes](#routes)) and server entries, queue tasks, and [search logs](#log-search) |
| owner | `porthmos`, `porthmos-owner` | all of that; also set and remove [checks](#checks), list, set and delete secrets, and send `request` |

```sh
sudo usermod -aG porthmos,porthmos-operator anna
sudo gpasswd -d anna porthmos-operator   # takes it away
```

- The Node looks up the account's groups at each connection, not the groups of the SSH session: a removal takes effect at the next connection.
- What a role does not allow is refused, as is an account in none of these groups (`node.no_role`, `node.needs_operator`, `node.needs_owner`).
- Every change and every refusal is in `audit.jsonl` with the user, the role and the object (successful reads are not); a refusal is `denied` when it is for want of permission or over the write limit, else `failed`. A user gets 60 changes an hour (`node.write_limit`; a restart starts the count again) and 64 open connections.
- A change over the socket has `epoch` 0, as there is no control plane yet, and an `operation_id` that is never run twice for one user.
- Owners set and delete secrets over the socket (capability `secret_write` in `hello`; `set_secret`, `delete_secret`) and list their names and newest versions (capability `secret_list`; `list_secrets`, a page of 128 per connection). Nothing reads a value back. A value is not empty, is UTF-8 and travels only in the message, never as an argument or environment variable. The Node wipes every buffer it frees, and never puts a value in an answer, a log or the audit log. The newest 10 versions of a secret are kept.
- A user with sudo on the server is above all roles.
- `sudo scripts/roles-check.sh` checks this on an installed test machine.

### Owner recovery

Keep a way back before you need it:

- **A second owner:** `sudo usermod -aG porthmos,porthmos-owner bob`.
- **The offline recovery key:** a server set to trust a CA has your recovery key in root's `authorized_keys`. Keep its private half offline.

Whoever has root (with that key, the console or sudo) makes an account an owner with:

```sh
sudo porthmos-node recover-owner anna
```

It only adds the two groups, is audited (`node.owner_recover`) and is alerted on every notify channel (`owner.recovered`). It needs the Node to have started once, so that its audit log exists.

The Node also looks at the owners once a minute and audits and alerts on every account that became one or stopped being one (`owner.added`, `owner.removed`), however that was done, also while it was stopped. The first look after an install or upgrade only records them. The alerts tell of a change; they do not prevent one: root can stop the Node, or edit what it keeps. A network account whose *main* group is `porthmos-owner` is not seen.

`scripts/notify-check.sh` checks this, with the alerts.

## Reaching it from another machine

The server's sshd is the only way in: the Node opens no port, and sshd forwards its socket as your own account, so the Node sees you and not sshd. The account must be in the `porthmos` group (a connection opened before it joined does not count), which makes it a [viewer](#users-and-roles).

```sh
ssh -N -L "$XDG_RUNTIME_DIR/porthmos-node.sock:/run/porthmos-node/node.sock" you@server
python3 scripts/hello.py "$XDG_RUNTIME_DIR/porthmos-node.sock"   # in another terminal
```

This needs sshd to allow forwarding, which it does by default. `AllowStreamLocalForwarding no`, `DisableForwarding yes`, a key restricted with `no-port-forwarding` or `restrict`, or a certificate without `permit-port-forwarding` blocks it.

Such an account can run the bridge instead, a plain SSH command that relays stdin and stdout to the socket:

```sh
ssh -T you@server porthmos-node bridge
```

It needs `porthmos-node` on the server's `PATH` (the package installs it in `/usr/bin`) and takes another socket path as an argument. It runs as your account, so the group and identity rules are the same, adds no privilege and opens no port. One run is one connection: it ends when the Node closes it, and after 11 seconds at the latest. A forced command (`command=`, `ForceCommand`, a certificate's `force-command`) stops it. The desktop app does not connect to the Node yet.

`sudo scripts/sshd-check.sh` checks both ways against the installed Node with a throwaway sshd, keys and users, with certificates too: one reaches the Node until it expires; two operators and a viewer, each with their own, do what their role allows and are named in the audit log, and one operator's certificate is refused on the other's account. It changes the Node's desired state, so it is for a test machine only. The Node does not read certificates; sshd checks them and the Node sees the account. CI runs it.

## Releases

Pushing a tag `v<version>` on `main`, matching the version in `Cargo.toml`, publishes for Linux x86_64 and arm64 (the supported systems are listed above; arm64 is not tested):

- `porthmos-node_amd64.deb`, `porthmos-node_arm64.deb`: the whole Node, with its modules and units. Install the Node with these.
- `porthmos-node-*.tar.gz`: the `porthmos-node` binary and the license only, in the form the updater takes.
- `latest.json` (lists the archives) and `SHA256SUMS` (archives and packages), each with a `.sig` from [`porthmos-release`](crates/release).

To check a download, in the folder holding it:

```sh
porthmos-release verify --in SHA256SUMS --sig SHA256SUMS.sig
sha256sum -c --ignore-missing SHA256SUMS
```

### Building a release again

Every release run builds each target twice and stops if the two differ. To check a release yourself, on Ubuntu 22.04 with `rustup`, `git` and `cargo-deb` 3.8.0, from a clone at the tag:

```sh
scripts/release-build.sh x86_64-unknown-linux-gnu porthmos-node_amd64.deb
sha256sum porthmos-node_amd64.deb  # compare with SHA256SUMS
```

The script pins Rust, the paths in the binaries and the dates in the package. The C compiler and linker are Ubuntu's and are not pinned, so an update of them can change the bytes. `latest.json` records when it was made, so it differs between runs. v0.1.0 was built before this and cannot be reproduced.

The annotated tag's message becomes the release notes. A run started by hand signs with a throwaway key and publishes nothing. A manifest expires 365 days after its release.

### Signing key

The release job signs with `PORTHMOS_SIGNING_KEY`, a secret of the `release` environment, which is limited to `v*` tags; it holds the same key as the desktop app's. Set it with `gh secret set PORTHMOS_SIGNING_KEY --env release --repo Tolmon/porthmos-node`. Without the key, or with one that does not match the key `porthmos-release` trusts, the job fails and publishes nothing.

To release, once CI has passed on `main`:

```sh
git fetch origin && git tag -a v0.1.1 origin/main && git push origin v0.1.1
```

## Layout

- `crates/`: the Node (`node`), what only it and the desktop app use, and the updater and release tool.
- `crates/libs/`: general libraries (`audit`, `error`, `exec`, `redact`, `shell-risk`). They depend only on each other.
- `modules/`: the Node's modules, one crate each.

`scripts/layers.py` holds which crate may depend on which.

## License

[PolyForm Noncommercial 1.0.0](LICENSE), except the crates whose `Cargo.toml` says `MIT OR Apache-2.0`: those are licensed under either, at your option, with the licence texts in their folders (`crates/ca` has no copy of its own).
