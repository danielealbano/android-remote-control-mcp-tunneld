# tunneld — Project Reference

`tunneld` is a self-hosted, abuse-resistant **end-to-end-encrypted tunnel server** that gives the
Android Remote Control MCP app (`android-remote-control-mcp`) a stable public hostname. The phone needs no inbound
port, no static IP, and no paid tunnel service. External clients (Claude.ai, `mcp-remote`) establish
TLS **directly with the phone**, which holds a publicly-trusted (WebPKI) certificate for its assigned
hostname `<name>.<tunnel-domain>`. tunneld is the internet edge on raw TCP `:443`: it peeks each
ClientHello (SNI/ALPN/version/JA4), routes on SNI, and splices the **opaque encrypted byte stream** to
the phone — it can NEVER read tunnel traffic.

This document is the operational entry point. The system internals live in
[`ARCHITECTURE.md`](ARCHITECTURE.md); the wire contract lives in [`PROTOCOL.md`](PROTOCOL.md); the
deployment quickstart lives in the [README](../README.md); the full decision record is
[Plan 3](plans/3_e2e_encrypted_tunneling_20260817175922.md), and for the dial-back/data path
[Plan 16](plans/16_entry_node_dial_back_20261014192454.md); the name claim (the Valkey claim lock that replaced Plan 3's
write-verify claim) is described in [`ARCHITECTURE.md`](ARCHITECTURE.md) §6.

## 1. Topology

One binary (`tunneld serve`) is the internet edge AND the tunnel bridge — there is **no reverse proxy**
(no Cloudflare, no Traefik). Run **one replica per host**; replicas exchange control messages over an
internal mTLS HTTP/2 **mesh**, and the phone dials back to the node where a public connection entered, so no
tunnel data crosses nodes.
**Valkey** holds transient control state (routing/rate-limit/concurrency — everything TTL'd); a plain
**S3** bucket (any provider; MinIO locally) holds the durable state (name registry, connection logs,
rejected-enrollment evidence, attestation history, lists of phones seen).

```mermaid
flowchart LR
  phone["Android phone (Android Remote Control MCP app, holds WebPKI cert)"]
  client["MCP client (Claude.ai / mcp-remote)"]
  ta["tunneld A (raw :443 SNI edge)"]
  tb["tunneld B (owns the phone)"]
  valkey[("Valkey (transient state)")]
  s3[("S3 / MinIO (durable state)")]
  prom["Prometheus / Grafana"]

  phone -- "outbound mTLS control (HTTP/2)" --> tb
  client -- "TLS to name.tunnel-domain" --> ta
  ta -- "mesh control: open" --> tb
  tb -. "OPEN (control)" .-> phone
  phone -- "dial-back connection" --> ta
  ta <--> valkey
  tb <--> valkey
  ta <--> s3
  tb <--> s3
  prom -. "scrape internal listeners" .-> ta
```

**Never publish tunneld's mesh (`:9443`) or internal (`:9090`) ports** — only the raw edge `:443` and, when a CA uses HTTP-01 or
`--dialback-https=false`, the plain listener `:80` (ACME HTTP-01 answers and plain dial-backs) are public; the mesh + metrics are reachable on the internal network only. The tunnel relays opaque TLS, so
there is no proxy trust boundary and no `X-Forwarded-For` handling: the client's IP is the peer address
of the raw TCP connection.

## 2. Identity and authentication

- **Two-phase attested enrollment.** Phase 1 (server-TLS `POST /api/v1/enroll` on `--enroll-host`): the phone
  submits an Android hardware key-attestation chain + an identity CSR; tunneld verifies the seven-point
  attestation predicate + key binding, assigns a random tunnel name (base32), and signs a bootstrap
  **identity (mTLS) cert** with its internal CA (CN = the assigned name). Phase 2 (mTLS `POST /api/v1/issue` on
  `--control-host`): the phone — now knowing its name — submits a TLS CSR for `<name>.<tunnel-domain>`;
  tunneld re-verifies attestation, and issues the **public WebPKI cert** via server-run ACME. See
  [`PROTOCOL.md`](PROTOCOL.md) §2.
- **Server-run ACME chain**: Let's Encrypt → Google Trust Services → ZeroSSL, with automatic spillover,
  a per-CA validation method (DNS-01 / HTTP-01 / TLS-ALPN-01; defaults LE + GTS TLS-ALPN-01, ZeroSSL HTTP-01 — answered by tunneld's own listeners from Valkey, so any replica answers), and short-lived certs renewed on a uniform ~4.7-day cadence.
  Each CA is optional: Let's Encrypt is used unless `--acme-dir-le` is empty, GTS only for the EXISTING accounts
  listed in `--acme-gts-account` (one per Public CA project, each with its EC private key in PEM at
  `<acme-account-dir>/accounts/<id>.key`; tunneld looks them up by key and never creates them), ZeroSSL only when its EAB pair is set. Issuance is planned against per-CA budgets kept in Valkey (token
  buckets per registered domain, account, name and request rate), so a CA is asked only when it has budget; a
  429 makes that account wait out its Retry-After cluster-wide. The phone holds the TLS private key;
  only CSRs leave it. Every successful issuance — phone cert, renewal or reserved-host cert — logs
  `certificate issued` at Info with the issuing `ca`, the `name`, the `serial`, `not_after` and the
  number of certificates in the chain (`chain_certs`).
- **mTLS with role separation, NO public-side mutual auth.** The phone authenticates to tunneld with its
  identity cert over the outbound HTTP/2 control connection; replica↔replica mesh uses distinct
  **mesh-role** certs (SAN = node id). The public edge does NO client-cert auth (it relays opaque TLS).
- **Revocation is the ban engine ONLY** (no CRL): a `tunnel-name` ban refuses the phone at the control
  plane (control connection, `/api/v1/issue`, mTLS dial-back) and, on ban reload, closes its live control
  connection; the splices opened through it then end on every node (`close_reason=ban-evict`) — live traffic
  is stopped, not only new admissions. The public edge checks only the client address (`ip` / `cidr` /
  `country`).
- **The tunnel authenticates NOTHING it relays** — it cannot (the bytes are opaque TLS). The phone's own
  app is the sole authenticator; a tunnelled deployment MUST keep the app's bearer/OAuth enabled.

## 3. Public surface

The public edge is raw TCP `:443`. It peeks the ClientHello and dispatches by SNI:

| SNI | Behaviour |
|---|---|
| any SNI, first ALPN protocol `acme-tls/1` (checked before the rows below) | ACME TLS-ALPN-01 validation: answered locally with the challenge certificate; no pending challenge → closed (`no-route`); never spliced |
| `<name>.<tunnel-domain>` | resolve the route → have the owner send `OPEN`, wait for the phone's dial-back to this node, splice opaque TLS to it |
| `--enroll-host` | terminate locally: server-TLS enrollment endpoint (Phase 1) |
| `--control-host` | terminate locally: mTLS phone control plane (`/api/v1/control`, `/api/v1/data`, `/api/v1/issue`) |
| anything else / no route | connection closed (`no-route`) |

When a CA uses HTTP-01 or `--dialback-https=false`, a plain `:80` listener (`--acme-http-listen`) serves `/.well-known/acme-challenge/<token>` for pending challenges (one request per connection) and, with `--dialback-https=false`, the phones' plain dial-backs (`GET /api/v1/data`, authorised by the one-time token only; any other method on that path → 405); anything else → 404, `acme-http-miss`.

There is no HTTP method/path allowlist on relayed traffic — the phone terminates TLS and enforces its
own routes. Client-supplied `X-Forwarded-*` are irrelevant (opaque relay).

## 4. Abuse containment

### Caps (defaults; `--limit-*` / `TUNNELD_LIMIT_*` unless noted)

| Cap | Flag | Default |
|---|---|---|
| Bandwidth (per tunnel, per direction) | `--limit-bandwidth` | `1mbit` (≥ 16384 B/s) |
| Reads/packets per second (per tunnel, per direction) | `--limit-packets` | `100` |
| Traffic / tunnel / 24h window (UTC-aligned, per direction) | `--limit-traffic-day` | `1gb` |
| Traffic / tunnel / 7d window (epoch-aligned, per direction) | `--limit-traffic-week` | `4gb` |
| Concurrent data streams / tunnel, all nodes together (a full cap evicts the entry node's least-active evictable stream, else the most idle one on another node — [`ARCHITECTURE.md`](ARCHITECTURE.md) §2) | `--limit-concurrent` | `4` |
| New public TCP connections / source IP | `--limit-conn-rate` | `10`/s |
| Enrollments / source IP | `--limit-enroll-hour` + `--limit-enroll-minute` | `20`/h AND `2`/min |
| Pre-bind control handshakes / node | `--limit-stream-pending` | `64` |
| All inbound connections / node | `--max-clients` | `10000` |
| Successful public-cert issuances / tunnel / 7d | `--issue-per-week` | `3` |
| Connection idle / min-rate / eviction | `--limit-conn-*` | see config |

Caps are uniform by design — no per-path exceptions, no bulk-transfer carve-outs. Operators raise the
`--limit-*` values; they never patch the code.

### ACME issuance budgets

| Budget | Flag | Default |
|---|---|---|
| LE new certificates / registered domain | `--acme-budget-le-domain` | `50/168h` |
| LE new orders / account | `--acme-budget-le-orders` | `300/3h` |
| LE certificates / exact name | `--acme-budget-le-name` | `5/168h` |
| GTS new orders / account | `--acme-budget-gts-orders` | `100/1h` |
| GTS requests / account | `--acme-budget-gts-requests` | `120/1m` |
| GTS `/cert/` requests / account | `--acme-budget-gts-cert-polls` | `50/1m` |
| ZeroSSL new orders / account | `--acme-budget-zerossl-orders` | `200/1h:40` |
| ZeroSSL requests / account | `--acme-budget-zerossl-requests` | `240/1m` |
| Order attempt deadline LE / GTS / ZeroSSL | `--acme-attempt-timeout-{le,gts,zerossl}` | `20s` / `60s` / `90s` (each ≤ `100s`) |
| First certificate poll LE / GTS / ZeroSSL | `--acme-poll-first-{le,gts,zerossl}` | `2s` / `3s` / `15.2s` |
| Following polls | `--acme-poll-interval` | `2s` |

When a CA's challenge answer carries no `Retry-After`, tunneld supplies 1 s (2 s for GTS), so a pending validation is
re-checked after ~1–2 s instead of lego's 5 s default; lego then stops re-checking after 100× that value (100 s, or
200 s for GTS), and every attempt deadline is capped at 100 s. Only the CA's default certificate chain is downloaded; alternate chains are never fetched. A GTS or ZeroSSL order
starts only when its account's request budget can carry a whole order (9 requests, capped at its burst; prepaid and refunded when unused,
except that a 429 on the account makes its running orders drop their unused prepaid requests, so those are charged to the shared budget again),
and an order already finalized when its deadline passes gets 30 s more to fetch its certificate. Rates are `<count>/<period>[:<burst>]` token buckets. The registered domain is the certificate name's eTLD+1
(Public Suffix List), as Let's Encrypt counts it. A renewal of an LE certificate on LE draws only the per-name
budget, for phone names and tunneld's own reserved hosts alike.

### Ban / geo engine

One or more `--ban-file` (hot-reloaded on mtime, entries UNIONed): `ip`, `cidr`, `country XX`,
`tunnel-name`. `country` entries expand at reload from a DB-IP Country Lite CSV
into a longest-prefix-match table (one lookup per connection). The ban check is the FIRST handler-level
check on every ingress edge (public `:443`, the plain `:80` listener — ACME HTTP-01 and plain dial-backs — `/api/v1/enroll`, `/api/v1/control`), keyed on the trusted client IP — including CA validation connections, so an IP/CIDR/country ban can fail HTTP-01 / TLS-ALPN-01 issuance (DNS-01 is unaffected). A peer address that does not parse as an IP cannot be ban-checked and is refused before the ban gate (fail closed). Country
codes in repo artifacts are placeholders (`XX`/`YY`). The `fetcher` compose service keeps a Spamhaus
DROP-derived ban file and the DB-IP CSV fresh (atomic `mv` handoff).

## 5. State + retention

- **Valkey (transient, TTL'd):** routing entries, node registry (plus the `nodes` id set used to reach every
  live node), rate-limit windows, the per-tunnel stream cap (`conc:{name}` — a sorted set: one member per live
  public connection = its dial-back token, score = its expiry in unix ms; expired members are pruned at
  admission, `Charge` refreshes the stream's own member, release removes it, TTL 3 × `--limit-conn-idle`; the
  day/week traffic quotas persist across reconnects), the merged per-tunnel byte counters (in the routing `tunnel:{name}` key), the per-second
  bandwidth (`bw:`) + packet (`pkt:`) windows and the per-direction day/week traffic
  (`traf:{name}:{dir}:day/week:{n}`) windows, single-use enrollment nonces, per-account ACME wait-until/backoff and 429 mark (`acme-429:`, longer than any order lives), the ACME issuance budgets (`acme-budget:{bucket}` token buckets, the per-node in-flight orders `acme:inflight:{bucket}:{node}`, the per-CA lock `lock:acme-budget:{ca}`), ACME challenge material (`acme:alpn:` / `acme:http:`, 10 min) the reserved-host issuance lock (`lock:acme-self:`, 10 min), the name-claim lock (`lock:claim:`, `--registry-claim-settle`, never released) and the shared reserved-host cert (`acme:self-cert:`, until the cert's NotAfter — it holds the private key, so Valkey must stay private). Every
  key gets a TTL in the same round-trip as its write — via `SET EX`, a `SETNX` lock, a pipelined
  `EXPIRE NX` right after the `INCR` for the self-healing transient `bw:`/`pkt:` per-second AND `traf:`
  day/week windows, or a pipelined `PEXPIRE` (the `conc:{name}` and `nodes` sets); the per-account ACME
  wait-until is a pipelined `EXPIRE GT` + `SET NX EX` and the in-flight order sets a pipelined `EXPIRE NX` +
  `EXPIRE GT`, so neither TTL is ever shortened; NO Lua/WATCH/MULTI-EXEC. No permanent Valkey state.
- **S3 / MinIO (durable):** the name registry (`names/<name>`), connection logs (per-node JSONL objects
  `tunnel-logs/<yyyy>/<mm>/<dd>/<file-start>-<node-id>.jsonl`, all tunnels mixed — every line carries its
  `tunnel`; each node spools events in `--conn-log-dir` and uploads one object per clock-aligned 5-minute
  window, or per 16 MiB, then deletes it locally),
  rejected-enrollment evidence (`rejected-enroll/…`), the lists of phones seen (one object per node process per
  UTC day, `phones-seen/<yyyy>/<mm>/<dd>/<node-id>.json`: each phone with a control connection on that node that
  day and its first and last time seen, uploaded every 15 minutes, within about two minutes of the end of the day
  and at shutdown, for the active-users count, §6), and the attestation history
  (`attestations/<name>/<time>-<rand>.json`: the submitted attestation chain of each successful enrollment
  and certificate request of the name, with the device the phone reported when it sent one, the last 10 kept — after each certificate request tunneld lists the name's
  history and deletes the older ones; the answer waits for the write, at most 5 s, and a failed write is logged and
  never refuses the phone) — plain
  `GetObject`/`PutObject`/`DeleteObject`/`ListObjectsV2` only
  (no conditional writes), so any plain-S3 provider works; name uniqueness comes from a per-name
  Valkey claim lock plus a GET-absent check before the PUT, not from conditional writes. **PRE-GO-LIVE**, validate a provider with a read-after-write
  probe (PUT → GET → overwrite-PUT → GET returns the newest body; a GET of a missing key returns 404
  `NoSuchKey`).
- **Connection-log spool (local, transient):** `--conn-log-dir` (a persistent volume, locked by one process)
  holds the not-yet-uploaded files; an S3 outage loses nothing below its 1 GiB cap, and leftover files are
  uploaded at the next start. Its `phones-seen/` subdirectory holds the lists of phones seen: the current day's
  list stays there, every other one is deleted once uploaded, and a list another process left is uploaded at the
  next start.
- **Retention** (a one-time lifecycle setup on the bucket by the operator; tunneld never reads or writes
  bucket configuration, so its S3 credential needs only read, write and delete on the objects plus list on
  the bucket — on AWS-style IAM `s3:GetObject` / `s3:PutObject` / `s3:DeleteObject` on the objects and
  `s3:ListBucket` on the bucket, without which a missing key answers 403 instead of 404): name registry
  **indefinite**, connection logs **90 days** (rule `tunnel-logs-expire`, prefix `tunnel-logs/`),
  rejected-enrollment evidence **30 days** (rule `rejected-enroll-expire`, prefix `rejected-enroll/`), the lists
  of phones seen **63 days** (rule `phones-seen-expire`, prefix `phones-seen/`: the active-users count reads the
  last 60 days and the rest is a margin; R2 counts the age from each list's last upload), the
  attestation history **the last 10 per name** (tunneld deletes the older ones; no rule), tunnel
  content **never** (it is opaque and never stored). The bundled compose stack (local dev) sets no rules. The
  refused-apps report (§6) keeps its permanent list in the same bucket as `refused-apps/attempts.json`, the
  registered-phones count (§6) its state as `registered-phones/state.json`, and the busy-clients check (§6) its
  alerted addresses as `busy-clients/alerted.json`, all with no rule; tunneld never reads or writes them.

## 6. Observability

The internal listener (`--internal-listen`, never published) serves `GET /metrics` (Prometheus,
aggregate families only — NO per-tunnel labels), `GET /healthz` (`200` if Valkey is reachable, else `503` carrying
the Valkey error), `GET /api/v1/admin/tunnels/list?cursor=&count=` (a paginated tunnel-name list — ONE SCAN step,
client-driven, no ranking; a malformed `cursor` or a non-positive/malformed `count` is a `400`) + `POST /api/v1/admin/tunnels/stats` (names → per-tunnel node/bytes/conc/bw/day/week, live tunnels
only), `GET /api/v1/admin/nodes` (the node registry), and the per-tunnel actions `POST /api/v1/admin/tunnels/{name}/reissue` (force a RENEW_NUDGE) and
`POST /api/v1/admin/tunnels/{name}/terminate` (every node evicts its in-flight public splices, `close_reason=admin-terminate`, and the owner closes the phone control connection — ephemeral, the phone reconnects); reissue is routed to the owner node and terminate is sent to every node
over the mesh `/api/v1/mesh/control` RPC (see `docs/PROTOCOL.md` §5). Cap-hit events are logged deduplicated (first hit per `(tunnel, reason)` immediately,
then ≤1 summary/min), each as a plain sentence naming the refusal and its reason; routine internet noise
(`handshake-timeout`, `ban`, `conn-rate`, `acme-http-miss`) logs at Info, every other reason at Warn — EXCEPT `no-route`, whose tunnel value is attacker-controlled (raw SNI): it is
metric + Debug-line only, never keying the dedup map, so it cannot flood the logs. Connection logs are
spooled and uploaded per node (JSONL, see §5); `tunneld_connlog_dropped_total` counts every event lost to
a full 5000-event queue, a failed local append, the 1 GiB spool cap, still being queued when
`--shutdown-grace` expires, or arriving after shutdown. `tunneld_acme_budget_ratio{ca,account,budget}` is the
remaining issuance budget (0–1) per CA account; `tunneld_acme_rate_limited_total{ca}` counts the CAs' 429 answers.
At Debug level every ACME HTTP request logs its outcome (`the certificate authority answered a request`, `a request
to the certificate authority failed; …` or `… was not sent; …`) and every completed enrollment / issuance step logs
`enrollment step finished` / `certificate issuance step finished`, each with its duration, to diagnose slow enrollments (server-side processing only:
the request-body transfer and the response write are not timed).
Grafana provisioning (`deploy/grafana/`) ships seven
dashboards: Health (one red/green tile per check, grouped, with the failing-check count on top and two
`eth0` traffic charts per node: the 24 h average as a percentage of the 90 Mbit/s limit and the last minute as a
percentage of the 150 Mbit/s limit), Nodes overview and Node detail (`node_exporter`, the podman exporter, WireGuard
handshake and ban-list ages), Valkey and Sentinel (the Redis/Valkey exporter), tunneld overview and detail, and
Refused apps (the refused-apps report's table, below).
They expect every Prometheus target to carry a `node` label (and `service="valkey"|"sentinel"` on the Valkey
exporter targets), host textfile metrics `wireguard_peer_latest_handshake_timestamp_seconds`,
`wireguard_peer_{receive,transmit}_bytes_total`, `banlist_file_mtime_timestamp_seconds{file}` and
`arc_refused_app_attempts` / `arc_refused_app_{first,last}_seen_timestamp_seconds{app,key,version,ip}` and
`arc_registered_phones` / `arc_registered_phones_by_country{country}` / `arc_registered_phones_counted_timestamp_seconds` and
`arc_active_users{window}` / `arc_recurring_active_users{window}` / `arc_active_users_counted_timestamp_seconds`, and — for
Health — blackbox-exporter jobs `blackbox-enroll` / `blackbox-connect` (TLS probe of each node's public `:443`
for the enroll / control host) and `blackbox-healthz` (each node's internal `/healthz`). `deploy/prometheus/` holds the scrape config and alert rules; the compose stack does not run
Prometheus or Grafana.
Secrets, key material, and tunnel payloads are NEVER logged.

A public status board can read each node's state from `infra/status-report/`: a systemd timer on every node sends a
few numbers every 30 s, with no inbound access and no dependency on Prometheus or another node: that tunneld answers,
that it can reach Valkey (`/healthz`), that the node's own Valkey is up (`redis_up` from its exporter), and how many
Valkey pool timeouts, real ACME failures and issuances happened since the last report. A CA rate limit is not a
failure (`tunneld_acme_issue_total{result="rate-limited"}`). The values per node live in
`/etc/tunneld/status-report.env` (`status-report.env.example`). `infra/status-report/install.sh` installs it on every
node in a config file; its settings come from the command line or the environment (`--help` lists them).

The refused-apps report (`infra/refused-apps/`, built with `make refused-apps`) keeps a permanent list of refused
enrollments, so a copy of the app that tried to enroll stays on file after its 30-day refusal records expire. A
systemd timer runs it once a day on two or more nodes, each at its own time and at least 30 minutes after the one
before, so no lock is needed: the first run of the day does the work. A run reads `refused-apps/attempts.json` and
does nothing when its `last_report` date is already today. Otherwise it reads every refusal record under
`rejected-enroll/` and adds the attempts not on the list yet: app id, time, source address, signing key, app version,
and `verified` — the chain verified to a Google root before the refusal, the key is hardware-backed on a locked phone
with verified boot, and no certificate of the chain is on Google's revocation list. It then sends one Telegram
rich message with a table per app and signing key (day, time, source address, tries) of the new attempts, or
saying there were none (split into numbered parts above Telegram's 500 blocks or 32768 characters per message),
saves the list with today's date, and rewrites the node_exporter textfile `arc_refused_apps.prom` behind the
Refused apps dashboard. App ids in `REFUSED_APPS_HIDE_APPS` stay on the list but are left out of the message and
the textfile. The first run after missed days covers all of them. A failed run sends a message
saying so and saves nothing, so the next node or the next day sends the report; a day without any message means no
node ran. The bucket settings come from tunneld's own `/etc/tunneld/tunneld.env` (`TUNNELD_S3_*`), the rest from
`/etc/tunneld/refused-apps.env` (`refused-apps.env.example`). `infra/refused-apps/install.sh` installs it on every
node in a config file (`--help` lists its settings).

The registered-phones count (`infra/registered-phones/`, built with `make registered-phones`) fills the Phones
registered box of the tunneld overview: the phones enrolled since a first counted day
(`REGISTERED_PHONES_ENROLLED_SINCE`, a UTC day, `YYYY-MM-DD`) that got a certificate, renewed or not. It also fills the
Registered phones by country map and the Registered phones per country list: the countries those phones connected
from. It keeps a state, `registered-phones/state.json` in the bucket: the first counted day, a read-from time, every
counted name with its enrollment time, every country each phone connected from with the first time it did (no
address), and a read-from time for the connection logs. The state only grows, so a counted name stays counted even after its name record is
purged, and the tool never deletes it. Each node also keeps the last state it saved, in
`/var/lib/arc-registered-phones/state.json` (mode 0600). A systemd timer runs it every hour on one or two nodes,
each at its own minute at least 30 minutes apart, so their hourly runs do not update the state at the same moment;
if two runs ever overlap (the count the installer starts runs at install time), the next run's merge of the bucket
and node copies puts back a name the later save left out. A run merges the
bucket copy and its node copy (names from both, reading again from the older read-from time; countries from both, each
at its earliest time; the connection logs from the later of their read-from times, as each copy holds the countries of
the logs before its time); when the bucket copy
is missing it starts from the node copy and logs a warning, and it starts a new state only when neither exists. A
copy that cannot be decoded, or that counts from another day than the one configured, stops the run without
changing anything. The run then lists `names/` and reads, 16 at a time, only the records of names it has not
counted yet that were last written no earlier than the read-from time; a counted name stays counted, so it is
never read again. It adds those with an issuing CA and an `enrolled_at` on or after the day, and sets the read-from
time to one hour before the run started (the hour covers clock differences between the nodes and the bucket).
It then lists the whole of `tunnel-logs/` (one object per node every 5 minutes, over the 90 days the logs are kept)
and reads, 16 at a time and in the order they were uploaded, the connection logs uploaded no earlier than the
connection logs' read-from time (every one in a new state), each read allowed the run's whole 100 s instead of the
bucket client's usual 30 s, as a connection log can grow to 16 MiB. From each phone connection
start it takes the phone name, the address and the time; it gives the address its country from the DB-IP Country
Lite file tunneld's country bans use (`REGISTERED_PHONES_COUNTRY_FILE`, by default
`/srv/tunneld/banfiles/dbip-country-lite.csv`) and records the country with the first time the phone connected from
it. The logs are read in batches of 256; a run starts no new batch 50 s after it started (the listing counts too; the
batch under way finishes) and sets the connection logs' read-from time to the upload time of the
first log it left, so the next run reads on from there (the first run on a bucket full of logs spreads over several
runs); once every log is read, the time becomes one hour before the run started. A country file that cannot be read
changes no country and leaves the connection logs' read-from time as it was, so the next run reads the same logs
again. An object under `tunnel-logs/` that is not a connection log, a line that is not a connection event, and a log
removed before it is read are logged and skipped. The run saves the state on the node and then in the bucket, and
rewrites the node_exporter textfile `arc_registered_phones.prom` with the number of counted names, the counted names
per country they connected from (`arc_registered_phones_by_country{country}`: a name counts in every country it
connected from, so the countries add up to more than the names, and `country="unknown"` counts those with no
connection on record, or none from an address the country file covers; such a connection is not read again when the
file is updated) and the time of the count (`arc_registered_phones_counted_timestamp_seconds`). A new state reads from one hour before the first counted day:
a record is first written when its phone enrolls, so a record last written before that was enrolled before the
day. A run that fails, or does not finish within 100 s, logs why and leaves the textfile as it was; the state is
changed only by a run that read the registry and the connection logs without an error (the node copy is still saved when the bucket save
fails, and the other way round). The box shows the largest count across the nodes whose count is less than two
hours old, so a count that stops being renewed — a failing run, or a job that no longer runs — drops off the box
within two hours, and the box is empty only when no node has a newer one; the map and the list take every row from the node
with the most recent count less than two hours old (the unknown row shrinks as a run finds countries, so the largest
value across the nodes would be the oldest), and the list adds a Total row with that node's count. The map's background tiles are Grafana's default
basemap (CARTO), loaded by the viewer's browser, so the map needs internet access from the browser. The bucket settings come from tunneld's
own `/etc/tunneld/tunneld.env` (`TUNNELD_S3_*`, an empty one is refused), the first counted day from
`/etc/tunneld/registered-phones.env` (`registered-phones.env.example`). `infra/registered-phones/install.sh`
first checks the whole config file (a bad line, no node, or two run minutes less than 30 minutes apart installs
nothing), then checks on each node that the day is a real calendar day, installs it there with its run minute and
runs it once (`--help` lists its settings). `arc-registered-phones history` rebuilds the counts of a past period from a
node's copy of the state and writes them as OpenMetrics for `promtool tsdb create-blocks-from openmetrics`, to load
them into Prometheus: a name counts from its enrollment time, and in a country from the later of its enrollment and
its first time there (`--from`, `--until`, `--step`, by default 2 min, below Prometheus' 5-minute lookback so the
charts have no gaps; `--label` for each label Prometheus adds when it scrapes the node; `--totals-until` leaves out the
total and the count time from that time on, where Prometheus already has them). It is written from one copy of the state (the
newest) and loaded once per node that runs the count, each with that node's labels, as the map and the list read the
node with the most recent count. The countries go back only as far as
the connection logs the state was built from.

The active-users count (`infra/active-users/`, built with `make active-users`) fills the DAU, WAU and MAU boxes and
the Active users chart of the tunneld overview: the phones (one per tunnel name) with a control connection in the
last 24 hours, 7 days and 30 days, rolling. It also fills the RDAU, RWAU and RMAU boxes and the Recurring active users
chart: the phones among those that also had one in the 24 hours, 7 days or 30 days before that window. It reads
tunneld's lists of phones seen (§5) and takes the first and last time each phone was seen in each of them, on any
node; a phone still connected across the start of a window counts in both windows. A systemd timer runs it every 15 minutes, at minutes 05, 20, 35 and 50, a
few minutes after tunneld's quarter-hour uploads, on one or two nodes; the runs share no state, so the nodes may
run at the same minutes. Each node keeps a cache, `/var/lib/arc-active-users/cache.json` (mode 0600): the first and
last time seen of every phone in each list it read (only the last for a phone whose times do not fit, below), with
the list's ETag. A run lists `phones-seen/` and reads, 16 at
a time, only the lists whose day is at most 60 days back and that are new or whose ETag changed (a list without an
ETag is always read); a list no longer in the bucket drops out of the cache, and a missing, unreadable or undecodable
cache, or one in another format, only means every list is read again (logged). An object under `phones-seen/` that is not a list, a list whose folder
is not a real day, a list that cannot be decoded or is in another format (not cached, so read and warned about again
at the next run) and a list removed between the listing and the read are not counted, and the run goes on. A phone
whose first time in a list is missing, more than a minute before the list's UTC day (tunneld can record one from just
before midnight) or after its last time, or whose last time is at or after the end of that day, counts only by its
last time, with one warning when the list is read. The run then saves the cache (a
failed save is logged and only makes the next run read the lists again; a save not flushed to disk is logged too,
as a crash could then lose it) and rewrites the node_exporter textfile
`arc_active_users.prom` with `arc_active_users{window="24h"|"7d"|"30d"}`,
`arc_recurring_active_users{window="24h"|"7d"|"30d"}` and the time of the count
(`arc_active_users_counted_timestamp_seconds`). A run that cannot list or read the bucket, or does not finish
within 100 s, logs why and leaves the cache and the textfile as they were. The boxes and the charts show the largest
count across the nodes whose count is less than an hour old, so a count that stops being renewed drops off within an
hour. The bucket settings come from tunneld's own `/etc/tunneld/tunneld.env` (`TUNNELD_S3_*`, an empty one is
refused). `infra/active-users/install.sh` first checks the whole config file (a bad line or no node installs
nothing), then installs it on each node and runs it once (`--help` lists its settings).

The busy-clients check (`infra/busy-clients/`, built with `make busy-clients`) sends a Telegram alert for each client
address with unusually many public connections, once per address, so the operator can look at it and decide whether to
ban it. A systemd timer runs it every hour on one or two nodes, each at its own minute at least 30 minutes apart, so
their hourly runs do not update its list at the same moment; if two runs ever overlap (the check the installer starts
runs at install time), an address can be alerted twice and the daily line sent twice. A run reads the connection logs of
the 24 hours before it (the files under `tunnel-logs/` whose name time is at most 10 minutes before that window, 16 at a
time, each read allowed the run's whole 120 s instead of the bucket client's usual 30 s, as a file can grow to 16 MiB)
and counts, per client address (IPv6 per `/64`), the `start` events of public connections in the window, the tunnels
they reached and their TLS fingerprints. It leaves out the addresses of OpenAI's three published ChatGPT lists
(`chatgpt-connectors`, `chatgpt-actions`, `chatgpt-user`), the ranges of the "Outbound IP addresses" section of
Anthropic's IP address page (a bare address there counts as a range of one, any other value in it is logged as a
warning; both sources are fetched on every run, and a source that fails or lists no range, or a page missing the
outbound or the phased-out heading, or with the phased-out heading before the outbound one, fails the run) and the
operator's `BUSY_CLIENTS_EXCLUDE` (addresses or CIDR ranges, an IPv4 range written in IPv4 — as each address is alerted
once, it is mostly for the range of a network whose other addresses should not be reported). An address is flagged at
`--connections` or more connections, or `--spread-connections` or more to at least `--spread-tunnels` tunnels (defaults
500, 100 and 3); the installer requires all three and writes them into `/etc/tunneld/busy-clients.env`, so the rule a node
uses is the one in the operator's installer settings. Flagged addresses not alerted before go out in one Telegram rich message, a table
sorted by connections — the address linking to its ipinfo.io page, its country from the DB-IP Country Lite file
tunneld's country bans use (`--country-file`, read only when an alert has new addresses), the network that announces it
from RIPEstat's prefix-overview or `not announced` when none does (`--owner-lookup`, an http or https address checked at start; 4 lookups at a time, for
at most 30 s or half the run's remaining time, whichever is shorter, so the alert keeps time to go out; a missing or
unreadable country file and each failed lookup show `unknown` and are logged as a warning, with RIPEstat's own
explanation when it gives one; rows of the country file that cannot be used (malformed, a bad address or range, a
country that is not two letters) are skipped and counted in one warning, and so are the lookups the time cut off or a
stopped run interrupted), connections, tunnels (a count, never names), first and last connection and the number of TLS
fingerprints — split into numbered parts like the refused-apps report; the addresses of each part are added to
`busy-clients/alerted.json` in the bucket right after that part is sent, so they are never sent again and a run cut
short goes on with the others at the next run. The first run of each day at or after `BUSY_CLIENTS_DAILY_HOUR` (in
`BUSY_CLIENTS_TIMEZONE`) also sends one line saying the check is running and how many addresses it alerted in the last
24 hours, and records the day in the same file, so a day without that line means no run got that far. A run with nothing
new and no daily line due sends nothing and writes nothing. A failed run (it has 120 s) sends a message saying so,
including a value the check refuses (an exclude entry that is not an address or a CIDR range, or is an IPv4-mapped IPv6
range, an unknown or empty time zone or `Local`, a daily hour outside 0–23, a rule number that is not positive, an empty
`TUNNELD_S3_ENDPOINT`, `TUNNELD_S3_BUCKET`, `TUNNELD_S3_ACCESS_KEY` or `TUNNELD_S3_SECRET_KEY`, an empty
`--country-file`, an `--owner-lookup` that is not an http or https address with a host); a setting that is missing or
cannot be parsed at all (such as a daily hour of `08`), or a Telegram that is not set up, is only logged, and the
missing daily line shows it. When a part of the alert or the daily line went out but its save failed, the next run sends
it again. A line of a log that is not a connection event (including a public start without its time or tunnel), or a log
listed for the run that is gone when it is read, is logged as a warning and skipped; a line of 1 MiB or longer fails the
run. The bucket settings come from tunneld's own `/etc/tunneld/tunneld.env` (`TUNNELD_S3_*`), the rest from
`/etc/tunneld/busy-clients.env` (`busy-clients.env.example`). `infra/busy-clients/install.sh` first checks the whole
config file (a bad line, no node, or two run minutes less than 30 minutes apart installs nothing), then installs it on
each node with its run minute, runs it once, and enables the hourly timer only when that check succeeds: a failed first
check leaves the timer disabled there and stops the install (`--help` lists its settings).

**Panics and Sentry.** Every HTTP handler, every goroutine and every TLS certificate callback is guarded
against panics (`internal/report`), with or without Sentry; each panic is logged at Error with its stack and the
identifiers known at that point (tunnel, client IP and port, connection id):

- **HTTP handler** (enroll, control, mesh, internal, `:80`): answered with `500`
  `{"reason": "internal_error", "retryable": true}`; when the response had already started, an HTTP/2 stream is
  reset and an HTTP/1.1 or upgraded connection is closed (`docs/PROTOCOL.md` §6).
- **TLS certificate callback** (enroll, control, mesh, and the mesh client's certificate and peer check) or the
  mesh client's dial: that handshake or dial fails.
- **Public connection or phone control connection**: only that connection closes (`close_reason=error`).
- **Helper goroutine of one request** (mesh broadcast, ACME order, ACME client build, ACME attempt timer, issuance
  heartbeat, ACME budget metrics): that piece of work ends. A panicking ACME order, ACME request, ACME client build
  or attempt timer is not a CA failure: it neither counts as `result="fail"` nor penalises the CA account, and the
  chain moves on to the next account. A panicking issuance heartbeat, which keeps the per-name issuance lock, ends
  its issuance with a retryable `internal` answer, so no issuance runs without the lock.
- **Background worker** (servers, schedulers, watchers, connection-log writer and uploader, and the startup, drain
  and shutdown that `serve` runs itself): the panic is sent and flushed, then the process crashes so the service
  manager restarts it.

With `--sentry-dsn` (`TUNNELD_SENTRY_DSN`) set, Sentry receives:

- **Issues**: every panic, tagged with where it happened, the node and, when known, the tunnel, client IP and port,
  SNI, ALPN, TLS version, JA4 and connection id; every Error log line, with the fields that line logs; and every
  real ACME order failure, tagged with the CA, tunnel, error class and account plus the identifiers of the issue
  request it ran for (a CA rate limit, a local challenge error and a panic are not failures).
- **Logs**: every Warn and Error line with the fields that line logs, client IPs included.
- **Traces** (`--sentry-traces-sample-rate`, default `1`): enrollment requests (`GET /api/v1/enroll/nonce` and
  `POST /api/v1/enroll`, never the health check), `POST /api/v1/issue`, mesh requests, and one transaction per public connection that reached a phone, tagged as above plus the close reason
  and bytes in and out. A request refused before its work starts (a ban, a malformed, unauthenticated or
  unauthorized request, a rate limit, a cap, a replayed nonce, draining) and a connection refused before a phone is
  reached (`no-route` and every other refusal) are not traced; a request whose work fails (a CA failure, a storage or
  signing error) is.

Events carry the release `tunneld@<version>`, the environment `--sentry-environment` (default `production`) and the
node's hostname. Every trace starts on the node: incoming `sentry-trace` and `baggage` headers are ignored, so a
client cannot force or suppress one. Tunnel traffic is never sent. Without a DSN nothing leaves the node.

## 7. Operations

- **Deployment quickstart** (CA generation, `.env`, S3, ACME/DNS): [README](../README.md).
- **Connection-log spool**: give every node its own persistent `--conn-log-dir` (two processes on one
  directory are refused at startup); files left after a crash or an S3 outage are uploaded on the next start.
- **Public IP**: `--public-ip` is this node's own public IP address, never a shared or round-robin one. The phones
  dial back to it on the `--listen` port (plain mode, `--dialback-https=false`: the `--acme-http-listen` port) —
  they must reach exactly the node the public connection entered — and a `MOVE` sends them to it on the
  `--listen` port, so every public port must equal its listen port (no port-changing NAT or port mapping).
- **Stopping a node**: a stop signal runs a pre-drain (`--predrain-wait`, default 0: the node's
  `GET https://<enroll-host>/api/v1/health` answers `503`, everything else is served), then a drain of at most
  `--limit-conn-idle` + 5 s (the phones are moved to the other nodes, public connections that reached a phone
  finish; one still sending its ClientHello does not hold the drain), then the
  shutdown (`--shutdown-grace`), then, with `--sentry-dsn`, at most 5 s to send the last Sentry events — see
  `docs/PROTOCOL.md` §7. The service manager's stop timeout (podman
  `StopTimeout`, compose `stop_grace_period`) must exceed their sum, with a margin, or the process is killed
  mid-drain. Behind a DNS load balancer that health-checks every node on that endpoint (through its IP, with the
  enroll host as the HTTPS host), set `--predrain-wait` to at least the time the balancer needs to drop a node —
  its failure count × its check interval — plus the record TTL and a margin; the balancer's check addresses must
  never be banned. Roll nodes one at a time and wait until a restarted node is back in the DNS answer before
  stopping the next.
- **Connection budget**: each public connection holds two `--max-clients` slots on its entry node (the client
  and its dial-back), and its dial-back counts against `--limit-conn-rate` for the phone's IP — raise it for
  many tunnels behind one IP.
- **Splice teardown**: when a phone's control connection closes (any reason), every splice opened through it
  ends, on every node.
- **TIME_WAIT / conntrack**: one dial-back per request roughly doubles the short-lived TCP connections;
  TIME_WAIT (fixed 60 s in Linux) ≈ 2 × new connections/s × 60. Set
  `net.netfilter.nf_conntrack_tcp_timeout_time_wait=10`; size `net.ipv4.tcp_max_tw_buckets` and
  `net.netfilter.nf_conntrack_max` from the measured rate (TIME_WAIT is charted on the node dashboards,
  conntrack has a Health tile).
- **Releases**: `v*` tags → goreleaser → linux amd64/arm64 archives + multi-arch image
  `ghcr.io/danielealbano/android-remote-control-mcp-tunneld`. Every archive carries `LICENSE.md`,
  `README.md` and `THIRD_PARTY_LICENSES.txt`; every image (goreleaser and compose-built) carries
  `/THIRD_PARTY_LICENSES.txt`. That file is generated at build time by `scripts/third-party-licenses.sh`
  from the Go toolchain's license and the license/notice files of every module compiled into `cmd/tunneld`
  on linux amd64 and arm64 (the goreleaser platforms); it is never committed. The release workflow then creates
  the Sentry release `tunneld@<version>` with its commits (from the previous `v*` tag to this one; Sentry picks the
  range itself when there is no previous tag) and finalizes it; it needs the repository secret
  `SENTRY_AUTH_TOKEN` (an organization auth token, scope `org:ci`) and the repository variables
  `SENTRY_ORG` and `SENTRY_PROJECT`. After a rollout, record it with
  `sentry-cli deploys new --release tunneld@<version> -e production` (the nodes' `--sentry-environment`).
- **Standard commands**: the Makefile (`build`, `lint`, `vet`, `govulncheck`, `test-unit`,
  `test-integration`, `test-e2e`, `test-staging`, `test-scripts`, `compose-config`, `mermaid-check`,
  `third-party-licenses`; `test-soak-app` runs the
  soak-app device tests, which are behind the `soak` build tag and never part of the default gates). The integration,
  e2e and staging tiers require Docker (testcontainers: Valkey, MinIO via the PGSTY Silo build, Pebble); the staging tier also reaches Let's Encrypt staging + GTS staging through a reverse SSH tunnel and skips without `TUNNELD_STAGING_SSH_KEY`.
- **Soak test** (manual, against a live deployment): `make soak-app soak-client` (the APK lands in
  `fixtures/soak-app/` with its sha256 and signer digest, like the reference app). The soak app emulates N
  phones on one device — each with its own hardware-attested enrollment, public cert and control connection;
  each answers on the dial-back connection itself (TLS with the phone's public cert, HTTP/1.1)
  `POST /op?resp=<bytes>` with `<bytes>` of the pattern `byte(i % 251)`. Allow its
  signing-cert digest, install it, then `adb shell am start -n com.example.soakapp/.MainActivity -e command
  start -e count 10 -e enrollHost <enroll-host> -e controlHost <control-host> -e tunnelDomain <tunnel-domain>`.
  The app is one full-screen activity: it keeps the screen on while phones run (shown over the lock screen) and
  shows live figures — phones connected per node and reconnecting, traffic (requests and errors, in and out in Mbit/s averaged over the last minute), enrollments and
  certificates per CA, device health. Each emulated phone shuffles the node addresses its DNS lookups return, so the
  phones spread over the nodes like separate devices behind round-robin DNS. It has no foreground service (Android 15+ lets a `dataSync` one run only
  6 h a day), so it runs only while it is on screen: keep the phone plugged in and the app in front. Phones
  enroll one at a time, `spacingSeconds` apart, default 65 s, because each enrollment spends two of the per-IP
  enroll-rate slots; `-e parallel true` enrolls them all at once instead and lists phones that still failed in
  `files/failures.txt`, each new enrollment waiting a random 0–5 s first. Enrollment and issuance follow the
  `docs/PROTOCOL.md` §2 retry rules, except that a phone retries its enrollment up to 10 times instead of 3, since one
  device carries the key-generation load of all its phones. `files/names.txt` lists the bound
  names and `files/ready` holds how many are up (`files/error` on a failure that stops the run). Every phone is
  saved per environment (its enroll host, control host and tunnel domain) in `files/phones/<env>/<n>.json` (name,
  keystore aliases, cert chains — rewritten on every renewal), so `start` is additive and resumable: it skips
  running phones, resumes saved ones (also after `stop`, a crash or an `adb install -r`), and enrolls only the
  missing ones up to `count`. Phones of other environments are never touched, and only one environment
  runs at a time; a saved phone whose keys are unusable fails its start instead of being replaced. A phone is
  saved right after its enrollment. If its issuance gives up after the retries (docs/PROTOCOL.md §3), it stays
  saved without a public cert and the next `start` retries only the issuance, so a phone never enrolls a second
  name. The only way to
  discard saved phones is `forget` (the `forget` command with the same three host extras), which deletes that one
  environment's phones and keys; uninstalling the app discards every environment. Then run
  `bin/soak-client --names-file names.txt --domain <tunnel-domain>`: per phone, one operation every
  `--interval` (1 s) with a request averaging `--req-bytes` (1 KiB) and a response averaging `--resp-bytes`
  (5 KiB), each uniformly 0.2–1.8× the average and verified byte by byte (the phone accepts request bodies up to
  1 MiB and answers up to 64 KiB, so the client refuses averages whose 1.8× exceeds them), on a reused connection
  dropped every
  `--reconnect` (5 min), for `--duration` (24 h), the phones' starts (and so their reconnects) spread evenly over
  `--ramp` so a single client IP stays under `--limit-conn-rate`; it writes one CSV row per phone per minute (`--out`) and a
  summary at the end. A phone whose operation fails retries after `--interval`, then twice as long each time up
  to 16 s, and returns to the normal pace after a success; more than 1000 failures in a row across all phones
  (no tunnel works) stop the client with an error after the CSV and the summary are written. `adb shell am start
  -n com.example.soakapp/.MainActivity -e command stop` stops the phones. Each enrollment
  issues a real public cert and claims a name in the registry. For a local stack the app takes `edgePort` (every
  host resolves to `127.0.0.1:<edgePort>`, for `adb reverse`) and `caPath` (a PEM trust anchor in its files dir),
  and the client takes `--ca-file` and `--connect host:port`; the adb-gated `TestE2E_SoakApp` (`make test-soak-app`) does exactly that
  (it never uninstalls the app and forgets only its own local environment, but its reinstall stops any running
  phones, which resume on the next `start` for their hosts):
  3 emulated phones with real attestation enrolling in parallel on one replica, scaled to 4 and resumed after
  a reinstall, the client entering through a second replica,
  60 s at 1 op/s with a reconnect every 20 s, zero failed operations required. The device gates reach each
  replica's dial-back port through an `adb reverse` of the same port number (`--public-ip 127.0.0.1`), so the
  phone's dial-back lands on the replica the request entered.
- **License**: tunneld is licensed under the GNU Affero General Public License, version 3 or (at your
  option) any later version (`LICENSE.md` is the verbatim license text; the program notice is in the
  README). Country data is DB-IP Country Lite — © db-ip.com, CC BY 4.0 (the README carries the
  attribution; it MUST be preserved).

## 8. Non-goals

No database / persistent server-side identity store (the phone holds its cert). No authentication of
relayed traffic (it is opaque TLS; the app authenticates). No per-path cap exceptions or bulk transfers.
No CRL (bans are the only revocation). No cross-replica exact bandwidth accounting (per-second fixed windows; bounded overshoot).
No server-side content storage or caching. No TLS mutual auth on the public side. The Android (Kotlin)
client lives with the app, not here. (Three on-device test apps under `support/` are the only exceptions,
none of them the client: a minimal **attestation test probe** (`support/attest-probe/`) driving the adb-gated
`TestE2E_DeviceAttestation` gate, a complete **reference tunnel client** (`support/tunnel-app/`) — a
faithful Kotlin implementation of the phone side of `docs/PROTOCOL.md` — driving the adb-gated
`TestE2E_ReferenceTunnelApp` gate, and the **soak app** (`support/soak-app/`, see §7) with its Go load client
`support/soak-client/`.)
