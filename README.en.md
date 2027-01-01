# oixc-proxy

[中文](README.md) | **English**

`oixc-proxy` is a clean-room Rust client and local named-node proxy for
oixCloud. It fetches, authenticates and decrypts the managed node catalog, then
publishes only nodes whose names contain `Fusion` or a standalone `CIA`
marker through one mixed HTTP/SOCKS5 listener and a separate HTTP nodelist
listener.

This repository is the Rust rewrite of the Go implementation in `oixc`. The
binary name, commands, configuration, HTTP endpoints, Surge provider format,
SOCKS5 routing credentials, control-plane authentication and Snell/ECH wire
behavior are intentionally compatible.

Version 0.10.0 adds AnyTLS TCP / UoT v2 UDP and the CDN carrier:
outer TLS → WebSocket → inner TLS → AnyTLS. It uses the existing HTTP/SOCKS5
gateway, private DNS, egress selection and payload accounting. See the
[AnyTLS notes](docs/anytls.md) for node fields, certificate requirements,
session reuse and validation limits. `raw=1` exports each node's actual Snell or
AnyTLS protocol; CDN parameters use the [Spike extension contract](docs/anytls-raw-provider-contract.md).

## Install a release

GitHub Releases provide native macOS binaries and static musl Linux binaries
for x86-64 and aarch64, plus a Windows x64 executable ZIP. On macOS/Linux, with an authenticated GitHub CLI, download and inspect
the installer, then run it:

```sh
gh release download --repo we11adam/oixc-proxy --pattern install.sh --clobber
sh install.sh
```

For a public repository, the installer can instead be downloaded from
`https://github.com/we11adam/oixc-proxy/releases/latest/download/install.sh`.
Private repository assets require `gh`, authenticated by its existing login or
a read-only `GH_TOKEN`/`GITHUB_TOKEN`.

The installer detects the host target, verifies the archive against the
release `SHA256SUMS`, checks the binary version and atomically installs
`/usr/local/bin/oixc-proxy`. Install a fixed version or a user-writable path
with:

```sh
sh install.sh --version v0.11.0
sh install.sh --install-dir "$HOME/.local/bin"
```

By default, the script installs the binary. On macOS and Linux, run
`sh install.sh --version v0.11.0 --restart` to upgrade an existing launchd
or systemd service, restart it gracefully, and roll back if health checks fail.
For custom listeners or system services, see the [deployment guide](DEPLOY.md#一条命令升级现有服务).

Windows uses [`install.ps1`](install.ps1), with optional native Windows service
installation; see [Windows setup](#install-on-windows). Windows assets will be
available starting with v0.7.0, not older tags.

## Use the deployment Skill with an agent

This repository includes an agent-facing
[`oixc-proxy-deploy` Skill](.agents/skills/oixc-proxy-deploy/SKILL.md). Agents
such as Codex that support repository-local Skills can discover it when opened
in this repository. You can also invoke it explicitly with
`$oixc-proxy-deploy` in the prompt.

Example prompts:

```text
Use $oixc-proxy-deploy to install the latest Release locally, then verify the
version and health status.

Use $oixc-proxy-deploy to update root@router.lan to v0.11.0. Preserve its
existing config and service mechanism; verify the new PID, listeners, /healthz,
and provider endpoint, and roll back on failure.

Use $oixc-proxy-deploy to publish the current Cargo.toml version, follow the
GitHub Release workflow, and download and verify every release asset.
```

Name every authorized target host and desired version in the prompt, and state
whether the agent may create or change configuration and services. Do not put
tokens directly in prompts. Private Releases should use an existing `gh` login
or a securely injected read-only token in the agent environment. The Skill
operates only on this Rust repository and preserves existing configuration and
service management during updates. See the [deployment guide](DEPLOY.md) for
platform details.

## Build

Rust 1.99.1 or newer is required. `rust-toolchain.toml` pins 1.99.1 to match CI and release builds.

```sh
cargo test
cargo build --release
```

The optimized binary is `target/release/oixc-proxy`. Release builds use
`opt-level=3`, fat LTO, one codegen unit, symbol stripping and abort-on-panic.
On aarch64 macOS and Linux, the repository build configuration enables the
RustCrypto ARMv8 AES and PMULL backends. Those backends still detect CPU
support at runtime and safely fall back when the extensions are unavailable.

## Publish a release

Set the package version in `Cargo.toml`, commit the release, then push a matching
`vVERSION` tag. For example, package version `0.1.0` requires tag `v0.1.0`.
The release workflow rejects mismatches, tests the native Windows service, builds all five supported targets,
generates `SHA256SUMS` and creates or updates the GitHub Release.

## Configure and run

Create the protected service configuration:

```sh
install -d -m 0700 ~/.config/oixc-proxy
cp oixc-proxy.conf.example ~/.config/oixc-proxy/oixc-proxy.conf
chmod 0600 ~/.config/oixc-proxy/oixc-proxy.conf
```

Replace the example token, then start the foreground service:

```sh
target/release/oixc-proxy serve
```

The default endpoints are:

| Endpoint | Address | Purpose |
| --- | --- | --- |
| Mixed proxy | `127.0.0.1:6172` | HTTP and SOCKS5 on one port; routes provider credentials to one named node |
| Nodelist | `http://127.0.0.1:6173/surge-proxies.conf` | SOCKS5 by default; `?all=1` every node, `?http=1` advertise HTTP |
| Raw node list | `http://127.0.0.1:6173/surge-proxies.conf?raw=1` | Sensitive Snell / AnyTLS node parameters; loopback peers only by default, combines with `all=1`, ignores `http` / `socks` |
| Clash | `http://127.0.0.1:6173/clash-proxies.yaml` | SOCKS5 by default; `?all=1` every node, `?http=1` advertise HTTP |
| Health | `http://127.0.0.1:6173/healthz` | Readiness probe |

Example Surge group:

```ini
[Proxy Group]
OIXC = select, policy-path=http://127.0.0.1:6173/surge-proxies.conf, update-interval=3600
```

Every default provider entry points to the shared mixed listener. Entries are
SOCKS5 proxies by default (UDP ASSOCIATE is only available on the SOCKS path).
HTTP requires `http=1`, for example `/surge-proxies.conf?all=1&http=1`.
The legacy `socks` parameter no longer selects the protocol: only `http=1`
selects HTTP, all other values return SOCKS5, and `http=1&socks=1` returns HTTP.
Subscriptions that relied on the old HTTP default must explicitly add `http=1`.
Loopback listeners advertise each node's
UDP capability directly. A remote listener advertises UDP only when a fixed
relay port range and a client-reachable address are both configured, avoiding
providers that claim unusable UDP support. The username is a reversible URL-safe
encoding of the exact managed node name; the password is a stable HMAC-derived
routing secret. HTTP clients send those as `Proxy-Authorization: Basic`. The
access token is never returned by the nodelist HTTP endpoint. Node addresses,
PSKs and ECH configurations are returned only when explicitly requesting
`raw=1` below, not in ordinary Surge/Clash provider lists.

Only names containing `Fusion` or a standalone `CIA` token,
case-insensitively, are published by default. Treating the acronym as a token
avoids admitting ordinary names such as `Special`. An empty filtered catalog
is rejected so a control-plane naming change cannot expose ordinary nodes.
`GET` `/surge-proxies.conf?all=1` and `/clash-proxies.yaml?all=1` publish the
full catalog; those extra nodes are still routed through the same mixed
listener. Append `http=1` when the client should use HTTP.

### Force a provider refresh

Add `refresh=1` to either Surge or Clash provider URL (GET and HEAD are supported) to fetch the complete remote catalog visible to the current token instead of using the startup cache. The request waits for validation and persistence to `nodes-cache.yaml` beside the config, then returns the updated in-memory catalog. Successful fetches update timestamps and subscription metadata even when nodes have not changed.

```text
http://127.0.0.1:6173/surge-proxies.conf?all=1&refresh=1
http://127.0.0.1:6173/surge-proxies.conf?all=1&raw=1&refresh=1
http://127.0.0.1:6173/clash-proxies.yaml?all=1&refresh=1
```

`refresh=1` controls fetching; `all=1` bypasses local response filters. Without `all=1`, the response remains filtered, but the cache stores the full valid catalog. This does not bypass panel permissions or protocol validation. Requests without `refresh=1` continue to use the current catalog without fetching remotely.

Remote fetch, validation or cache-write failures **fail closed with HTTP 503, never stale nodes**. Preserve the previous in-memory catalog and disk cache for ordinary requests. Busy refreshes, unavailable queues and waits exceeding 180 seconds also return a non-cacheable 503. Only one HTTP forced refresh is accepted at a time; avoid frequent polling across clients. Raw access checks run before refreshing, and raw DNS last-known-good/hostname fallback remains unchanged.

### Network recovery, revocation and retries

API and ordinary node names share DNS recovery. System resolution gets up to one second; failures, empty usable results or answers consisting only of `198.18.0.0/15` Fake-IP addresses trigger physical-egress queries to `223.5.5.5:53`, starting `119.29.29.29:53` in parallel after 250 ms if needed. UDP failures and truncated replies can recover over TCP to the same server. Shared recovery has a nine-second budget; callers retain their own deadlines and canceling one caller does not cancel other waiters. Positive answers are cached for 60 seconds per network snapshot, with up to 1024 cache entries and 1024 pending lookups. Signed private DNS retains its server, signature and cache policy, adding bounded TCP recovery and cancellation isolation. TLS names and certificate checks are unchanged.

Background refresh revokes the active catalog only after an explicit 401 or a signature-verified, decrypted document containing `proxies: []`. It retires old clients, persists an account-bound revocation marker, returns 503 from ordinary/raw providers and sets status `ready` to false. A successful refresh restores service. A 403, network/parse/signature failure, an entirely unsupported catalog or an empty local selection does not establish revocation. Established connections retain their existing lifetime.

Failed `refresh=1` requests still return 503 and retain the previous catalog and disk cache, including a 401 or empty response; a later background refresh may establish revocation. Temporary network failures, timeouts, 5xx and rate limits back off from 5 to 300 seconds exponentially. A longer server `Retry-After` (seconds or HTTP date) takes precedence. Scheduled, manual and provider refreshes share the deadline; forced refresh during cooldown returns 503 without a remote request. Network-generation changes can release local backoff, but never bypass server-directed waits. `serve-map` also observes cooldowns, disables revoked/removed node routes, and restores returning nodes on their existing ports.

Dual-stack queries allow 50 ms for the second family and complete the cache in the background. If dialing fails or stalls for one second, the dialer checks for late answers and can resolve once more to try new addresses. Snell, AnyTLS and outer CDN TLS handshakes can retry once after 300 ms on a reset or unexpected EOF before proxy authentication, within the original deadline.

On macOS and Linux, at least one second of detected sleep advances the network generation even on the same Wi-Fi. The service rechecks egress, prunes old idle connections and credits sleep against server cooldowns. Inspect `transport.network.last_wake_at`, `catalog.refresh_state` and `catalog.retry_after_seconds` in `/status` or `diagnose`.

### Node field compatibility

Unknown subscription/cache fields are ignored rather than causing nodes to be skipped. This applies to document, node, `obfs-opts` and cache-envelope extensions; local configuration and control commands retain strict spelling checks. Known connection settings remain validated: missing required parameters, unsupported protocol versions, incorrect ALPN, legacy identity and disabled certificate verification are still rejected.

Optional `oixcloud` metadata preserves `traffic-rate` (a finite nonnegative number, including decimals) and `warp` (a boolean) in the account-bound cache. Missing values remain unknown. Metadata changes do not rebuild connection pools, rename providers, alter Snell parameters, start WARP or scale local actual-byte traffic counters.

### Export raw Snell / AnyTLS nodes

**`raw=1` exposes real node addresses, PSKs/passwords, ECH configurations and CDN paths: treat it as
an export of upstream credentials.** By default only loopback TCP peers are
allowed; other peers receive HTTP 403. `Forwarded` / `X-Forwarded-For` are not
trusted. Do not forward this local endpoint to untrusted clients through a
reverse proxy. To allow remote peers, explicitly set
`allow-remote-raw-provider=true` and restrict access with a firewall/trusted
network. LAN authentication is optional. HTTP is unencrypted.
Successful and forbidden responses carry `Cache-Control: no-store`.

```sh
curl --noproxy '*' 'http://127.0.0.1:6173/surge-proxies.conf?raw=1&all=1'
```

Without `all=1`, the current node filter still applies. Raw mode ignores both `http` and `socks`;
the Clash route does not support raw exports. Each line preserves its upstream
protocol. Existing Snell v4 ECH-TLS lines remain unchanged. AnyTLS lines include
password, sni, reuse=true and UDP capability; CDN nodes add obfs=wss-tls,
obfs-host and obfs-uri. Inner sni and the original CDN hostname are preserved
independently of the resolved dial IP. See the [Spike extension contract](docs/anytls-raw-provider-contract.md);
receivers must implement this extension explicitly.

Policy sanitizing and duplicate suffixes match the ordinary provider. Unsupported profiles, incomplete CDN settings and unsafe
parameter values are skipped; `/status` reports counts in
`raw_skipped_nodes.filtered` / `.all`. Parameters containing commas, whitespace,
quotes, backslashes or comment characters are not escaped: the entire line is
skipped to prevent configuration injection.

Addresses use the existing resolver: signed private DNS for managed names,
system DNS otherwise, preferring IPv4 and then bracket-free IPv6. At most eight
lookups run concurrently across requests, with a two-second per-lookup deadline.
Failure/timeout falls back to the host's last successful address, then its
original hostname, without failing the subscription or dropping the node.
Last-known-good addresses live in memory for five minutes within one network generation.

## Service configuration

On macOS/Linux, `serve`, `login`, `information`, `install-launch-agent` and `install-systemd` read
`~/.config/oixc-proxy/oixc-proxy.conf` by default. `--config PATH` selects a
different file.

Windows defaults to `%ProgramData%\oixc-proxy\oixc-proxy.conf` and uses private
NTFS ACLs instead of Unix mode `0600`. Its `TZ` override follows Windows CRT
syntax (for example `CST-8`), not IANA names; explicit UTC offsets are portable.

### Log in as oixCloud Helper

API requests match official v0.0.39 with `User-Agent: oixCloud Helper` and
`X-oixCloud-Client: oixcloud-helper`. Headers alone do not migrate an existing
token's client ownership. To import your configured token:

```sh
oixc-proxy login --output "$HOME/.config/oixc-proxy/oixc-proxy.helper.conf"
```

`login` sends one bodyless `POST /api/v1/token/rebind` to the primary API with
the existing bearer token. It saves the returned Helper token in a new mode
`0600` config while preserving other settings. The destination must not exist.
It never retries, uses fallback APIs or prints the token. This changes server-side
token ownership; a failed request or timeout may still have issued a token.

After success, copy the new token into your original config and run
`oixc-proxy reload-config` as the service user. Login does not modify the running
service. Reload fetches and verifies a fresh catalog and rejects caches bound to
the old token. This aligns the existing token-import workflow; email/password
login is not supported. Service startup and read-only commands never rebind
tokens automatically. See the [official-client analysis](docs/2026-10-06_reverse-oixcloud-helper-login-report.md).

### Team accounts (experimental)

Run `oixc-proxy teams [--config PATH]` to list seat IDs, names, status, pool and member usage. Missing counters appear as `null`.

Use `token` with `team-member-id=123` to select a seat. The `--team-member-id` override on `serve` and `serve-map` persists across reloads. For a standalone team credential, use only `team-token` and skip `login`. Each seat has a separate `nodes-cache.team-<ID>.yaml` file. Standalone tokens use `nodes-cache.team-token.yaml`. A failed switch preserves the running catalog. Missing or mismatched seat identities reject the response.

Seat listing has been verified. Team catalog requests use the existing client signature. Panels requiring device enrollment and device proof will reject them. Live team node retrieval remains unverified.

### LAN authentication

Set both `lan-auth-username` and `lan-auth-password` in the private config and run `oixc-proxy reload-config`. Remote Surge, Clash, raw and `/status` requests then require HTTP Basic authentication. Loopback and health checks are exempt. Remote raw exports also require `allow-remote-raw-provider=true`. Use a trusted network because HTTP Basic credentials are only Base64 encoded.

### Configuration format

The format is strict `key=value`. Blank lines and `#` comments are accepted;
unknown keys, duplicate keys, empty values, quoting and sections are rejected.
The file must be a regular file with Unix mode `0600` or stricter.

| Key | Required | Default | Meaning |
| --- | --- | --- | --- |
| `token` or `team-token` | Yes | — | Personal or standalone team token |
| `team-member-id` | No | — | Seat ID from 1 through 2147483647 |
| `lan-auth-username`, `lan-auth-password` | No | — | Paired remote HTTP Basic credentials |
| `api-base-url` | No | `https://oix-api.dler.io` | Primary control-plane API |
| `api-fallback-urls` | No | Unset | Comma-separated trusted HTTPS API URLs, at most three |
| `listen` | No | `127.0.0.1:6172` | Mixed HTTP/SOCKS5 numeric IP and port |
| `nodelist-listen` | No | `127.0.0.1:6173` | HTTP numeric IP and port |
| `allow-remote-raw-provider` | No | `false` | Allow non-loopback peers to retrieve upstream credentials via `raw=1`; accepts only `true` / `false`, supports hot reload |
| `outbound-ip` | Conditional | SOCKS5 bind IP | Provider/UDP address; a non-loopback value also pins control-plane and node connections to that physical source IP |
| `udp-port-range` | Conditional | Unset (OS-assigned port) | Fixed SOCKS5 UDP relay range as `START-END`, limited to 4096 ports |
| `udp-advertise-address` | Conditional | Unset (bound IP) | Client-reachable address returned by SOCKS5 UDP ASSOCIATE |
| `node-refresh-interval` | No | `1h` | Catalog refresh period, `1m` through `24h` |
| `request-timeout` | No | `15s` | Control-plane and node operation deadline, up to `2m` |
| `tcp-idle-timeout` | No | `1h` | Close a TCP tunnel after no data moves in either direction, `1m` through `24h` |
| `udp-idle-timeout` | No | `5m` | Idle lifetime of one SOCKS5 UDP association |
| `max-client-connections` | No | `256` | Process-wide mixed proxy connection limit, `1` through `4096` |
| `dial-concurrency` | No | `32` | Process-wide fresh ECH-TLS dial limit, `1` through `1024` |
| `per-node-dial-concurrency` | No | `8` | Fresh ECH-TLS dial limit for one node, `1` through `128` |
| `reuse-max-idle` | No | `8` | Maximum idle reusable transports retained per node |
| `reuse-max-uses` | No | `32` | Logical sessions allowed on one physical transport |
| `reuse-idle-timeout` | No | `90s` | Maximum idle age of a reusable transport |
| `perf-trace-sample-every` | No | `0` | Emit detailed trace for one in every N requests; `0` disables tracing |

Both listeners may use `0.0.0.0` or `[::]`. A wildcard `listen` address requires
a specific, same-family `outbound-ip`. For a trusted LAN host:

```ini
token=REPLACE_WITH_OIXC_ACCESS_TOKEN
listen=0.0.0.0:6172
nodelist-listen=0.0.0.0:6173
outbound-ip=10.0.0.16
udp-port-range=10000-10099
udp-advertise-address=10.0.0.16
node-refresh-interval=1h
```

Neither `udp-port-range` nor `udp-advertise-address` has a static default. They
must be configured together or both omitted; setting only one prevents startup.
When both are omitted, each UDP association uses an OS-assigned port and reports
the actual bound IP. This suits the default loopback listener; a remote listener
does not advertise UDP capability in provider output in this mode. When the pair
is configured, the server rotates through the fixed range, skips occupied ports,
and lets the operating system release ports for reuse when associations end.
Docker and NAT deployments must map the same UDP port numbers and allow the
range through the firewall.

With the default loopback setup, control-plane, private DNS, and ECH-TLS node
connections automatically use an active non-virtual physical interface. On
macOS the socket is interface-bound so traffic does not loop back into a Surge
Enhanced Mode tunnel. A non-loopback `outbound-ip` is a strict source-address
pin: if it disappears from the active interfaces, connections fail explicitly
instead of silently using another path. The route is checked on demand every two
seconds. An interface or address change invalidates private DNS results, the
last-success address preference, and idle reusable Snell transports so new
connections recover on the new network.

Startup loads `nodes-cache.yaml` beside the config file when present, so the
SOCKS5 and nodelist listeners can bind before the control-plane fetch
finishes. The cache is mode `0600`, holds the last validated catalog, and is
bound to the current token through a one-way account fingerprint. A token
change rejects the old cache. A later refresh failure keeps the current
account's previous catalog. The first start still requires a successful fetch
if no usable cache exists. Unchanged node profiles
retain their Snell clients and idle connection pools; changed, added and
removed profiles are rotated atomically.

## Commands

### Query local traffic

`serve` and `serve-map` automatically record TCP/UDP application upload/download
bytes forwarded through Snell. These are local counters, not oixCloud billing:
Snell/TLS handshakes, encryption, padding, provider requests and API calls are
excluded. Downloads count when read from upstream, even if delivery to the local
client subsequently fails. Uploads count completed successful writes; failed or
cancelled partial writes can be undercounted.

```sh
# All retained history, including previous service runs
oixc-proxy traffic --all
# Local-time range; either endpoint can also be omitted
oixc-proxy traffic --from 2026-10-06T00:00 --to 2026-10-07T00:00
# Explicit UTC offsets, or select the query timezone through TZ
oixc-proxy traffic --from 2026-10-06T00:00+08:00 --to 2026-10-07T00:00+08:00
TZ=Asia/Shanghai oixc-proxy traffic --from 2026-10-06T00:00 --to 2026-10-07T00:00
# Default journal beside a custom config, or an explicit journal with JSON output
oixc-proxy traffic --config /path/to/oixc-proxy.conf --json
oixc-proxy traffic --file /path/to/traffic.jsonl --all --json
```

The default journal is `traffic.jsonl` beside the service config, or beside the
token file for `serve-map`. A dedicated thread normally samples at each UTC
minute boundary, appends one JSON line and syncs it to disk. Forwarding performs
no file I/O. SIGTERM, SIGINT (Ctrl-C) or normal return writes and syncs a final
partial-minute sample before exiting. SIGKILL (`kill -9`) cannot flush it.
The journal and writer lock have mode `0600`; no accounts, nodes,
destinations or credentials are recorded. Query as the service user (`sudo` for
root-owned services).

Times accept Unix seconds or `YYYY-MM-DDTHH:MM[:SS]` (a space can replace `T`
if the whole argument is quoted). Without a suffix, use the query process's local
timezone: the system default or `TZ` environment variable. Named `TZ` zones need
the corresponding system timezone data. `Z` means UTC; explicit offsets such as
`+08:00` or `-04:00` are independent of the local zone. Nonexistent or ambiguous
local times at DST transitions are rejected; specify `Z` or an explicit offset.
The unknown offset `-00:00` is rejected. Human-readable bounds and first/last sample
times display local time with the UTC offset applicable at each instant. JSON and
on-disk timestamps remain Unix seconds, independent of timezone.

Ranges remain `[from, to)` and select entire records by their **sample timestamp**,
not individual packet timestamps, with normally one-minute precision. Queries
read persisted history only, make no API requests, and exclude the current
unflushed interval. Traffic before enabling recording cannot be recovered.
Lifetime means all retained history in this file, across restarts, refreshes and
token changes; it is not account-wide lifetime usage.

Crashes, forced kills or power loss can lose the unflushed interval, normally up
to roughly one minute. Disk-write failures retain in-memory deltas for the next
successful append, reported as `extended_windows`; exiting after prolonged
failures can lose more. Queries ignore an incomplete final line and startup
repairs it when the format is recognizable. If the first record is too truncated
to identify, startup refuses to avoid truncating an unrelated file.
Corrupt complete records cause errors rather than being silently
skipped. History is append-only, with no automatic rotation or pruning, using
roughly 100 MB/year continuously. Deleting it loses history; include it in backups.

Separate instances must use separate journals; only one writer can own a file:

```sh
oixc-proxy serve --config /path/to/oixc-proxy.conf --traffic-file /path/to/traffic.jsonl
oixc-proxy serve-map --token-file /path/to/token.txt --traffic-file /path/to/map-traffic.jsonl
```

The parent directory must exist and be writable. Existing files must be private
regular journals owned by the service user; symlinks and broad permissions are
rejected. Use the matching `traffic --file` when overriding the default location.
The path is a startup option and cannot be hot-reloaded.

### Management and diagnostics

Run `oixc-proxy refresh-nodes [--config PATH]` to refresh the running `serve`
instance manually. Configuration changes can be applied with
`oixc-proxy reload-config [--config PATH]`. Reload supports the token, API URLs,
filters, timeouts, connection/dial limits, reuse settings, refresh interval and
trace sampling, plus `allow-remote-raw-provider`. A token or API URL change must
fetch and verify a fresh catalog;
validation or preparation failure retains the complete active configuration.
Filter-only changes retain unchanged clients and metrics. Token or dial/reuse
changes rebuild clients and retire old idle connections; established tunnels
continue with their original options. Lower connection limits count existing
connections and wait for them to finish before admitting more.

Changes to `listen`, `nodelist-listen`, `outbound-ip`, `udp-port-range` or
`udp-advertise-address` require a restart and reject the entire reload. Both
commands use the private control socket and only support `serve`.

Export a sanitized bundle while preserving the running process:

```sh
oixc-proxy diagnose --output diagnostics.json
sudo oixc-proxy diagnose --config /path/to/oixc-proxy.conf --output diagnostics.json
```

The JSON file is created with mode `0600` and must not exist. It contains running
build/version/PID information, service start time, the active configuration
summary, catalog/TLS-root/anonymous node status, the last 128 refresh/reload events
and each node's last 16 ECH dial events. Events contain only timestamps, fixed
types, error categories and failure stages; `error: null` means success.
Raw logs/config files, tokens, PSKs, API/upstream/destination addresses, local IPs,
interface names, paths, node names and filter patterns are excluded. `node-1` IDs
are local to the bundle and may change between exports. Export still works when
the on-disk config is invalid and reports the configuration actually in use.
It does not restart, probe or refresh; it waits behind any ongoing serialized
management operation. Only `serve` supports this command.

Manual refresh updates the running `serve`
instance without restarting. The command uses a private mode-0600 Unix socket
beside the config; run it as the service user (`sudo` for a root service).
It waits for the actual result and exits 1 on failure, retaining the active catalog
and pools. Manual, scheduled and ECH-triggered refreshes run serially. It uses
the service's active token, not a changed on-disk token. `serve-map` does not
provide this control interface.

Successful Clash provider GET/HEAD responses include validated `Subscription-Userinfo`
with actual upload/download/total and optional expiry values. Metadata shares the
account-bound catalog cache. Missing, malformed, over-24-hour or invalidly timestamped
metadata is omitted, never filled with zeroes. Refreshes update metadata even when
nodes are unchanged; authentication/forbidden errors clear it in memory. Legacy
caches remain readable but have no metadata until refreshed. Provider bodies are
unchanged and Surge responses do not include this header.

Configure any of `node-filter-lines`, `node-filter-regions`, `node-filter-include`
or `node-filter-exclude` to replace the default Fusion/CIA selection. Alternatives
within each field use `|` (OR); fields combine with AND and exclusions take priority.
Line filters match independent ASCII markers such as `Fusion|CIA|IXP`. Region and
name filters match case-insensitive literal substrings, because the catalog lacks
structured region metadata. No regex is evaluated. Each field allows at most 64
nonempty alternatives and 4096 bytes. JSON uses `nodeFilterLines`, `nodeFilterRegions`,
`nodeFilterInclude` and `nodeFilterExclude`; `serve-map` accepts corresponding flags.

Run `oixc-proxy preview-nodes` to inspect selected names/counts from the current
account cache (fetching if unavailable), or append `--refresh` to fetch explicitly.
Preview does not write caches, change the service or update panel settings, and
can show zero matches. The service rejects an empty selection. Remove all four
settings to restore defaults. `--disable-node-filter` / provider `?all=1` bypass
local selection but cannot restore nodes omitted by the API.

API fallback applies only to network errors, timeouts and HTTP 5xx. All attempts
and response reads share `request-timeout`, reserving time for remaining URLs.
401/403/407/429, malformed responses and signature failures do not trigger retry.
HTTPS verification, signatures, direct physical egress and no-redirect policy
remain enabled. No fallback is assumed by default; configure only trusted API
URLs for the same service, because they receive your token. JSON configuration
uses `apiBaseURL` and `apiFallbackURLs`.

Use `curl -fsS http://127.0.0.1:6173/status` to diagnose faults without restarting.
`GET`/`HEAD /status` reports catalog refresh timestamps/errors, cache age, physical
egress, TLS root count/generation/load completeness and cumulative ECH dial results.
Timestamps are Unix seconds; counters reset on process restart. `ready` means a
catalog is loaded. `/healthz` only indicates HTTP liveness; neither endpoint probes
upstream nodes. HTTP 401/403/407/429 have distinct sanitized error categories,
and valid `Retry-After` seconds appear in rate-limit errors. Status omits tokens,
PSKs, node addresses and remote error bodies. Expose it only to trusted networks.

`nodes` reports per-node ECH health (`unobserved`, `healthy`, `degraded`), consecutive
failures, last DNS/TCP/TLS/total timings in milliseconds, last failure stage, and
p50/p95 over the last 64 successful physical connections. Retries accumulate stage
time; timeouts retain partial timings. Reused sessions do not create samples.
`healthy` describes the latest ECH connection, not reachability of every destination.
Unchanged nodes retain statistics across refreshes; changed connection parameters
or process restarts reset them.

```text
oixc-proxy traffic [--config PATH | --file PATH] [--all] [--from TIME] [--to TIME] [--json]
oixc-proxy login [--config PATH] --output PATH
oixc-proxy information [--config PATH] --output PATH

oixc-proxy serve [--config PATH] [--traffic-file PATH]
oixc-proxy serve-map [--token-file PATH] [--listen IP] [--base-port PORT] [--traffic-file PATH]
oixc-proxy version
oixc-proxy install-launch-agent [--config PATH]
oixc-proxy install-systemd [--config PATH]
oixc-proxy install-windows-service [--config PATH]
oixc-proxy uninstall-windows-service
```

`information` performs the read-only account/API request and creates a new JSON
file with mode `0600`. It refuses to replace an existing file.

`serve` is the normal named-node gateway. Username/password pairs from the
generated provider select different managed nodes on one mixed HTTP/SOCKS5
port. It also serves `GET`/`HEAD` for `/surge-proxies.conf`,
`/clash-proxies.yaml` and `/healthz`. Append `?all=1` to list every node, or
`?http=1` to advertise HTTP instead of the default SOCKS5.

`serve-map` fetches the same Fusion/CIA catalog itself, then gives each
node one loopback SOCKS5 port beginning at 7200 by default. Its default
protected token file is `token.txt`. It does not provide the HTTP nodelist
endpoint. The catalog is refreshed hourly: a node whose address, PSK or ECH
configuration changed is updated on its existing port, while added or removed
nodes are only logged, because renumbering ports would send clients to other
nodes; restart `serve-map` to remap them.

`version` prints the package version, the git commit id the binary was built
from (short hash, suffixed `-dirty` when the working tree had uncommitted
changes) and the UTC build timestamp. The metadata is captured at compile time
by `build.rs`; outside a git checkout the commit id is reported as
`unknown`.

The removed `serve-provider`, single-node `serve --index`, `dump-*`, `probe-*`,
`seal-bundle`, `install-bundle` and `inspect-binary` commands remain removed.
The reverse-engineered knowledge they depended on is retained in
[docs/protocol.md](docs/protocol.md).

## Install on Windows

Windows x64 uses the native Service Control Manager; NSSM/WinSW are not needed.
Download and inspect the script, then run in **Administrator PowerShell**:

```powershell
gh release download --repo we11adam/oixc-proxy --pattern install.ps1
.\install.ps1 -InstallService -Config C:\secure\oixc-proxy.conf
Get-Service oixc-proxy
```

The executable goes under `%ProgramFiles%\oixc-proxy`; the initial config is
copied to `%ProgramData%\oixc-proxy\oixc-proxy.conf`, also the default Windows
config path. Existing config/service registrations are not overwritten. Relative
secret-file paths resolve against the copied config's directory; provision those
files separately with private ACLs, or use absolute paths.

Private directories/new files allow only SYSTEM and Administrators. The service
runs as LocalSystem with delayed automatic start and a five-second failure restart.
It reports Running after binding the proxy/control listeners. Logs, cache and
`traffic.jsonl` live beside the config. Admin commands use a local-only,
ACL-protected named pipe; no additional HTTP admin port or firewall rule is created.

```powershell
$proxy = "$env:ProgramFiles\oixc-proxy\oixc-proxy.exe"
& $proxy reload-config
& $proxy traffic --all
Restart-Service oixc-proxy
& $proxy uninstall-windows-service
```

SCM Stop/Shutdown flushes the final partial-minute traffic sample;
`Restart-Service` stops then starts. Forced termination, crashes, power loss or
system stop timeouts may still lose unflushed traffic. Uninstall removes only the
service and preserves all files. Logs append indefinitely; archive them as needed.

To build from source on Windows, install the Rust MSVC toolchain and Visual
Studio C++ Build Tools, build with `cargo build --release`, then use
`install.ps1 -BinaryPath .\target\release\oixc-proxy.exe -InstallService -Config C:\secure\oixc-proxy.conf`.
See [DEPLOY.md](DEPLOY.md#windows原生服务) for upgrades, rollback and timezone notes.

## Install on macOS

Run as the logged-in user:

```sh
target/release/oixc-proxy install-launch-agent
```

The command validates the config, installs the current executable at
`/usr/local/bin/oixc-proxy`, creates
`~/Library/LaunchAgents/io.oixc.proxy.plist`, bootstraps it and starts it. If
the binary copy needs administrator privileges, the installer requests `sudo`
for that copy only. Running the entire installer with `sudo` is rejected.

Logs:

```text
~/Library/Logs/oixc-proxy.stdout.log
~/Library/Logs/oixc-proxy.stderr.log
```

Inspect the service:

```sh
launchctl print "gui/$(id -u)/io.oixc.proxy"
```

For a restart that lets the service flush pending traffic, explicitly send SIGTERM:

```sh
launchctl kill SIGTERM "gui/$(id -u)/io.oixc.proxy"
```

The generated `KeepAlive=true` setting relaunches it after exit. The command only
sends the signal; wait for a new PID and restored health. Do not rely on
`kickstart -k` for flushing: the local manual does not promise a specific stop
signal. For a system LaunchDaemon, use
`sudo launchctl kill SIGTERM system/io.oixc.proxy`, with the actual domain and
label. See [DEPLOY.md](DEPLOY.md) for update procedures.

When `perf-trace-sample-every` is nonzero, the stderr log contains sanitized,
request-scoped performance events for SOCKS parsing, DNS/TCP/TLS setup, the
initial Snell flight, first data in both directions and relay cleanup. Tracing
is disabled by default so synchronous log output cannot slow the data plane.
It never logs tokens, PSKs, target names, ECH configuration or derived key
material.

## Install on Linux

Run as the login user:

```sh
target/release/oixc-proxy install-systemd
```

The command installs the same `/usr/local/bin/oixc-proxy`, creates
`~/.config/systemd/user/oixc-proxy.service`, reloads the user manager and
enables the service. It refuses to overwrite an existing unit.

```sh
systemctl --user status oixc-proxy.service
journalctl --user -u oixc-proxy.service
```

Restart with `systemctl --user restart oixc-proxy.service`. The generated unit
uses SIGTERM for a graceful traffic flush, with a 10-second stop timeout before
forced termination. Custom units may differ; see [DEPLOY.md](DEPLOY.md).

On a headless machine, an administrator can preserve the user service after
logout with `loginctl enable-linger USER`.

## Architecture and security properties

The control plane:

1. Generates a fresh age/X25519 identity for every managed request.
2. Sends the bearer token, Unix timestamp, age recipient and request HMAC.
3. Verifies the HMAC over the exact encrypted response string.
4. Strictly decodes Base64, ASCII armor and age, with 8 MiB limits.
5. Strictly parses one YAML document and validates the Snell ECH or AnyTLS profile.
6. Fails closed to the Fusion/CIA name allowlist.

The data plane:

```text
Surge / Clash provider
  -> shared mixed HTTP/SOCKS5 listener
  -> username selects a managed node
  -> signed private DNS for cloud-nodes.com
  -> certificate-verified TLS 1.3 with mandatory ECH
  -> TLS exporter-bound Snell Identity v2
  -> Snell v4 TCP or UDP records
  -> requested destination
```

Connections are lazy: catalog loading does not probe all nodes. For a new TCP
session, Identity v2 and the encrypted CONNECT record are encoded into one TLS
write. The SOCKS success reply does not wait for the Snell CONNECT status, so
the client can send its first payload immediately; the status is consumed by
the first upstream read. Reusable transports are returned to the pool only
after both peers exchange the Snell zero record.

All node dialers share one system root store, crypto provider and signed-DNS
cache. Cold signed-DNS A/AAAA lookups run concurrently and coalesce by host;
TCP address attempts use a staggered Happy Eyeballs race and remember the last
successful address for the node.

The cryptographic and protocol layers are implemented in this repository.
Rust crates provide primitives (`argon2`, `aes-gcm`, `hmac`, `sha2`), age and
ECH-TLS (`rustls`); no third-party Snell implementation is used.

## Development checks

After building release, verify features with an isolated process and temporary
ports/config/cache, without changing an existing service:

```sh
OIXC_LIVE_CONFIG="$HOME/.config/oixc-proxy/oixc-proxy.conf" \
OIXC_LIVE_BINARY="$PWD/target/release/oixc-proxy" \
cargo test --test live_features -- --ignored
```

This opt-in test makes read-only API requests using the configured token,
checks status, filter preview, Clash GET/HEAD metadata and a real HTTPS proxy
request, then stops its temporary service process.

The ECH outer ClientHello advertises `h2` / `http/1.1`; the real `snell-ech/1`
ALPN is confined to the encrypted inner hello. A small [rustls patch](vendor/README.md)
provides separate ALPN settings while retaining certificate verification and mandatory ECH.

An ECH rejection wakes the catalog refresh loop in both `serve` and `serve-map`.
Concurrent failures are coalesced with a 30-second cooldown. Failed refreshes
retain the previous catalog. Authenticated server retry configs still allow one
handshake retry; refreshed nodes serve subsequent connections without replaying payloads.

```sh
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test
cargo build --release
```

Unit tests include fixed Go/Rust compatibility vectors for request HMAC,
Identity v2, Argon2id record keys, CONNECT encoding and private DNS signatures.
Live validation should additionally cover `/healthz`, a non-empty
Fusion/CIA provider, shared-port SOCKS routing, `serve-map` and a real
HTTPS request.

## Go/Rust Snell client benchmark

The repository contains a loopback-only Rust benchmark server and matching
Go/Rust clients. The server validates the real Identity v2 handshake, decodes
Snell v4 records, implements the zero-record reuse handshake, and echoes
application payloads. Both clients exercise their production Snell client and
pool implementations.

Run the standard comparison matrix:

```sh
scripts/benchmark-go-vs-rust.sh
```

The script builds optimized clients, starts the server on
`127.0.0.1:19090`, and compares fresh connections, sequential reuse, parallel
reuse, a production-like 1 MiB stream split into 32 KiB application writes,
and a single-write 1 MiB API stress workload. Worker response buffers are
reused so allocator noise is not charged to each operation. Set
`GO_OIXC_ROOT` if the Go repository is not at `/Users/adam/Projects/oixc-go`,
`BENCH_LISTEN` to select another loopback port, or `RESULTS_FILE` to retain the
raw NDJSON results.

This benchmark deliberately replaces ECH-TLS with loopback TCP and one static
exporter value. It isolates Identity v2, Argon2id, Snell v4 framing/encryption,
application I/O, and connection pooling. It does not measure DNS, TCP network
RTT, TLS/ECH handshakes, SOCKS5 parsing, or remote-node performance.

Run the Rust-only end-to-end loopback gateway matrix separately:

```sh
scripts/benchmark-rust-gateway.sh
```

It adds a new local TCP connection, SOCKS5 negotiation, the fixed-route
gateway, relay tasks and optional performance tracing around every logical
operation while retaining the authenticated Snell benchmark server. Set
`TRACE_SAMPLE_EVERY=1` to quantify full trace overhead, or leave it unset to
measure the default no-trace data path.
