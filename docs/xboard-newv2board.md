# Xboard / NewV2board Compatibility

This document describes XrayRP's backend compatibility with Xboard/NewV2board for node operation. Panel UI, subscription templates, and future control-plane features are outside its scope.

## Supported operating modes

The `newV2board` adapter supports:

- Static-node mode through `Nodes`, with one managed runtime per configured node.
- Machine/server management mode through `MachineConfig`, with discovery of machine-bound servers, per-node lifecycle management, a shared WebSocket connection, and machine status reporting.
- REST synchronization for node, user, route, rule, certificate, and `base_config` state.
- WebSocket + polling dual-active synchronization.
- Xboard `/api/v2/server/report` with legacy UniProxy report fallback.

`MachineConfig` and static `Nodes` are mutually exclusive.

REST snapshots remain authoritative for complex runtime state. WebSocket events normally trigger the existing REST synchronization pipeline instead of directly publishing event payloads. The exception is `sync.devices`, which carries the panel-provided global device/IP snapshot. That snapshot is used by limiter admission only while Redis global source-IP admission is disabled; see [Panel device snapshots](./redis-global-ip-limit.md#panel-device-snapshots).

Machine mode keeps one shared WebSocket connection for ordinary Xray, AnyTLS, TUIC, and Hysteria2 nodes. Specialized runtimes receive only node-scoped synchronization triggers:

- `sync.config` refreshes the complete REST node snapshot.
- `sync.users` and `sync.user.delta` refresh the complete REST user snapshot.
- Reconnect or parse recovery refreshes node, user, and rule snapshots.

These runtimes do not apply WebSocket delta payloads or create per-node WebSocket connections.

Each specialized node has one bounded synchronization executor. A fixed 250 ms window merges duplicate and mixed pending triggers, and only one apply may run for that node at a time. Periodic polling submits through the same executor and remains active when WebSocket delivery is unavailable. Traffic, online-user, status, and audit reporting remain under their existing periodic tasks; WebSocket user events do not cause additional reports.

Fetched machine candidates are retained separately from confirmed Applied node values. Failed REST, rule, or runtime replacement attempts leave the last-known-good runtime and rollback snapshot unchanged. Shutdown unregisters the node mailbox, stops periodic producers, cancels and joins in-flight synchronization, and only then retires runtime resources.

Machine reconciliation preserves healthy node services when discovery or replacement fails. A `sync.nodes` event requests rediscovery; the normal reconciliation path then decides which node services must be started, stopped, or replaced.

## WebSocket compatibility

XrayRP accepts both legacy and current event envelopes:

- Legacy: `{"event":"node_changed","payload":{...}}`
- Current Xboard: `{"event":"sync.config","data":{...}}`

Important current events:

- `sync.config` triggers node configuration synchronization through REST.
- `sync.users` and `sync.user.delta` trigger a complete REST user synchronization. Delta payloads are not applied as independent partial state.
- `sync.nodes` triggers a full resync in static-node mode and machine rediscovery in machine mode.
- `sync.devices` applies the global device/IP snapshot while the WebSocket state is fresh. A malformed device snapshot triggers a full resync instead of publishing partial state. When Redis global source-IP admission is enabled, the snapshot is retained but does not admit or reject connections.
- `ping` receives an application-level `pong`.
- `auth.success`, `pong`, and `error` are accepted without entering the apply pipeline.

### Endpoint resolution

Static-node mode resolves the WebSocket endpoint in this order:

1. `ControllerConfig.WebSocketConfig.Endpoint`, when explicitly configured.
2. Xboard `/api/v2/server/handshake` `websocket.ws_url`, when the handshake enables WebSocket.
3. `<ApiHost>/api/v1/server/UniProxy/ws`.

Machine mode uses one shared WebSocket endpoint:

1. `MachineConfig.ControllerConfig.WebSocketConfig.Endpoint`, when explicitly configured.
2. `<ApiHost>/api/v1/server/UniProxy/ws`.

Discovered handshake endpoints must remain on the panel origin. A secure panel endpoint cannot be downgraded from HTTPS/WSS to HTTP/WS. Explicit endpoint overrides are operator-controlled configuration.

If handshake discovery is unavailable, static-node mode falls back to the legacy UniProxy endpoint. If WebSocket startup or reconnect continues to fail, polling remains active and preserves eventual consistency.

### Connection safety and recovery

- Incoming WebSocket messages are limited to 1 MiB.
- Individual parse errors do not terminate the entire WebSocket runtime.
- Reconnect submits a full resync when `ResyncOnReconnect` is enabled.
- Parse recovery and reconnect are broadcast as bounded full-snapshot triggers to registered specialized node mailboxes; one node's synchronization failure does not stop delivery to other nodes.
- Disconnect clears panel-provided global device state so stale snapshots cannot reject new connections.
- Device reports are sent only when the snapshot changes, including the final empty snapshot after all devices disconnect.
- Tokens and other credential-bearing diagnostics are redacted by default.

Enable dual-active synchronization for a static node with:

```yaml
ControllerConfig:
  WebSocketConfig:
    Enable: true
    Endpoint:
    HeartbeatInterval: 30
    ReconnectBackoff: 5
    ResyncOnReconnect: true
```

`HeartbeatInterval: 0` disables runtime keepalive ticks. Disabling `WebSocketConfig.Enable` leaves the node polling-only.

## Xboard deployment: machine-mode shared WebSocket

Current Xboard splits the control plane into separate services:

- `web` serves the panel HTTP API (PHP Octane or PHP-FPM), usually on `:7001`.
- `ws-server` is a standalone Workerman WebSocket server (`php artisan ws-server start`), usually on `:8076`. The public path is decided by the reverse proxy; Xboard's own guides use `/ws` or `/ws/`.
- `horizon` is the queue worker and never accepts WebSocket connections.

The PHP web service does not terminate the WebSocket upgrade. When Xboard runs the split or multi-container topology, the public reverse proxy must forward the upgrade request to the `ws-server` port.

### Required machine-mode configuration

Static-node mode can discover the WebSocket URL through Xboard `/api/v2/server/handshake` (`websocket.ws_url`). Machine mode does not use handshake discovery, so `Endpoint` must be set explicitly to the URL your Xboard deployment advertises:

```yaml
MachineConfig:
  Enable: true
  PanelType: "NewV2board"
  ApiHost: "https://panel.example.com"
  MachineID: 1
  Token: "machine-token"
  ControllerConfig:
    WebSocketConfig:
      Enable: true
      Endpoint: "wss://panel.example.com/ws"
      HeartbeatInterval: 30
      ReconnectBackoff: 5
      ResyncOnReconnect: true
```

XrayRP appends the `machine_id` and `token` query parameters itself, so the endpoint must not contain them. Operators control explicit endpoints. XrayRP applies same-origin and downgrade protection to handshake-discovered endpoints, but does not enforce those checks on explicit endpoints. Point the explicit endpoint at the panel origin and use `wss://` whenever the panel itself is HTTPS.

### Reverse proxy for the Xboard ws-server

For an nginx or aaPanel site that terminates TLS in front of the panel, add a WebSocket location before the site's catch-all location:

```nginx
location /ws {
    proxy_pass http://127.0.0.1:8076;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host $host;
    proxy_read_timeout 300s;
}
```

Replace `127.0.0.1:8076` when the ws-server runs on another host or port, including the Docker service name when the proxy itself runs in a container network. TLS can terminate on nginx even though the upstream is plain `http://`; clients still connect with `wss://`.

Check both details so the upgrade reaches the ws-server:

- Match the location prefix to the path in `Endpoint`. `location /ws` matches the default `/ws`; a `location /ws/` block would not.
- Keep `proxy_pass` without a trailing slash. This forwards the `/ws` path unchanged instead of rewriting it to `/`.

`proxy_read_timeout` must stay above `WebSocketConfig.HeartbeatInterval`, and above any CDN idle timeout in the path, or the proxy drops an idle connection between heartbeats. If Xboard runs as the all-in-one Docker image, the container's internal Caddy already routes `/ws` to its ws-server, so an external proxy only needs to forward the upgrade to the single published port.

### `/ws` versus the legacy fallback

When `Endpoint` is empty, machine mode falls back to `<ApiHost>/api/v1/server/UniProxy/ws`. That is the legacy UniProxy WebSocket endpoint this client historically used. Current Xboard does not register it as an HTTP route: Xboard exposes the standalone ws-server, and its handshake advertises `/ws` (or an admin-configured URL).

The practical difference:

- Static-node mode with an empty `Endpoint` first asks `/api/v2/server/handshake` and uses the advertised `/ws` URL, so it works with current Xboard as long as the reverse proxy forwards the upgrade.
- Machine mode with an empty `Endpoint` dials the legacy UniProxy path directly. Unless the reverse proxy maps that exact path to the ws-server, the connection never establishes, the `websocket` label stays `degraded` (or `disconnected` before the first successful dial), and machine-mode synchronization silently continues on polling only.

Setting `Endpoint` to the same `/ws` URL that Xboard advertises is the supported machine-mode configuration for current Xboard.

### Acceptance and troubleshooting

Start by enabling the local observability server in `config.yml` and restarting XrayRP:

```yaml
Observability:
  Enable: true
  Listen: "127.0.0.1:10085"
```

Then check liveness, readiness, and the shared WebSocket state:

```bash
curl -fsS http://127.0.0.1:10085/livez
curl -sS -i http://127.0.0.1:10085/readyz
curl -fsS http://127.0.0.1:10085/metrics | grep 'xrayrp_runtime_state'
```

`/livez` answers whether the process is alive; `/readyz` answers whether this instance can currently serve panel-managed nodes. They are separate checks, and a running process can report itself not ready.

`/livez` returns HTTP 200 `live` until shutdown begins, then HTTP 503 `shutdown`.

`/readyz` returns HTTP 200 `ready`, or HTTP 200 `degraded` when the runtime is usable but a WebSocket connection, the traffic-report backlog, or an in-progress reload is unhealthy. It returns HTTP 503 `not_ready` whenever the runtime is unusable: shutdown, a failed or cleanup-pending runtime, a missing or stale successful sync, or an expired certificate. A `not_ready` response carries a `reasons` array naming the failing checks. Losing the WebSocket connection degrades readiness without failing it because polling keeps node configuration converging.

The `readyz` command above deliberately omits `-f`: a 503 during an incident is a valid diagnostic result, not a failed check.

In the metrics output, check the rows by runtime kind:

- `kind="machine"` must show `websocket="connected"`.
- Ordinary Xray nodes appear as `kind="controller"` rows. They mirror the shared connection state and must also show `websocket="connected"`.
- AnyTLS, TUIC, and Hysteria2 nodes appear under their own `kind` and keep `websocket="disabled"`. They receive node-scoped triggers through the shared machine connection without owning it. Use the `kind="machine"` row to assess their WebSocket synchronization latency.

A machine without discovered nodes has no node rows yet; this is expected.

If `websocket` is not `connected`:

- `/ws` returns panel HTML or a 404: the reverse proxy is sending the upgrade to the PHP web service instead of the ws-server port.
- The upgrade fails immediately: the location is missing `proxy_http_version 1.1`, `Upgrade $http_upgrade`, or `Connection "upgrade"`. A CDN in front of nginx must also allow WebSocket upgrades.
- The connection drops on a fixed interval: `proxy_read_timeout` or a CDN idle timeout is shorter than `HeartbeatInterval`.
- Xboard logs `invalid machine credentials` or the client receives an `error` event right after the upgrade: `MachineID` or `Token` does not match the machine entry in the panel.

Polling continues during these failures. WebSocket reduces synchronization latency.

## `base_config` scheduling

Xboard/NewV2board may return `base_config` in node configuration and machine discovery snapshots. These fields control scheduling and do not directly change Xray protocol configuration:

- `pull_interval` updates controller configuration/user/rule polling. In machine mode it also updates machine discovery.
- `push_interval` updates controller status, traffic, online-user, and device reporting. In machine mode it also updates machine status reporting.
- `ControllerConfig.UpdatePeriodic` and `MachineConfig.DiscoveryInterval` remain local fallbacks when the panel does not provide a positive value.

Minimum effective intervals are:

| Task | Minimum |
| --- | ---: |
| Controller reports (`push_interval`) | 5 seconds |
| Controller synchronization (`pull_interval`) | 30 seconds |
| Machine status reporting (`push_interval`) | 10 seconds |
| Machine discovery (`pull_interval`) | 30 seconds |

Changing only `base_config` reschedules periodic work without rebuilding inbound or outbound runtime state.

## HTTP panel device-count admission

For ordinary Xray nodes using the `newV2board` adapter, XrayRP can enforce a conservative device limit from the panel's alive-list response when polling over HTTP without WebSocket or Redis global admission. This applies to static nodes and machine mode. It does not add HTTP cross-node admission to AnyTLS, TUIC, or Hysteria2.

The alive-list response is a complete snapshot under `alive`. Each UID value may be either a non-negative device count or an IP array, so mixed responses are valid:

```json
{
  "alive": {
    "1": 3,
    "2": ["192.0.2.10_7", "2001:db8::10"]
  }
}
```

An integer means a count and does not identify an IP. In an IP array, the adapter removes a legacy `_nodeID` suffix and uses the remaining plain IP. `{"alive":{}}` is a valid empty snapshot. A missing `alive` field means no update. Invalid fields reject the whole snapshot instead of applying a partial one.

XrayRP reads static-node snapshots from `/api/v1/server/UniProxy/alivelist` and machine-mode snapshots from `/api/v2/server/alivelist`. Both ordinary HTTP report paths send only plain IPs. The modern `/api/v2/server/report` body is:

```json
{
  "type": "alive",
  "alive": {
    "1": ["192.0.2.10", "2001:db8::10"]
  }
}
```

The legacy static `/api/v1/server/UniProxy/alive` and machine `/api/v2/server/alive` fallback sends the inner UID-to-IP-array object. Neither HTTP path appends a node ID. WebSocket reporting remains unchanged.

### Pairing and quota calculation

A count can update admission only after a successful HTTP online report followed by a valid alive-list fetch in the same polling cycle. The successful report produces a detached receipt `R`; a WebSocket success is not an HTTP receipt. Empty local state is a successful empty report and can refresh remote counts without sending a request body.

For each UID, XrayRP retains:

- `C`: the latest valid panel device count paired with a successful report.
- `P`: the distinct set of locally admitted IPs not covered by that pair.

A new distinct local IP is admitted only while `C + |P| < limit`. It is added to `P` immediately and atomically, so concurrent aliases for the same UID cannot race past the remaining headroom. An IP in `P` or another effective local observation for the same UID does not consume an additional slot. The same source IP does not count twice when it appears through several credential aliases.

Only IPs covered by `R` are acknowledged when a report is paired. An admission that starts after sampling or remains in flight therefore stays in `P`. A later valid synchronization may remove expired, no-longer-local pending records.

The panel count already includes IPs from a successful report, so XrayRP does not add the complete local device set to `C` or fall back to `max(C, local)`. Count-mode state is owned per inbound and panel UID, independent of the 120-second online-entry TTL. It survives compatible inbound replacement and credential changes for the same retained UID, but is not copied to a different UID.

A valid typed empty snapshot replaces only the panel portion; it does not erase genuine local observations or uncovered `P`. An established count-mode UID omitted from a successfully paired full snapshot has `C` reset to zero. An explicit IP-array entry switches that UID to the existing list mode. Mixed snapshots apply count and list modes independently, and the legacy public alive-list API keeps its complete-replacement behavior.

### Failure and precedence

HTTP report failure, alive-list fetch failure, a missing snapshot, cancellation, or an unpaired count snapshot preserves the previous `C` and `P`. An empty local online map alone does not release quota. Capacity can be corrected only by a later valid synchronization.

Existing decision precedence remains:

1. Redis admission, when enabled.
2. An effectively tracked local IP.
3. A fresh WebSocket global device snapshot.
4. Paired HTTP panel-count admission.
5. The pre-existing local fallback when no other state applies.

Panel-only IPs seeded by legacy arrays are not treated as locally observed after the UID switches to count mode. Established connections are not disconnected when a snapshot arrives; the new policy affects subsequent admissions.

### Limitation and polling

An integer count has no IP identity. If `device_limit=1` and the panel count is one, a second node cannot tell whether a candidate IP is the same device already connected through the first node. With no effective local record, the first version conservatively rejects that candidate. It does not guarantee that an unknown A can make its first connection through a second node while the quota is full.

Admission follows periodic HTTP reporting and polling, so it is not an atomic distributed reservation. Concurrent nodes can both decide from an old count, and a transient panel delay can keep offline devices occupying the conservative estimate. Use Redis strict admission when an atomic shared quota is required.

### Manual two-node HTTP check

Use two ordinary Xray nodes against a test panel, with WebSocket disabled on both and `GlobalDeviceLimitConfig.Enable: false`. Do not use production traffic for this trial.

1. Set the test user's device limit to `1`. Clear stale panel device records or wait for the deployed panel's device-record lifetime before starting.
2. Connect source A to node 1. Wait for node 1's HTTP report and node 2's following alive-list poll to succeed. The panel should show one device.
3. Connect a new source B to node 2. It should be rejected because the panel count fills the limit.
4. Also try an A connection that node 2 has not observed. It should be rejected for the same identity limitation; the existing A connection on node 1 remains connected.
5. To verify deduplication, clear the test state, set the limit to `2`, and connect the same A through both nodes. After both nodes report successfully, the panel should still count one device.

The inspected Xboard snapshot used a 300-second device-record lifetime. That value is a deployment detail, not a universal panel guarantee; set the wait from the panel version and database state actually being tested.

## Redis global source-IP admission

`ControllerConfig.GlobalDeviceLimitConfig` can enforce one source-IP quota per panel UID across all nodes and processes that share a panel namespace, instead of relying on the panel's device snapshot or per-inbound cache. It is disabled by default and covers the Xray node path plus AnyTLS, TUIC, and Hysteria2.

When it is enabled:

- Admission, cropping, and renewal ignore `sync.devices` and the panel alive list. Live reservations reported by XrayRP come from connections it is holding.
- The namespace is derived from the canonical panel type and `ApiHost`, so static nodes and machine mode resolve the same key space. Set `Namespace` when you need an explicit shared name.
- `Mode: cache` keeps cache-style reuse and is the default. `Mode: strict` verifies every connection atomically against Redis.
- `FailMode: open` keeps serving with a process-local quota when Redis fails. `FailMode: closed` rejects new connections that cannot be verified.

Configuration, failure semantics, renewal, expiry, and limits are described in [Redis global source-IP admission](./redis-global-ip-limit.md). In machine mode, put the block under `MachineConfig.ControllerConfig`; it applies to every discovered server.

## Report endpoint fallback

XrayRP first attempts `/api/v2/server/report` for node status, online-user, and user-traffic reports. When the panel clearly reports that this endpoint is unsupported, the adapter falls back to:

- `/api/v1/server/UniProxy/status`
- `/api/v1/server/UniProxy/alive`
- `/api/v1/server/UniProxy/push`

Authentication failures, server failures, malformed successful responses, and transport errors are returned instead of being hidden by fallback.

## User synchronization, revocation, and traffic accounting

### Duplicate UID rejection

Across ordinary Xray nodes and the standalone AnyTLS, TUIC, and Hysteria2 runtimes, a panel user list that maps two or more rows to the same UID (including identical rows or `UID: 0`) is rejected as a whole at both startup and snapshot sync.

- At startup, a duplicate-UID user list fails startup and returns an error. During runtime snapshot sync, a rejected snapshot leaves the previously applied user list, ETag, live connections, limits, device quotas, and traffic counters unchanged and retries on subsequent polls; once the panel returns a valid list, sync recovers without restarting the node.
- A single user row with multiple credentials (AnyTLS or Hysteria2 `UUID` and `Passwd` aliases, or a TUIC `UUID` and `Password` pair) is valid and is not treated as a duplicate UID.

### User revocation and same-UID credential rotation

User revocation runs only after a user-list snapshot commits (including a legal empty list); failed or uncommitted fetches and rollbacks do not close live connections. Re-adding a previously removed UID admits sessions again on the next committed sync without restarting the runtime.

- **Ordinary Xray nodes**: Active forwarding links tracked on the node's managed data path (`dataPathWrapper`) are closed when a user's UID is absent from the committed list, without rebuilding the inbound. When a user's credential rotates under the same UID (`<nodeTag>|<UID>`), established managed forwarding links stay open. Proactive closing of *existing* connections applies only to the managed forwarding path; see [Route and outbound compatibility](#route-and-outbound-compatibility) for custom `OutboundConfigPath` behavior.
- **AnyTLS and TUIC**: Admitted streams and associations whose UID is absent from the committed list are closed outside the service lock after commit. Local device quotas, online-IP tracking, and effective speed-limit slots are keyed by UID, so a same-UID credential rotation keeps established streams alive, shares one quota across credentials of that UID, and updates speed limits in place.
- **Hysteria2**: Traced streams of absent UIDs are closed outside the service lock after commit, and subsequent traffic callbacks or newly opened streams for absent UIDs are rejected/closed. A same-UID credential rotation keeps established sessions admitted, meters post-rotation bytes by UID, and applies the UID's current rate limiter. Local (non-Redis) online-IP tracking and local device limits remain keyed per credential; Redis global admission is keyed by UID.

### Traffic accounting boundaries

- Ordinary Xray nodes meter traffic under Xray stats keys derived from `<nodeTag>|<UID>` (independent of panel email). When traffic upload is enabled, only the sampled bytes are subtracted after a successful report (retaining counters on report failure and leaving concurrent in-flight traffic intact); when `DisableUploadTraffic` is enabled, upload is skipped, but the cycle's sampled bytes are still subtracted.
- AnyTLS, TUIC, and Hysteria2 key pending traffic counters and failed-report restoration snapshots by UID (`map[int]*userTraffic`) while keeping credentials as authentication keys. Multiple credentials for the same UID aggregate into at most one `uid -> [upload, download]` entry per reporting cycle, and pending usage survives same-UID credential rotation as well as report failures interleaved with rotation. When `DisableUploadTraffic` is enabled, upload is skipped, but the cycle's collected counters for active UIDs are still consumed rather than restored.
- Pending counters for a temporarily absent UID remain in memory and are collected again if the UID returns (even with a different credential), but are not reported while the UID stays absent.
- Pending traffic is not flushed on graceful shutdown or crash, and HTTP traffic reporting is not end-to-end idempotent across transport or cross-cycle retries.

## Route and outbound compatibility

XrayRP normalizes the supported Xboard UniProxy route/outbound subset into `PanelRoutePolicy`:

- Candidate outbound tags from `outbounds`.
- Include filters from `include_outbound`.
- Exclude filters from `exclude_outbound`.
- Exact fallback tags from `fallback`.
- Direct/bypass route detection and supported direct-domain extraction.

Include and exclude filters currently use exact, prefix, or substring matching. They are not regular expressions. If filtering leaves no valid candidate and no configured fallback can be resolved, dispatch fails closed.

Managed-node handoff also fails closed when the target handler is missing, has a mismatched tag, is not a managed data-path wrapper, or would recurse into the current wrapper. This prevents route selection from bypassing node limiter and rule enforcement.

Custom `OutboundConfigPath` files are validated by the pinned Xray-core. Starting with upstream `v26.10.31`, the unencrypted VLESS/Trojan exception for IP destinations is limited to private, loopback, and link-local unicast addresses. Shared (`100.64.0.0/10`), benchmark (`198.18.0.0/15`), and documentation ranges are no longer exempt: use TLS or supported VLESS encryption. The upstream private-domain exception remains. An invalid custom outbound prevents startup; XrayRP does not bypass that validation. Managed `freedom` outbounds are unaffected.

Proactive revocation of **existing** connections for removed users on ordinary Xray nodes applies only to connections dispatched through the node's managed data-path wrapper (`dataPathWrapper`). If a node's routing configuration sends traffic directly to a custom outbound defined in `OutboundConfigPath` instead of the managed forwarding path, already established connections on that custom outbound are not proactively closed when the user is removed from the panel list. **New** connections from removed users are still rejected at inbound authentication (for example, `invalid user`). Existing custom `OutboundConfigPath` compatibility behavior is unchanged.

### Managed `freedom` final-rule exceptions (`FreedomAllowIPs`)

Xray-core applies a default `finalRules` policy on `freedom` outbounds for VLESS, VMess, Trojan, Shadowsocks, Hysteria, and WireGuard inbounds that blocks private and special-purpose destination ranges, including `198.18.0.0/15`, `64:ff9b::/96`, and `64:ff9b:1::/48`. In fake-IP or NAT64 environments where destination addresses in those ranges reach the managed `freedom` dial path, nodes can appear online while connections time out.

Not every fake-IP deployment requires this setting: configure exceptions only when destination addresses actually reaching the `freedom` dial path are blocked by core's default final rule.

Use `ControllerConfig.FreedomAllowIPs` to allow specific destination CIDRs on XrayRP's managed `freedom` outbounds:

```yaml
ControllerConfig:
  FreedomAllowIPs:
    - "198.18.0.0/15"
    - "64:ff9b:1:e912::/64"
```

- **Placement and scope**: Set under `Nodes[].ControllerConfig` for individual static nodes, or under `MachineConfig.ControllerConfig` in machine mode to apply to every discovered Xray node on that machine.
- **Default behavior**: Defaults to `[]`. When omitted or empty, XrayRP emits no custom `finalRules` and leaves Xray-core's default security policy unchanged.
- **Strict CIDR input**: Only valid IPv4 and IPv6 CIDRs are accepted. Bare IP addresses without a prefix length, negation (`!`), `geoip:`, `ext:`, and `ext-ip:` rules are rejected at outbound build time and fail node startup or reload.
- **Minimal scope**: List only the exact prefixes required by your deployment. Do not configure broad catch-all ranges such as `0.0.0.0/0` or `::/0`.
- **Multi-IP DNS semantics**: When a domain resolves to multiple addresses, Xray-core's existing per-IP final-rule evaluation remains unchanged; matching one allowed CIDR does not unconditionally bypass blocking if another resolved address hits a block rule.
- **Non-goals and runtime limits**: `FreedomAllowIPs` does not create fake-IP mappings, perform NAT64 translation, or configure host routing. It applies only to XrayRP-managed Xray `freedom` outbounds and does not apply to standalone AnyTLS, TUIC, or Hysteria2 runtimes.
- **Prefer managed `FreedomAllowIPs` over `OutboundConfigPath`**: Configuring `FreedomAllowIPs` keeps traffic on XrayRP's managed `freedom` outbound wrapped by `dataPathWrapper` (preserving speed limits, device admission, audit rules, active user revocation, and traffic accounting). Registering an extra `freedom` outbound through `OutboundConfigPath` is discouraged for this use case because custom outbounds loaded at core initialization can alter default handler selection and bypass managed data-path enforcement.

## VLESS, Trojan, REALITY, and XHTTP

The Xboard adapter supports VLESS TLS/REALITY, Trojan TLS, and the tested XHTTP/splithttp fields, including mode, raw `extra`, padding/placement options, uplink chunk size, and header toggles.

For VLESS, Xboard exposes `protocol_settings.encryption.decryption` as the top-level `decryption` field in the per-node `/api/v2/server/config` response when encryption is enabled. XrayRP passes this server-side value to the Xray-core inbound; a missing, null, or blank value remains `none`. Client-side `encryption` is not used for the inbound. The pinned Xray-core does not allow encrypted VLESS decryption together with inbound fallbacks; disable fallbacks for encrypted nodes. Unencrypted VLESS fallbacks continue to work.

Trojan REALITY is not currently materialized by the `newV2board` adapter. Advanced uTLS/xmux fields are also not guaranteed to map from every Xboard payload shape.

Start with a minimal panel-side XHTTP object:

```json
{
  "host": "cdn.cloudflare.steamstatic.com",
  "path": "/steam/apps/1063730/extras",
  "mode": "auto"
}
```

For legacy unencrypted VLESS, keep `VlessFlow` empty for WS, gRPC, HTTPUpgrade, and XHTTP/splithttp. Use a flow such as `xtls-rprx-vision` only for compatible direct TCP TLS/REALITY deployments; XrayRP clears the flow for the other transports.

When server-side VLESS Encryption is enabled (a non-empty `decryption` other than `none`), XTLS Vision is no longer limited by the underlying transport. XrayRP therefore preserves a panel-provided `xtls-rprx-vision` for transports such as XHTTP, WS, or gRPC. It does not add a flow on its own. For unencrypted non-TCP transports, XrayRP still clears the flow.

Raw `extra`, `xmux`, and `downloadSettings` shapes can vary between panel and Xray-core versions. Validate the minimal transport first, then add only fields supported by the exact deployed panel, adapter, and Xray-core versions.

### REALITY client compatibility (`X25519MLKEM768`)

Starting with XrayRP `0.9.2`, the pinned `github.com/xtls/reality` (upstream behavior since 2026-09-08, currently `v0.0.0-20261014101318-83f621788ca8`) requires the TLS 1.3 ClientHello to present an `X25519MLKEM768` key share ahead of the optional `X25519` share. A ClientHello without one is not authenticated as REALITY: the server silently falls back to the configured `dest`, and the client reports REALITY authentication failure. XrayRP does not bypass or downgrade the upstream handshake validation.

- **Mihomo / Clash Meta**: Set `reality-opts.support-x25519mlkem768: true`; it defaults to `false`, which strips `X25519MLKEM768` from the uTLS ClientHello. Builds that accept the VLESS share URI can instead carry `support-x25519mlkem768=true`. Whether a subscription emits this option is controlled by the panel or subscription template. Pair either form with a uTLS `client-fingerprint` that emits `X25519MLKEM768`, such as `chrome`; older uTLS profiles such as `firefox`, `safari`, `ios`, and the `edge` Auto profile do not emit it.
- **sing-box**: Releases through `v1.14.4` strip `X25519MLKEM768` from the REALITY ClientHello; use a build containing upstream commit `3950135` (`v1.14.5` or later). Enable `utls` with a fingerprint that emits `X25519MLKEM768`, such as `chrome`, and keep `short_id` matching the server. Omit the `transport` block for plain TCP/raw.
- **Xray-core**: Clients send `X25519MLKEM768` by default on current builds with a compatible fingerprint such as `chrome` and need no extra compatibility flag.

## AnyTLS `padding_scheme`

Xboard sends AnyTLS `padding_scheme` as an array. The commonly used default shape is:

```json
[
  "stop=8",
  "0=30-30",
  "1=100-400",
  "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
  "3=9-9,500-1000",
  "4=500-1000",
  "5=500-1000",
  "6=500-1000",
  "7=500-1000"
]
```

Keep the panel value as an array and confirm the node is healthy before tuning the distribution.

## Integration tests

Default tests remain local and deterministic:

```bash
go test ./...
```

Enable the opt-in WebSocket integration tests in Linux or WSL:

```bash
XRAYRP_RUN_V2BOARD_WS_INTEGRATION=1 go test ./service/controller -run 'Integration|WS' -v
```

PowerShell:

```powershell
$env:XRAYRP_RUN_V2BOARD_WS_INTEGRATION = "1"
go test ./service/controller -run 'Integration|WS' -v
Remove-Item Env:XRAYRP_RUN_V2BOARD_WS_INTEGRATION
```
