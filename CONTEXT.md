# XrayRP Context

XrayRP runs panel-managed proxy nodes on top of Xray, translating panel node data into local Xray runtime state and reporting runtime observations back to the panel.

## Language

**Node runtime state**:
The locally applied runtime snapshot for one panel node, including the node configuration, runtime tag, user list, and detect rules currently installed in Xray.
_Avoid_: Controller state, full controller state

**Sync action submission**:
The local control-plane entry point that submits sync actions from polling, websocket, reconnect, or manual triggers into the coordinator or directly into the apply pipeline.
_Avoid_: Sync control plane, websocket sync, polling sync

**Authoritative snapshot synchronization**:
The bounded per-node submission and apply path that coalesces polling, WebSocket, reconnect, and parse-error triggers into complete REST node, user, and rule snapshots. A fetched candidate becomes an Applied node value only after its runtime apply succeeds.
_Avoid_: WebSocket payload apply, delta reconstruction, specialized event handler

**Runtime config contract**:
The configuration surface that must parse from documented YAML into the runtime structures used to run panel-managed nodes.
_Avoid_: Config loader, example config, viper config

**Local certificate basis**:
The detached copy of local certificate configuration captured before any panel certificate snapshot is applied. Startup and controller synchronization use this basis for every merge, so values from earlier panel snapshots do not carry over.

Supplied panel fields take precedence, and DNS environment values merge by key. If the panel provides no certificate configuration, the local basis is used.
_Avoid_: last applied certificate, panel credential cache, new YAML certificate section

**Runtime routing selection**:
The runtime decision that turns a node route policy and available outbound handlers into the outbound handler used for a connection.
_Avoid_: Route engine, Xray router, outbound policy only

**UniProxy snapshot**:
The Xboard/NewV2board server config snapshot fetched from the UniProxy config endpoint and normalized into node, route, rule, and certificate state.
_Avoid_: raw server config, v2board cache, API response

**Transport profile**:
The normalized transport and security shape derived from panel node data before it is applied to local Xray inbound and user configuration.
_Avoid_: protocol helper, transport config, node parser utility

**Specialized runtime lifecycle**:
The ownership of start, readiness, stop and join, replacement, rollback, and runtime failure state for AnyTLS, TUIC, and Hysteria2 runtimes.
_Avoid_: specialized service state, protocol restart flow, runtime helper

**Applied node value**:
The immutable, deeply cloned panel node value retained as the authoritative input for Node runtime state and compatibility snapshots.
_Avoid_: raw NodeInfo, normalized node pointer, controller node copy

**Runtime construction plan**:
The fully validated immutable choice of static or machine mode together with the inputs and factories required to construct panel-managed runtimes.
_Avoid_: panel config copy, runtime options, service factory arguments

**Panel transport mechanics**:
The protocol-independent HTTP request behavior shared by compatible panel adapters, including retry, timeout, response safety, typed-result validation, and credential redaction.
_Avoid_: panel protocol semantics, shared panel API, adapter request format

**Runtime observability snapshot**:
The immutable, credential-free view of panel, topology, and per-node lifecycle state used by health, readiness, and bounded-label metrics.
_Avoid_: debug dump, runtime internals, raw error snapshot

**Local device admission**:
The per-runtime AnyTLS/TUIC IP reservations held by admitted connections, keyed by UID. Online reporting observes these reservations without consuming them. Connections with the same UID and IP share one device slot until the last connection closes, including when they authenticate with different credentials of that UID.

An idle but open connection retains its slot, including while the user is temporarily absent from panel snapshots. Absent users cannot open new connections, are not reported online, and their admitted streams and associations are revoked after the user list commits. The last connection close releases its reservation; a successful runtime stop releases all reservations. A late close cannot release a replacement reservation.
_Avoid_: reporting interval IP set, global device cache, traffic activity TTL

**Managed forwarding revocation**:
The ordinary Xray controller's `dataPathWrapper` tracks active forwarding links by node tag and runtime user key (`tag|UID`). After a user-list snapshot commits, tracked links for keys absent from the committed set are closed outside the lock without rebuilding the inbound or touching shared transports; failed or uncommitted applies never close live links. A same-UID credential rotation stays admitted under the same runtime key and keeps established links open. Proactive closing of existing connections applies only to connections dispatched through the managed forwarding path; existing connections routed directly to a custom outbound (`OutboundConfigPath`) are not tracked or proactively closed on revocation, while new connections from removed users are still rejected at inbound authentication.
_Avoid_: global connection kill, custom outbound interception, inbound rebuild on user sync

**Specialized user revocation**:
After a user-list snapshot commits (including a legal empty list), AnyTLS, TUIC, and Hysteria2 revoke sessions whose UID is absent from the committed list; failed or uncommitted applies never touch live connections, and re-adding a UID admits sessions on the next commit without restarting the runtime. AnyTLS and TUIC detach admitted stream and association wrappers under the service lock and close them outside it. Hysteria2 updates its committed UID set, closes traced streams of absent UIDs outside the service lock, and rejects subsequent traffic callbacks and new stream openings for absent UIDs.
_Avoid_: session kill on poll, rollback close, per-credential ban

**Per-UID credential rotation**:
A credential change under an existing UID keeps established sessions alive across ordinary Xray managed forwarding (`tag|UID`) and all three specialized runtimes while pending specialized traffic continues metering by UID. AnyTLS and TUIC also key online reporting, effective rate-limit slots, and local device quotas by UID so every credential of one UID shares one quota and updates limits in place (AnyTLS `UUID` and `Passwd` act as aliases). Hysteria2 keeps established sessions admitted by committed UID, meters post-rotation bytes by UID, and applies the UID's current rate limiter, while local non-Redis online-IP tracking and local device limits remain keyed per credential.
_Avoid_: per-credential traffic counters, limiter per authentication key in AnyTLS/TUIC, reconnect on rotate

**UID-keyed specialized traffic accounting**:
AnyTLS, TUIC, and Hysteria2 store pending traffic counters and failed-report restoration snapshots keyed by panel UID (`map[int]*userTraffic`), while credentials remain authentication keys. Multiple credentials for the same UID (single-row `UUID`/`Passwd` aliases or pre-rotation sessions) accumulate into one UID counter and produce at most one report entry per UID per cycle. Failed reports restore sampled counts by UID without overwriting in-flight bytes, even when a same-UID credential rotation commits before restoration. Pending counters for a temporarily absent UID remain in memory and are collected again if the UID returns (even under a new credential), but are not reported while absent and are not flushed on shutdown or crash.
_Avoid_: credential-keyed traffic map, end-to-end at-least-once reporting, shutdown flush guarantee

**Duplicate UID rejection**:
A panel user list that maps two rows to the same UID is rejected as a whole at every user-list input boundary: controller startup and snapshot apply, and the AnyTLS, TUIC, and Hysteria2 startup and user snapshot paths share one row-level UID check. A rejected list changes nothing: no applied list update, no commit or ETag advance, no revocation, and no limit, quota, or metering change; the previous list stays in force and the next poll retries. A single row may carry several credentials (AnyTLS and Hysteria2 UUID/Passwd aliases, TUIC UUID+Password pair); only two rows sharing a UID are rejected, including two identical rows, and UID 0 follows the same rule.
_Avoid_: first-row-wins dedupe, credential dedupe, partial apply

**HTTP panel device-count admission**:
The ordinary Xray limiter's conservative cross-node quota when a NewV2board/Xboard alive snapshot contains device counts. A successful HTTP online report creates a detached receipt `R`; only a following valid full snapshot on the same cycle may pair it with panel count `C`. The estimated occupancy is `C + |P|`, where `P` contains distinct locally admitted IPs not covered by that pair. The same source IP occupies one slot across credential aliases for a UID, while each distinct IP consumes one slot of that UID's remaining headroom; aliases for the same UID share that headroom. Tracked local IPs remain allowed. Real local observations are distinct from panel-only IP-list seeds.

A valid typed empty snapshot replaces only the panel portion. Report or fetch failure, a nil snapshot, or an unpaired count snapshot preserves `C` and `P`, including after the local online TTL removes an entry. An explicit IP-list entry switches that UID back to list mode. Fresh WebSocket state and Redis admission retain precedence, and the feature does not extend to AnyTLS, TUIC, or Hysteria2. The count provides delayed, conservative admission, not atomic distributed admission.
_Avoid_: local device count, panel count fallback, distributed reservation

**Global device cache**:
The optional Redis-backed user/IP admission capability. Managed runtimes derive a shared hashed panel namespace independently of local inbound/user tags. Cache mode may reuse a recently confirmed local holder; strict mode executes atomic Redis admission for every new logical connection. Neither mode makes panel `sync.devices` or alive-list snapshots a lease-renewal source. With Redis disabled, local admission, legacy panel-snapshot updates, and paired HTTP count admission follow the behaviors described here.

**Global IP lease**:
A normalized source IP held by successfully admitted logical connections for one panel namespace and UID. IPv4-mapped IPv6 is IPv4; IPv6 uses a configurable prefix (default /64, explicit zero uses the full address). Idle open connections renew every third of the configured expiry. The last local close stops renewal without deleting another instance's hold; disconnected or crashed holders expire. In-process connection counts control renewal only, not distributed deletion.

**Global quota policy**:
The minimum positive device limit among unexpired runtime registrations for the same panel/user. Zero does not override another positive limit. Lowering the quota preserves already reserved IPs; raising it can wait for lower registrations to update or expire. New different IPs must fit the effective quota.

**Suspended global guarantee**:
Redis failure, lost renewal or failed quota reacquisition weakens global enforcement. Fail-open keeps local protection and permits locally admissible connections; fail-closed refuses every unverified new connection, including a known IP. Already established connections remain open in both modes. An expired live holder must reacquire atomically; readiness remains degraded while any live holder lacks a reservation. Strict mode guarantees the shared quota only while Redis state and all participating holders remain valid, not throughout partitions, data loss or mixed deployments.

**Release identity**:
The immutable mapping from a release tag and full source commit to build time, dirty state, release binary or archive digest, SBOM, signature, and provenance.
_Avoid_: hardcoded version, artifact filename, latest build
