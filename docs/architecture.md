# Netaro architecture

**English** · [Русский](architecture.ru.md)

## Package boundaries

`cmd/netaro/main.go` passes arguments and a signal context to `internal/app`. Each command selects a role and its state directory.

- `internal/app` parses backup, recovery and update channel commands. The CLI prints the report and one-time password from the recovery result.
- `internal/master` handles HTTPS, the console, administrative operations and gateway synchronization.
- `internal/agent` applies snapshots, manages network engines, meters traffic and checks gateway health.
- `internal/domain` defines resources, protocols and rule validation. `internal/syncwire` defines messages between roles.
- `internal/settings` defines console preferences and update channel rules. Both the CLI and the console call `nodestore.WritePreferences`. The revision check, settings write and audit entry share a transaction.
- `internal/nodestore` owns the SQLite schema, queries, node identity and archives. The master coordinates transactions for compound commands. Some queries return SQLite rows for streaming reads in the master. The agent consumes typed records and has no dependency on `database/sql`.
- `internal/recovery` coordinates backup sets. It checks gateways through a `Gateway` interface wired to the agent in `internal/app`.
- `internal/privatefile` creates owner-only files without overwriting existing entries and bounds reads. `internal/boundedjson` decodes one size-limited JSON document from an external provider. Strict messages use `domain.DecodeMessage`.
- `internal/buildinfo` identifies the version for the CLI, monitoring and archives. Monitoring and archives fall back to the VCS revision for development builds when available.

Within `internal/master`, `admin_http.go` handles requests and sends changes to `Master.Change`. The code in `admin.go` validates and applies changes. Gateway views are read in `views.go` and panel form rules live in `admin_panel.go`.

Production master and agent packages never import one another. End-to-end tests use both.

The agent reads the environment and `engine-pins` and passes the values to `domain.Protocol.ResolveImage`. The tests in `internal/architecture` run with `make test` and flag direct SQL calls in the role and recovery packages.

## Two roles

The master serves the console and API, checks permissions and stores desired state. The bot and Mini App share the owner's profile list and application status. The master runs as an unprivileged user without access to Docker, host network configuration or the agent's secrets. Even on one VPS, the roles use different accounts.

One agent manages one gateway. Three components share the work in `internal/agent`.

- **Gateway** reconciles snapshots with actual state, reserves host resources, coordinates startup, stores counters and reports results.
- **Engine** manages inbound instances, configures processes, maintains profiles, exports configurations and reports activity.
- **Router** owns shared routes, exits, DNS, filtering and limits. It ties each flow to a profile and applies its routing decision.

~~~mermaid
flowchart TD
    UI[Console and API] --> Master[Master]
    Master -->|Gateway snapshot| Gateway[Agent]
    Gateway -->|Status, capabilities, usage| Master
    Gateway --> Engine[Instance management]
    Gateway --> Router[Gateway network policy]
    Engine --> Tunnel[Tunnel inbounds]
    Engine --> Proxy[Proxy inbounds]
    Tunnel -->|Interface and address| Router
    Proxy -->|Flow to profile mapping| Router
    Router --> Exits[Gateway exits]
~~~

`model.go` groups typed parameters in a common JSON resource. `catalog.go` defines protocol family, transport, export formats, inbound or exit type and image setting. After snapshot validation, `adapter.go` selects only the engine settings and active credentials it needs. Adapters look up protocol properties by inbound type without rebuilding the entire resource.

The catalog supplies gateway capabilities, export validation and console options. Each format has an API ID, label, extension and MIME type. Reordering or translating labels preserves `file`, `qr` and `uri`. Clients sort by ID. Quota changes leave certificate configuration intact.

`reconcile.go` orders the work. `gateway.go` dispatches to WG/AWG, Xray or OpenVPN/IKEv2 adapters. Two callbacks expose Xray statistics and WG status to Router without giving it control of the server lifecycle.

Only the local agent performs privileged operations. It validates typed settings against adapter rules. The master cannot send shell commands, arbitrary images, mount paths or privilege sets. Engine containers have no Docker socket.

## Resources and scope

`master.sqlite` stores users, devices, gateways, instances, profiles, policies and exits. Stable IDs are independent of keys, addresses and names. Foreign keys and uniqueness constraints enforce shared relationships. Typed Go code validates engine-specific settings on save and application.

- A **user** has an access state, expiration and global monthly quota.
- A **device** belongs to a user. It can be disabled or expire earlier. Parent restrictions apply to its children.
- A **gateway** owns instances, exits, address pools, DNS and routing rule sets. A local quota belongs to a user and gateway pair.
- An **instance** specifies the protocol, version, engine, listen addresses, ports and desired state on one gateway.
- A **profile** links a device to an instance and selects a rule set on that gateway. Only one profile can be active per pair. Reissue changes the credential generation while retaining ID and usage. Engine session IDs map to an instance, profile and credential generation. One generation may have several sessions.
- An **exit** can serve several instances on its gateway. Removing a referenced exit requires replacing the rules in the same revision.

For example, one device can use a German gateway's WARP exit and a Finnish gateway's direct exit. A policy cannot reference an exit on another gateway.

`gateway.sqlite` holds the last accepted snapshot, working configurations, application results, startup blocks, restrictions, resource bindings, protected credentials, counters and one-off action results. The agent generates keys locally. The master stores IDs and generations. Repeated export requires the encrypted material on the gateway or explicit reissue. Status, logs and diagnostics exclude secrets.

## Synchronization

The agent checks that serializing the snapshot again with `pack` produces the same body. This keeps Go decoding consistent with SQLite field selection. On read it checks the checksum, the received revision against the body and that the applied revision lies between zero and the received revision.

A gateway enrolls using an expiring single-use invitation and generates its own key pair. Subsequent exchanges use mutual TLS. Each node receives only its own snapshot. An incompatible contract version prevents application.

**Capabilities.** Every 30 seconds the agent refreshes its assessment of 13 inbound and exit variants. Reports include local Linux image and platform checks, network tools, TUN and kernel modules. The master rejects an explicitly unavailable variant when it has fresh data. With stale data it can store the desired state and let the agent determine the result. A build check cannot establish client compatibility.

### Snapshots and acknowledgments

A revision identifies a complete gateway snapshot. A resource generation changes with its target configuration or an explicit request to retry application. Only reissue changes a profile's credential generation. Restarts and reconciliation preserve keys.

1. The master checks the expected revision and commits a change and the affected gateway revision increments in one transaction. Repeating creation with the same ID and data returns the existing resource. Conflicting data is rejected.
2. On connection and revision changes the agent obtains a full snapshot. It validates completeness, integrity, gateway ownership and management generation. It rejects incomplete, corrupt or stale snapshots as a whole. A failed download never means an empty resource list. The master may coalesce changes but publishes blocks and revocations immediately.
3. The agent records targets and restrictions, enforces denials first and reconciles the remaining resources. A failed shared exit blocks only dependent traffic. Unchanged healthy instances continue operating.
4. The agent reports received and last fully applied revisions plus instance, profile, policy and exit results. Each result includes ID, target and applied generations, outcome and error reason. Full application requires confirmation of every target and deletion. Later failures appear in current resource status.
5. The master accepts results only for the matching gateway, management generation and target. Late results cannot reverse newer decisions. Multi-profile revocation shows confirmations per gateway.

**Storage format.** The master and agent encode ordinary profiles with five fixed-width 16-byte UUIDs (profile, instance, policy, device and owner), variable-length integers and length-prefixed strings. Other configurations, including profiles with extra fields, use CBOR. SQLite stores search and filter fields in separate columns. The CBOR schema fixes the field order for status and host metric arrays. The agent preserves the exact snapshot bytes for checksum verification. Route section keys occupy 32 bytes.

Each firewall template has a permanent UUIDv7 and a separate unique name. Renaming a template preserves its ID. Both databases store UUIDv7 identifiers and foreign keys as 16-byte SQLite BLOBs. Entity IDs must be canonical UUIDv7s. Names are display labels. Operational values such as certificate roles, secret paths, version tags and generation-qualified counters are separate from entity IDs. This schema requires a fresh installation. Backups from the previous schema are incompatible.

The primary key of `traffic` groups rows by gateway, half-hour checkpoint flag, minute and resource. Cleanup can remove minute samples while retaining checkpoints. The signed SQLite `INTEGER` columns preserve all 64 bits of RX and TX. The application converts them back to `uint64` before doing arithmetic. Summing those columns directly in SQL can give incorrect results.

**One exchange.** In one SQLite transaction the master verifies registration, accepts the report, selects a job, records usage and determines denials. Jobs require an accepted report for the current snapshot. If the snapshot needs resending, the job stays queued. An accounting error rolls usage changes back to a savepoint and signals failure to the agent. The response follows commit.

**Freshness.** Report and receipt time are stored atomically. Incorrect resources or generations invalidate prior status. A revocation needs an error-free `stopped` result with the current revision and applied generation.

**Deletion.** The accepted full snapshot defines desired state. The agent removes owned resources absent from it. The master keeps deletion markers. The agent retains prior configurations in `local` until release is confirmed. After reconciliation it reports the revision and all IDs it could not delete. The master confirms deletion when a report at or beyond the deletion revision omits the ID from that failure list. This covers resources created and deleted between connections. Deleted IDs are never reused.

**Example.** Revision 42 applied fully. Revision 43 revokes a WireGuard profile and moves another server to a busy port. The agent reports a confirmed revocation and a port error. Received revision advances to 43 while fully applied revision stays at 42. The revoked profile remains closed after an offline reboot.

**One-off actions.** The master checks the current report when selecting a job. Jobs include restarts, local backups, diagnostics, journal export, probes, usage reconciliation, WARP key import, firewall changes, staged updates, AWG installation and shutdown settings. The agent checks the target generation, records the action ID before execution and returns only a persisted result. If recording the outcome fails, a duplicate request returns the saved `unknown` result without repeating the action. An administrator decides whether to retry. Retrying application changes the snapshot resource generation. Restarting a running process does not.

**Master unavailable.** The agent retains each working configuration subject to stored blocks, deadlines and quotas. Global quotas have a separate freshness deadline. The console shows last contact. Exchanges without a trustworthy report clear previous statuses. Telegram notifications group states by owner in a single gateway pass. Remote revocation stays pending until confirmed. Before excluding a node, request shutdown and wait for confirmation or explicitly acknowledge that remote shutdown cannot be verified.

## Access and revocation

For a batch of restrictions the master recalculates dependent profiles from the final batch state. Before delivering a prepared file it rechecks the state and generations of dependencies including server and policy.

Revocation immediately prevents downloads. The master checks permissions, profile generation, expiration and link scope before requesting an export and again before sending the response. The agent exports only applied generations. Single-use links are consumed atomically. Responses containing secrets cannot be cached.

The agent commits the snapshot and mandatory blocks together, including disabled users and devices, removed profiles and previous key generations. Affected traffic stays closed until stricter policy can be verified. Local expiration and quota enforcement are independent of master revisions.

The agent blocks traffic, stops active access and prevents re-entry. Engines unable to terminate a single flow require a verified network block. Confirmation follows verification. After a crash the agent restores restrictions before opening inbounds. Reissue closes the old generation before enabling the new one. Uncertain closure keeps the profile blocked. Late events for prior sessions cannot change the new generation's status.

The master tracks explicit revocation separately from temporary user and device blocks. Once the agent confirms that the current profile generation has stopped and cleanup succeeded, the master releases both IP addresses and the device/server pair. The profile remains in history without assigned addresses and leaves the agent snapshot at the next revision. Temporary blocks preserve both addresses. The `disable-profile` and `enable-profile` actions control an independent profile pause. Resuming checks the owner and device. A temporary profile, device or user block sets `Suspended` on disabled profiles. The agent removes access and closes sessions while preserving credentials for the same key generation. For OpenVPN and IKEv2 it removes the client from the server configuration without revoking its certificate. The master accepts `delete` for profiles only after confirmed revocation.

The [feature registry](../internal/syncwire/features.go) defines the extension IDs and the settings each extension covers. The agent advertises these IDs in the `Netaro-Features` header. The master returns their intersection and saves it for the current gateway epoch. With no header, the master recognizes only remote activation and only when the current report includes a valid candidate digest. An explicit header always takes precedence, even when empty. Engine and kernel module availability are checked separately.

The master compares each resource’s old and new settings and records requirements in `resource_features` in the same transaction. Suspended profiles require `profile-suspension-v1`. The master checks all affected gateways when saving and rechecks the published revision against the live connection on sync. When support is missing, accounting continues, but the master withholds the snapshot and jobs and does not accept a report as confirmation of that revision. Remote updates require `remote-update-v1` at both queue and dispatch time.

Rolling back a configuration preserves denials. Lifting a block requires a newer explicit grant with verified dependencies or a policy condition such as a new quota period. Revoked keys never reactivate. Untrustworthy local state keeps access closed until recovery.

## Gateway networking

A persistent gateway network namespace outlives individual servers. Engines manage their own interfaces or listeners. Router controls shared routes and filtering tables. An engine adapter configures WG/AWG exit peers. Engines requiring private routes can use an isolated namespace linked by veth. The adapter selects this exceptional mode, which requires separate testing.

**Host resources.** Gateway alone reserves addresses, ports, subnets, interface names, namespaces, marks and routing table IDs by owner ID. The agent holds `agent.lock` in its state directory for its lifetime. Changes are serialized across TCP, UDP, both address families, wildcard binds, console, ACME and containers. Actual binds are checked before opening an inbound. Existing owners retain contested resources. After a crash the agent reconciles records against the host and releases only verified reservations of its own.

**Inbounds and exits.** Engine and Router use allocated resources. Shared WG/AWG code creates interfaces, applies parameters and reads state. Engine invokes server mode and Router invokes client mode. Each has independent IDs, configuration and lifecycle. Restarting an inbound preserves the corresponding exit while it remains configured.

Before binding an exit the agent checks IPv4 rules and all routes in the selected table, considering mark masks, priority, table, interface and protocol 246. Conflicts prevent writes. A failed rule insertion triggers cleanup only of the route added by that operation.

**Identity.** Router maps tunnel interfaces and inner addresses to authenticated peers or leases. Proxy engines associate a flow with a profile ID and credential generation before choosing an exit. Profile determines policy and accounting, generation determines access validity. Where supported, session IDs allow targeted disconnection. Otherwise all flows from the prior generation must be blocked. Unattributed flows are closed.

**Routing.** Denials, expiration, quotas and isolation from management, other clients and internal networks take precedence. One profile rule set applies. Domain rules precede ordered address rules, then the explicit default. An unknown domain falls through to addresses unless a known domain is mandatory.

New flows require an allowed exit supporting their IP family and transport. Failover is confined to the assigned group. Without an available permitted path the flow is blocked. Direct routing requires explicit permission. Policy covers DNS and proxy outbound connections. Stricter rules terminate existing disallowed flows.

### Rule order and replies

Before resolving domains, the agent polls each enabled grouped WG/AWG exit once per cycle. It evaluates handshake age when the result arrives. Availability checks and rule generation use the same order. Service and private network blocks precede user rules. Domain addresses come first, followed by declared prefixes and the default action. `RequireDomain` inserts a denial after domains. Already covered addresses are excluded, including complete coverage by multiple prefixes.

Replies are checked by source and profile before temporary authorization. Tunnels use interface and client address, proxies use a connection mark. Allowing a reply preserves the routing mark and expiration checks, so new denials affect established flows.

### Applying changes and periodic reconciliation

The agent records pending changes in SQLite. Before replacing bindings it temporarily blocks traffic, takes final readings and removes old profiles before instances. Only the accepted snapshot supplies engine clients. Leftovers serve only to enforce blocks. Reusing an address on one inbound waits for cleanup. Neither profile participates in access rules or measurement until then. Failed profile cleanup retains the parent inbound record. If the temporary table fails, the agent tries to stop affected inbounds.

The agent prepares exits and marks failures before compiling routes. Groups select the first available member subject to balancing. Handshake checks affect exit status. Losing all allowed paths marks the policy and dependent profiles as failed. After tunnel checks the entire DNS refresh has one second and at most 16 concurrent queries. The agent installs policy, starts inbounds and checks profiles. One nftables transaction installs main rules and lifts the temporary block. Failure preserves the previous fully applied revision.

The agent separates traffic accounting from host reconciliation. Applying rules records the counter sources. Each tick validates the target revision and polls counters for enabled profiles. Traffic updates usage and the report without moving the next audit deadline. A configuration change, a quota transition or an unreliable sample triggers full reconciliation on the same tick.

On Linux the agent reads named counters via Netlink between audits. It falls back to `nft` if the ruleset generation changes or the read fails. When usage changes, the transaction covers changed profiles and all profiles with quotas or expiry dates to account for shared limits. The agent reads baselines in one query and writes up to 64 profiles per SQL statement in the same transaction. WG/AWG audits reuse a peer’s public key while the key generation and encrypted database record both match.

In steady state the next audit is due in eight seconds, or within five seconds for metered profiles with quotas. DNS and access expiry times and exit probes can bring it forward. During trial switches or clock uncertainty the agent reconciles on every tick.

During reconciliation the agent checks dependencies and chain presence and refreshes changed or temporary access sets. The agent normally reinstalls rules every 30 seconds. For large sets without rule timers, it can reuse the table for up to five minutes while the kernel confirms the expected nftables generation. The agent tracks its own atomic updates to DNS entries, access permissions and queue dispatch.

- WG/AWG check peer addresses and interface state. WireGuard writes keys and ports only on creation or drift. Exits compare public key, endpoint, allowed networks and keepalive before writing peer settings.
- Proxy deletions require a successful client list update or stopped instance. Failures retain the record and return its ID in `FailedDeletes`. Xray removes the prior generation's user, rule and outbound by tag on deletion or reissue. After successful measurement it checks the process and reuses the saved client list until change, restart or five minutes elapse.
- OpenVPN and IKEv2 check process and interface and reapply on configuration change, process replacement or after five minutes.

## Instance lifecycle

Before tunnel creation the agent checks subnet overlaps with host routes, including individual addresses, excluding the default route and the verified owned interface. After AWG starts and during reconciliation it reads the port, corrects drift and verifies the result. Confirmed shutdown removes the old port from rollback.

Forced and ordinary starts share a block and timer. During backoff a forced restart returns `failed` before removing the running instance. Idle periods without clients interrupt the stability timer but preserve attempt counts.

Successful port rollback preserves the working generation and reports a target error. The next cycle and unrelated changes leave the working instance available. Exit restarts follow the engine timer. Empty IKEv2 and proxy instances stop before timer and block checks.

Desired state is running or stopped. Absence from a full snapshot requests deletion. Reports use `running`, `stopped` and `error`. Clients see pending until generation confirmation and stale status when disconnected. Empty IKEv2 and Xray inbounds stop without process checks or consuming retries. Deletion requires actual resource release. A missing AWG or IKEv2 interface alone cannot confirm container removal.

1. At boot block client traffic while retaining management access. Restore restrictions and check the snapshot, secrets and remaining allowances. A lost local database suspends automatic key issuance and access until recovery.
2. Reserve resources, prepare IPv4 and IPv6 policy and start the instance. Check readiness and paths before opening verified inbounds. Dynamic clients wait for address binding.
3. On stop, block traffic, terminate sessions, record usage and release owned resources. Gateway confirms release.
4. Retry transient inbound or exit failures after 5, 15 and 60 seconds. Reset attempts after five stable minutes. Port conflicts, invalid settings and memory exhaustion stop retries immediately.
5. After a failed change, restore the last verified configuration of the same build only if it preserves new restrictions. Otherwise keep access closed.

**Retry limits.** Exhaustion, permanent failure or rollback persists a startup block by instance ID and target generation. Attempts and blocks survive agent restarts. Reconciliation checks restrictions and health but skips blocked starts. Unrelated revisions, a neighbor's changes, restarting an old process, freeing a port or recovering a dependency cannot lift the block. The console displays the reason, last attempt and retry action.

A working rollback configuration has its own 5, 15 and 60 second retry budget. After restart the remaining delay cannot exceed the original interval and stability timing starts over. Change the instance target or explicitly retry application to retry a blocked target. Stops, revocations and deletes still run.

## Accounting and quotas

The agent queues changed cumulative totals even without global limits. The master displays confirmed monthly totals across gateways. Only active global quotas require temporary master authorization. Until gateway deletion confirmation, the master continues sending applicable denials for the removed profile's owner.

Usage combines received and sent bytes per UTC calendar month. Tunnels measure inner IP packets, proxies measure user flow data. The console shows per-profile totals and measurement method. Each profile direction has one primary source. Diagnostic exit counters never count twice.

The agent commits the delta and last reading together. Restarting the source changes its generation. Missing initial readings block limited profiles without setting a baseline. The first valid reading counts in full. Later gaps appear in statistics. Uncertain remaining allowances require reconciliation.

If an Xray client or one direction is missing, the agent skips the pair and keeps the previous RX/TX baseline. It compares container `StartedAt` before and after the read and discards samples spanning a restart. SQLite stores the run ID with readings. Both new values count fully after a run change even if larger than previous values. Late reports belong to their original month. Credential rotation preserves existing session usage and profile counters.

**Time.** UTC defines expiration and months. Monotonic time drives polling, retries and temporary authorization inside the process. Reboot requires time checks and fresh grants. The agent requires master confirmation if UTC moves backwards, differs from monotonic elapsed time by more than five seconds or advances by more than one minute between observations. The last saved timestamp is the restart baseline. SQLite retains disputed time status until a consistent response. Deltas remain in the last confirmed period and profiles with limits or expiration stay blocked. Clock rollback cannot revive expired access or reset known usage.

**Local quota.** All profiles for one user on one gateway share a limit. The agent periodically reads counters, persists totals and blocks access at the threshold. Usage may overshoot between samples. The console displays the interval and last trustworthy reading. Blocks survive restart and loss of master contact.

**Lost state.** With an unreadable database and intact identity, the agent tries to clear the nftables permission sets `direct`, `direct6` and `active_proxies`. Before replacing a snapshot it restores missing `local` entries from the prior target with known applied generations. A damaged target also triggers blocks based on saved local resources. This requires network privileges. Lost identity prevents identifying the table owner.

**Local grants.** For profiles with a quota, [a grant lasts at most 10 seconds after measurement](../internal/agent/quota.go). Initial grants and renewals require valid readings. An earlier profile expiration or global grant deadline shortens this interval. With only a profile expiration, the grant lasts until that time. Before each nftables update the agent deducts time spent measuring, reconciling interfaces and checking chains, excluding expired entries from all three sets. A new tunnel creates counters on one pass and reads them on the next. Accounting failure or agent shutdown lets the kernel stop limited traffic at expiry until reconciliation. This covers both directions and established flows. Client sockets may remain open. Profiles without quotas or expiration keep access.

When a revision precedes its usage report, original deadlines remain until snapshot acceptance. Committing the snapshot invalidates grants for changed owners. Explicit master denials and accounting errors take effect immediately. Snapshot receipt alone never renews grants. Confirmed current-month totals refresh them. An empty response without grants or denials preserves existing deadlines.

**Global quota.** The agent sends cumulative totals with increasing sequence numbers per user, gateway and month. It saves sequence and confirmed total per owner and month and retries outstanding usage after the last profile is deleted. The master checks ownership including deleted resources. A previous month's accepted report cannot grant current access.

The master stores the last reading separately from total usage. New sequences add positive deltas. A decrease preserves accumulated usage and requires reconciliation. Confirming a new baseline prevents repeated blocks at the same reading. Profile deletion queues current totals even without a global limit. Rejected snapshots leave grants unchanged, but explicit denials and accounting errors still apply to the saved target. Only changed owners lose grants on snapshot commit. At the limit the master repeats the denial on every exchange even without a new report. The agent revokes access immediately. Local limits remain independent. The first exhausted limit closes access in its scope.

After a nonempty report the agent [schedules another in 15 seconds](../internal/agent/global.go). Master authorization expires 60 seconds after the request was sent. Each new month requires confirmation. The earliest applicable deadline wins, including local measurement freshness. Intervals bound offline time but cannot bound excess bytes. The console warns when enabling quotas.

## Backups and recovery

The `netaro/3` archive records build and format versions separately. The issued generation registry and encrypted secrets are cross-checked in both directions. Certificate integrity checks include parsing and public key matching. Expiration is checked separately during recovery and before engine use. An expired certificate appears in diagnostics without blocking unrelated instances.

Each independent backup contains cluster ID, snapshot time, schema and release versions, revisions and checksums. Store the decryption key separately.

- **Master backups** contain users, devices, gateway configuration, profiles, policies and quotas. Gateways can be offline.
- **Gateway backups** contain node ID, encrypted secrets, last accepted snapshot, working settings, restrictions, resource results, startup blocks and counters. Local backup works offline. A remote request needs that gateway connected.
- **Completeness** requires readable master and enabled gateway backups from the same cluster and management generation. The agent verifies key generations, decrypts records and checks required keys and certificates for applied resources. Registered generations cannot be regenerated. Missing or damaged copies identify affected nodes and causes.
- **Configuration health** is separate. Compare each node's snapshot time, master target, received and fully applied revisions, differences and resource errors. Revision mismatch or startup failure alone does not make the set incomplete.

An offline node cannot prevent other backups. Restoring only the master recovers administrative data. A mismatch in received revision or snapshot content isolates the entire affected gateway. Snapshots never merge automatically. With matching snapshots the agent continues above the larger saved report sequence per owner and month. The master's saved total serves as the acknowledged amount, allowing retransmission after restoring an older master. A decrease requires normal reconciliation without lowering the maximum. Activation requires a consistent set. Other gateways recover independently.

Verify the set and prevent old nodes from running concurrently. Recovery binds matching gateways to the new master certificate, increments the management epoch and writes a `pending` file containing `ID/REVISION`. Use `netaro confirm` on the restored gateway directory after review. No new invitation is needed for a matching gateway. Changes after snapshot time, including revocations and usage, may be lost. Review permissions and allowances and reissue credentials as needed. With matching snapshots, each healthy inbound opens after dependency checks and explicit administrator confirmation. An unrelated instance failure does not block it.
