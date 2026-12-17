# Go architecture

Netaro ships a single executable. [Command dispatch](../cmd/netaro/main.go) selects the role and starts the relevant components. [Cluster commands](../cmd/netaro/cluster.go) also coordinate role changes and startup of the VPN manager. The [web UI](../internal/web/ui/assets.go) embeds the frontend build.

## Follow a gateway operation

1. [Web routes](../internal/web/node_resources.go) define resource paths shared by the master and the gateway. The [master](../internal/cluster/schedule.go) schedules an action for a node.
2. The [agent](../internal/cluster/agent.go) delivers the action through its `Execute` callback. The [panel adapter](../internal/panel/cluster.go) translates it into a local request or handles profile revocation directly. This keeps the cluster package independent of the panel implementation.
3. The [node journal](../internal/panel/operations) records local work. The [cluster archive](../internal/cluster/operations.go) tracks delivery and results across gateways. Both use [opstate](../internal/opstate) for operation states and the 24-hour idempotency window.

For Telegram backups, the earlier of the assigned deadline and the local 15-minute limit determines whether work can start. An elapsed start deadline does not cancel an in-progress upload. The [panel worker](../internal/panel/telegram_backup_operation.go) checks the deadline before starting and again at the journal transition.

See the [panel API](panel-api.md) for request paths and [storage](storage.md) for transaction boundaries.

## Follow a routing change

The [routing engine](../internal/router/engine.go) coordinates reconciliation against an [AWG target](../internal/awg/target.go). It selects which parts of the target each component needs.

- [Source probes](../internal/router/sourceprobe), [source health](../internal/router/sourcehealth) and [WARP](../internal/router/warp) use [nscmd.NetNS](../internal/nscmd/command.go) to identify the network namespace. The host-local flag takes precedence over the process ID. Source health also persists observations through the runtime store.
- [Accounting](../internal/router/accounting) needs the network namespace and interface name. [Traffic shaping](../internal/router/shaping) also needs the demo flag to avoid applying changes. Panel handlers use the same rate validation as the shaping planner. Zero disables a limit.
- [Docker policy](../internal/router/dockerpolicy) reads network information through the Docker socket. The engine allows a missing socket for host installations. Cached network observations are independent of the per-request permission to access Docker networks.
