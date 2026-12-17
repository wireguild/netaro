# Panel API

The embedded panel uses signed browser requests. Start with the [frontend development guide](../frontend/README.md) to run the panel against a local Go service. The [browser client](../frontend/src/api.ts) handles request headers and response metadata. The [cluster integration test](../internal/panel/cluster_internal_test.go) shows a complete session.

## Choose a request path

The master translates the HTTP endpoint to a command identifier and, when needed, a target ID before writing a node action to the queue. The node resolves the command to its current panel handler and uses the request's method, payload and preconditions. Live reads and transient requests outside the durable queue use endpoint paths. [Command catalog](../internal/web/node_commands.go)

Use the panel’s configured path prefix before the API path. At the default root, the following paths select different resources.

- `GET /api/v1/cluster/nodes` lists gateways on the master.
- `GET /api/v1/views/clients` reads the local panel’s client view.
- `GET /nodes/{id}/api/v1/views/clients` reads the selected gateway’s client view through the master.

Keep session requests on the master when switching gateways. A response with `X-Netaro-Stale: 1` contains cached data. A successful HTTP status alone does not establish that the node is online.

## Panel HTTPS

Use **Cluster settings → HTTPS** on a master or **Gateway settings → HTTPS** on a standalone panel. Both use the following paths under the panel prefix, without a gateway ID.

- `GET` and `PUT /api/v1/system/tls/configuration` read certificate status and update the configuration.
- `GET`, `PUT` and `DELETE /api/v1/system/tls/web` manage HTTP validation.
- `POST /api/v1/system/tls/renewals` requests issuance. Follow the returned `Location` to check progress. Use `GET` on the renewal endpoint with the original operation scope and idempotency key to recover a missing receipt.

On a master, `GET /api/v1/operations` lists panel operations. Existing gateway-prefixed requests and their receipts continue to use the gateway journal.

## Load a view

Request `GET /api/v1/views/{view}` with one of `clients`, `exits`, `routing`, `server`, `system` or `events`. Only the client view accepts `q`, `status`, `sort`, `soon`, `limit` and `cursor`. Send each parameter once. Start a new page sequence when you change the filters or sort order.

Keep the response body and its `ETag` together. Send `If-None-Match` to validate the cached representation. On HTTP 304, reuse that body. A view revision serves a different purpose. A matching `since` value lets the server send a smaller update for an existing snapshot.

For server-sent events, append `/stream` to the view path. If the stream closes, read the view again to recover current state. See [view selection and streaming](../internal/web/views.go).

## Keep the network map in sync

1. Fetch `GET /api/v1/map` and retain the returned `topologyRevision`.
2. Open `GET /api/v1/map/stream?since={topologyRevision}`. Expect a `sync` event followed by `update` events.
3. Apply each topology patch only to its stated base revision. Apply statistics deltas only to the matching cursor. If the base is missing, fetch a new snapshot.
4. When reconnecting, send the last event ID in `Last-Event-ID`. For polling, use `GET /api/v1/map/updates?since={topologyRevision}`.

The topology revision identifies the map structure. The event cursor tracks measurements that can change while the structure stays the same. See the [router observation format](../internal/networkmap/observation.go) and [map feed](../internal/web/map.go).

## Submit a change

Send JSON bodies with `Content-Type: application/json`. For a conditional edit, pass the resource’s current `ETag` in `If-Match`. If the server returns HTTP 412, reload the resource and review the edit against the new version.

The panel and master share [operation states and ID formats](../internal/opstate/state.go).

For operations that accept `Idempotency-Key`, retain the key across retries of the same request. Generate a new key for a distinct action. HTTP 202 means the server accepted the operation. Follow the returned `Location` to check its outcome. Keep the node prefix in that URL when polling through the master.

## Signed request capacity

Each service instance holds up to 65,536 browser proofs in its replay cache. All browsers using that instance share the limit. Each entry remains in the cache until its nonce expires, up to 60 seconds.

If the replay cache has no room for a valid new proof, the server returns HTTP 503 with problem code `auth.proof_cache_full` and `Retry-After` in seconds before calling the protected handler. Keep the current session and wait at least the indicated interval before sending a fresh proof. The delay estimates when capacity may become available. On overload, the server leaves the sign-in challenge and authentication failure count untouched. Invalid or repeated proofs receive the endpoint's usual authentication response.

An authenticated `GET /api/v1/session?scope=proof-cache` returns `authenticated: true` and a `proofCache` object. The metrics request itself requires a proof and counts toward the limit.

- `active` counts unexpired entries and `capacity` gives the maximum for this service instance.
- `peak` is the high-water mark since startup.
- `accepted`, `replayed`, `saturated` and `expired` count successful reservations, rejected duplicates, rejected fresh proofs due to capacity, and removed expired entries. They reset when the service restarts.

When the cache is full the metrics request also receives HTTP 503. Check the structured warning `browser proof cache full` for `capacity`, `saturated_total` and `retry_after_seconds`. Warnings are limited to one per minute per instance. No identifiers are included.

## Authentication challenges

On HTTP 401, check `WWW-Authenticate` to identify the required credentials.

- `Netaro-Session realm="Netaro"` requires a panel session.
- `Bearer` on `GET /api/v1/monitoring/nodes` requires `Authorization: Bearer <monitoring-token>`. Issue or revoke tokens under **Cluster settings → API and integrations**.
- `Netaro-Telegram realm="Netaro"` requires signed launch data in `X-Telegram-Init-Data` for the Mini App snapshot and stream, both directly and through the master.

## Cluster protection rollout

Send a signed POST to `/api/v1/system/security/templates/rollout` with the template
`name`, collection `revision` and an ordered `targets` array. Each entry contains
the assigned gateway's panel `base` and the protection `revision` shown in preview.
The controller loads the saved policy and retains each gateway's local access,
profiles and IP restrictions. Only one rollout can run at a time.

GET on the same path returns the current or most recent run. Its zero-based
`index` identifies the gateway in `gateways`. Closing the browser leaves the
controller running. Confirm each trial from another session within 120 seconds.
The controller verifies the committed policy before moving on. POST
`{"stop":"<run id>"}` to skip remaining gateways. A pending trial expires on the
gateway. Confirmed changes remain in place. The controller saves the active step in SQLite before
dispatch and after receiving a trial. Restarting resumes verification against
the gateway's original deadline. A confirmed step is skipped on recovery.
If a preview reply is lost, the controller reads the gateway's protection
state. It verifies the per-step receipt, policy and revision before resuming
a trial or accepting a change already confirmed from another session.
A missing receipt (including on older gateways) or conflicting state stops
the queue. The controller never resends the preview. The last result remains available until a new rollout starts.
