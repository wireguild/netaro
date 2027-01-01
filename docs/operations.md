# Installing and operating Netaro

**English** · [Русский](operations.ru.md)

The installer loads the selected images and sets their IDs in the agent environment. To add missing engines, run `sudo bash install.sh engines` from the same extracted release. The manual environment settings below apply to deployments without the installer.

The Linux `netaro` executable includes the console and agent. See the [README](../README.md) for systemd installation. For manual startup use empty directories, an unprivileged master account without Docker access and a dedicated Linux gateway with network administration privileges. Install iproute2 and nftables, enable forwarding for the required IP families and allow access to `/proc/net`. WireGuard needs kernel support and `wg`. [Go-based AWG](#choosing-an-amneziawg-engine) also needs Docker, `/dev/net/tun` and a local release image.

Use a clean installation. The agent schema includes application diagnostics and archives use `netaro/3`. Earlier schemas and archives cannot be migrated or read.

Master and agent use ECDSA P-384 certificates with SHA-384 and TLS 1.3. Synchronization requires X25519MLKEM768 or SecP384r1MLKEM1024 on both ends. The console also accepts X25519 and P-384. Directories with previous P-256 certificates will not open. Preserve them and avoid manual key replacement.

OpenVPN requires TLS 1.3, X25519 or secp384r1, and AES-256-GCM or ChaCha20-Poly1305 for data. IKEv2 needs AES-256-GCM, PRF-HMAC-SHA-384 and ECP-384. Shadowsocks clients need the current method and 32-byte keys. Old AES-128-GCM links are incompatible.

Build one binary for both processes.

```bash
make build
export PATH="$PWD/bin:$PATH"
```

Run as the master user.

```bash
netaro init master
netaro master master 127.0.0.1:8443
```

In another terminal as the same user, create an invitation. Transfer it securely to the agent within 10 minutes.

```bash
umask 077
netaro invite master > invitation
```

For a local test on the same host, run the following as the agent account.

```bash
netaro join gateway 127.0.0.1:8443 < invitation
netaro agent gateway 127.0.0.1:8443
```

Only one process can own each gateway directory. On lock failure check for a second service. Leave `agent.lock` in place while the agent runs. The system releases the lock on exit.

Container engines target Linux arm64 and amd64. [release.go](../internal/domain/release.go) and [awg_release.go](../internal/domain/awg_release.go) list permitted OCI index and configuration digests. Environment variables select only pinned images. Check the ID with `docker image inspect NAME --format '{{.Id}} {{.Os}}/{{.Architecture}}'`. Kernel WireGuard is independent of the image list.

For Go-based AWG set `NETARO_AWG_IMAGE` to the verified full sha256 ID before starting the agent. The agent invokes amneziawg-go directly and configures the interface with awg. Each architecture accepts the packaged image and a verified build without the legacy startup script. Rebuilding with `make docker-awg` may change the digest. Verify new builds before updating pins. Keep privileges isolated and the Docker socket out of engine containers.

For this local setup map `netaro.internal` to 127.0.0.1, trust the public `master/master.pem` certificate and use the master's HTTPS port over a local connection. Enter only the initial password shown once by `netaro init`. Test certificates last two years. Keep the environment off the public internet.

Create a WireGuard server with a private interface CIDR, external IPv4 and UDP port. Under Routing, select Direct in the default row or add a rule using an [imported WireGuard exit](#other-inbounds-and-exits). The first save creates the policy automatically. Under Profiles, select Issue profile and enter a profile name. Choose an existing user and device or leave New user selected. You can also add a device to an existing user. New records default to the profile name. Select the server and policy (if several are available). For tunnels, leave Client IPv4 blank to assign the first available address in the server subnet or enter an address manually. After revocation, the master releases IPv4 and IPv6 addresses once the agent confirms that the profile has stopped and cleanup succeeded. Temporarily disabling a profile, user or device preserves the addresses. If profile creation fails, the new user and device are rolled back. Download the .conf after confirmation. The profile menu supports revocation and reissue. The React console reads `GET /console/state`, submits forms to `POST /change` and JSON to `POST /api`, and downloads profiles via `POST /export`. Browser requests to an installed master include the panel prefix. These requests use a signed browser session. External automation uses scoped Bearer keys, which cannot export profiles.

Under Profiles, choose Disable profile to pause access. To resume, ensure the user and device are enabled, then choose Enable profile. Disabling a profile, device or user preserves assigned IP addresses and credentials for every protocol. The same client configuration works again after access resumes. Only Reissue profile changes the profile keys. To permanently revoke access, choose Revoke profile. Once the gateway confirms revocation, the profile moves to Archive. You can only delete profiles from Archive. Wait for all profiles to reach Archive before deleting their server. Deleting the server preserves the archive.

Open **Gateway settings → Compatibility** to compare master and agent versions. This page covers suspension, exit and engine rollback, source protection, IPv6, AmneziaWG, routing, DNS, balancing, limits, client options and remote updates.

Upgrade the master first, then the agents. “Existing setting” means the current configuration continues to work, but the agent has not confirmed support for changing it. Other compatible operations remain available. When an extension is missing the master rejects the entire change with HTTP 409 and identifies the missing extension in the `Netaro-Features` header. Retry after the updated agents sync.

Agents advertising features must include `remote-update-v1`. For agents without a feature header, a valid staged build digest in the report confirms support. When a build is staged and the current revision is applied, select Install build and confirm its digest. If support is unconfirmed or configuration delivery is blocked, update the agent on the gateway.

If an older agent connects to a gateway with suspended profiles, the master withholds that gateway’s entire configuration. Previous access rules may remain in effect. After upgrading the agent, verify that it has applied the current revision.

If an earlier version already revoked an OpenVPN or IKEv2 certificate during a pause, enable and reissue that profile and give the client the new configuration.

## Console settings

- For an installed master open `/<panel.path>/login` with the value from `/opt/netaro/master/panel.path`. On startup the master generates a missing path and replaces a legacy 48-character path with a fresh 10-character path. Enable WebCrypto Ed25519 and IndexedDB. The browser generates a non-exportable private key and signs requests. The server binds the session to its public key. Sign in again on a different device or after clearing site data. On signature failure check client and master clocks. Allowed skew is two minutes. Sessions default to 240 minutes. The sign-in policy allows 5–240 minutes. Restarting the master ends all sessions. To change your password, open Settings → Security (`#/account/access`) from the administrator menu. Save the suggested random password and confirm within five minutes. The previous password expires upon confirmation.
- Use an authenticator supporting TOTP with HMAC-SHA-256, six digits and a 30-second step. Wait for the next code after enabling it. Password changes and toggling TOTP close all sessions.
- Add a passkey in administrator security settings. Registration requires HTTPS, a discoverable WebAuthn credential with EdDSA and on-device user verification. You can register up to 16 passkeys. Passkeys can replace password and TOTP at sign-in. Before making them mandatory, sign in with one on the same domain and port. Mandatory mode disables password login. Restoring a set clears passkeys. The console prevents removal of the last mandatory passkey's domain.
- The HTTPS tab shows the fingerprint of the master certificate. Copy the public certificate `master/master.pem` over a trusted channel. For a separate console domain upload a leaf-first PEM chain and matching unencrypted PEM key. Use ECDSA P-384 and an ECDSA SHA-384 leaf signature. Check browser trust independently. SNI switches immediately. The netaro.internal certificate and gateway connections remain intact. Upload the console certificate again after restoration.
- After sign-in, only changing the password and disabling TOTP require the current password.
- Update the master before agents so it recognizes new report fields. Linux `/proc` supplies CPU, memory and uptime. Container readings may describe the entire VM. Exchange time measures the previous synchronization, not VPN client latency. Resource history supports 15 minutes, 1, 3 or 6 hours, and 1, 7, 30 or 90 days.
- Under API and integrations, issue a key for 1–365 days and save it immediately. Send `Authorization: Bearer <key>` for `GET /api`. Read keys cannot modify resources or export profiles. Operator keys can allow start, stop and restart on one gateway. Verify the numeric Telegram recipient ID before binding it. Binding permits profile download and revocation.
- Restoring an archive creates a new administrator account. Configure TOTP again, issue fresh API keys and recreate verified Telegram bindings. Restoration removes stored bindings.
- For a downloaded backup confirm a separate password of at least 12 characters and at most 1024 UTF-8 bytes. Store it separately and supply it on restore. Without a password Netaro uses `NETARO_BACKUP_KEY_FILE` created by `netaro backup-key`. Mount the key read-only in a container. For combined sets see Telegram backups below.
- Traffic charts show average speeds between minute samples over the last day. Gaps, generation changes and counter resets break the line. Limits are calculated separately. The log shows the latest 500 of 10,000 retained events.

## Management and expiration

`enable-user` and `enable-device` lift the corresponding block. Restoring inherited access preserves addresses and keys. A separate profile pause remains in effect. Direct revocations and old blocks with no recorded cause remain. `assign-policy` takes the profile ID in `Resource.ID` and new policy in `Resource.Policy`.

### Lists and templates

Under routing lists enter one address, domain or CIDR per line. `#` starts a comment. Default routes (/0) are rejected. Sources require a public HTTPS URL without credentials or query parameters and TLS 1.3 on port 443. Downloads from github.com allow redirects to github.com and release-assets.githubusercontent.com. A redirect to a previously visited URL stops the download. URLs are stored in plaintext. Keep secrets out of paths.

The master checks subscriptions at startup and hourly. The default refresh interval is 24 hours. Set it to 0 to disable automatic refresh. Failures preserve the previous version. Publish manually after reviewing entries and choosing policy and exit. Domains without static addresses need DNS. Rules are prepended. Removing a catalog entry leaves published rules in place.

Cluster protection templates deploy network lists to multiple VPN servers. The gateway blocks those sources at selected server ports before UDP redirection. Applying replaces the prior list, so save it for rollback. Transactions are per gateway. Failure stops subsequent requests and retains earlier changes. Check generations under server protection. Use the unblock action to clear restrictions. These filters do not cover SSH or the console.

Routing evaluates domain destinations before prefixes. IP checks use the saved policy and the latest gateway report. For any domain, including names outside the rules, the gateway agent queries the selected policy’s DNS servers or the gateway system resolver if none are configured. The panel shows a route for each IPv4 and IPv6 address. Checks do not change rules or connect to the returned addresses. Dynamic rules require unexpired DNS answers in the report. Keep clocks synchronized.

HTTP 401 responses advertise `Bearer` for GET and POST on `/api`. Elsewhere, the private `NetaroSession` challenge identifies the panel login and signed browser session. It does not enable HTTP Basic or introduce a new Authorization header.

For `POST /api` set `Content-Type: application/json` and send one object of at most 4 MiB. A successful change returns HTTP 204. Creation and batch examples below require a signed administrator session. Operator Bearer keys only allow individual `start`, `stop` or `restart` actions on their assigned gateway. `Batch` is top-level only. Operations inherit the parent gateway and revision. A different gateway, conflicting nonzero revision or unknown field rejects the request.

Specify numeric limits explicitly. `global` requires `Resource.Global`, `limit` requires both `Resource.Quota` and `Resource.Expires`, and `expire-user` and `expire-device` require `Resource.Expires`. Zero clears a restriction. Missing or null required fields return HTTP 400 even in a batch. Enter the global limit in the quota field.

Pending revocation means the master has saved the request but lacks confirmation that the profile stopped. Existing sessions may continue on an unreachable gateway. The console and Telegram report revocation after a current report. Server shutdown has its own stopped status.

Send `Gateway`, current `Revision`, `Action` and `Resource` with `ID` to `POST /api`. Retrying an identical single create after losing a response preserves the revision. Reusing the ID with changed content fails. Fields for other resource types are rejected. Only VLESS accepts Target and SNI.

- `start` and `stop` change desired inbound state. Use `port` and `Resource.Port` to change ports. For conflicts inspect ActualPort, Applied and Problem. Run `retry` after resolving the cause.
- `expire-user` and `expire-device` take Unix seconds in Resource.Expires. Zero clears the deadline. The earliest nonzero user, device or local limit expiration applies. Parent changes propagate to linked gateways.
- `restart` takes an instance ID and `backup` a gateway ID. Both require a connected gateway and unique UUIDv7 RequestID. Reuse it for retries. The console shows the last 20 jobs. A stale result indicates a changed target or generation. For unknown results check the node before issuing another ID.
- Remote backup requires `NETARO_BACKUP_KEY_FILE` pointing to the agent's local key. The file stays at `backup-<RequestID>.bin` in the agent state directory (`gateway/` here, `/opt/netaro/gateway/agent/` for the local gateway, `/opt/netaro/agent/` for a dedicated agent). The master receives only job status. Combined backup transfers require separate opt-in.
- Before excluding a gateway, stop instances and verify the agent report. `exclude` records exclusion without shutdown confirmation. Local traffic can continue while disconnected.

## Ports and multiple addresses

The master reserves ports per gateway. Clients receive the external IPv4 or IPv6 in `Endpoint` and number in `Port`. Set `Listen` to a specific local IPv4 or IPv6 already assigned to a gateway interface. Behind NAT use the local address and forward the external port to the same number.

Empty `Listen` reserves all addresses for that transport. VLESS TCP 443 and WireGuard UDP 443 can share an IP. Two UDP listeners on 443 both need distinct explicit IPs. Shadowsocks uses both transports. IKEv2 reserves UDP 500 and 4500 across all addresses. The master also accounts for console TCP, local Xray APIs and stopped instances.

Server protection shows automatic rules for enabled VPN servers. With protection enabled, the gateway adds exceptions for new servers at sync, updates them on port changes and removes them when a server stops or is deleted. These exceptions precede custom rules. Removing an exception leaves the port subject to the remaining rules and default action.

Create two inbounds in one `POST /api` request. Substitute your IDs, current revision and gateway addresses.

```json
{
  "Gateway": "0193dfcb-4593-79a4-b738-ab683ac30320", "Revision": 0, "Action": "create",
  "Resource": {"ID":"0193dfcb-4593-79a4-b738-ab683ac30321","Kind":"wireguard","Address":"10.77.0.1/24","Listen":"198.18.6.2","Endpoint":"198.18.6.2","Port":443},
  "Batch": [
    {"Action":"create","Resource":{"ID":"0193dfcb-4593-79a4-b738-ab683ac30322","Kind":"awg2.0","Address":"10.79.0.1/24","Listen":"198.18.6.200","Endpoint":"198.18.6.200","Port":443}}
  ]
}
```

With operation-level `AutoPort: true` omit `Resource.Port` or set it to zero. The master allocates a free registered port in 10000–19999 in the same transaction. WireGuard and AWG with explicit IPs use nftables and an internal UDP port from 30000–32767. Override with `Resource.LocalPort` if necessary. Keep it closed to clients. Xray and OpenVPN bind directly without a forwarding process.

Check assigned ports in the console or via `GET /api`. The agent checks third-party sockets before startup. Resolve conflicts or change the port explicitly. The agent preserves assigned numbers.

To change addresses, internal port or fallback rules, issue `stop`, wait for confirmation, then `listener` and `start` with current revisions. Send ID and the full new inbound settings in `Resource` including `Endpoint`, `Port` or automatic allocation, `Listen` and required `Fallbacks`. Omitting rules clears the list. Retaining a WG/AWG binding reuses its internal port. Even `port` requires stopping such inbounds. Reissue client profiles after external IP or port changes.

The port-only action retains IP, internal port and Fallbacks. For full replacement open inbound settings after shutdown. The form starts with current values. Clear the internal port when removing a WG/AWG bind. For automatic selection clear the external port and enable automatic allocation.

## Dual stack

Configure the external endpoint independently of tunnel addresses. A profile with a single external IPv4 or IPv6 can carry both families. Enter bare IPv6 in inbound `Listen` and `Endpoint` and bracket IPv6 in address-and-port fields. Use canonical addresses without zones or IPv4-mapped IPv6. The examples use documentation addresses.

Linux needs `net.ipv4.ip_forward=1`, `net.ipv6.conf.all.forwarding=1`, IPv6 support in nftables and working external routes. Netaro leaves external IP assignment and these system settings to the administrator. Check how the gateway acquires its default IPv6 route before enabling forwarding. Allocate a separate ULA /64 per tunnel instance. Direct exits masquerade both families. IPv6 destinations are limited to `2000::/3`. Tunnels cannot reach local gateway addresses.

- **WireGuard, AWG, OpenVPN and IKEv2** still require IPv4 `Address`. Add `Address6` such as `fd77::1/64` to the server and a unique bare IPv6 such as `fd77::2` to each profile. OpenVPN takes the first subnet address. IKEv2 shares UDP 500 and 4500, so leave `Listen` empty. Omitting `Address6` keeps the tunnel IPv4-only.
- **VLESS Reality and Shadowsocks** need no tunnel addresses. Profiles use the external IP from `Endpoint`. For an IPv6 fallback destination use `{"dest":"[::1]:8080"}`.
- **WG, AWG, SOCKS5 and WARP exits** take a second network in `Address6`. WARP also needs the provider's bare `AssignedIP6`. In dual-stack mode sing-box creates a system WireGuard interface. Its addresses must be free. Keep inbound and exit networks disjoint.

Create a new inbound and profile together. The example assumes an existing `allow` policy and `mobile` device.

```json
{
  "Gateway":"0193dfcb-4593-79a4-b738-ab683ac30320", "Revision":7, "Action":"create",
  "Resource":{
    "ID":"0193dfcb-4593-79a4-b738-ab683ac30323", "Kind":"wireguard", "Listen":"2001:db8:6::2",
    "Endpoint":"2001:db8:6::2", "Port":443,
    "Address":"10.77.0.1/24", "Address6":"fd77::1/64"
  },
  "Batch":[
    {"Action":"create","Resource":{
      "ID":"0193dfcb-4593-79a4-b738-ab683ac30324","Kind":"profile","Device":"0193dfcb-4593-79a4-b738-ab683ac30325","Policy":"0193dfcb-4593-79a4-b738-ab683ac30326",
      "Instance":"0193dfcb-4593-79a4-b738-ab683ac30323","Address":"10.77.0.2","Address6":"fd77::2"
    }}
  ]
}
```

For an existing tunnel issue `stop` and wait for the report. Open tunnel and profile IPv6 settings on the stopped server or send the current revision and interface address to `POST /api`.

```json
{"Gateway":"0193dfcb-4593-79a4-b738-ab683ac30320","Revision":9,"Action":"ipv6","Resource":{"ID":"0193dfcb-4593-79a4-b738-ab683ac30321","Address6":"fd77::1/64"}}
```

The master maps each existing profile's IPv4 offset into the IPv6 subnet. For example, `10.77.0.2/24` maps to `fd77::2`. A conflict cancels the entire operation. Keys stay unchanged. An empty field with `ipv6` disables internal IPv6 and clears profile IPv6 addresses. Change the external IP separately with `listener`. After `start` and a successful report, distribute refreshed profiles.

For a full tunnel through an exit specify both `0.0.0.0/0` and `::/0`. With rules covering all IPv4, unmatched IPv6 is blocked by default. Explicit `Direct` without rules allows both families. DNS supports A and AAAA. Both families share one profile quota and speed limit. Configure client routes and DNS according to client network policy.

### Testing both stacks

After building the local images below run `bash tests/dual-stack.sh`. It needs IPv6-enabled Docker, WireGuard, TUN and QEMU for XFRM. Set `NETARO_QEMU_IMAGE=netaro-check:qemu` to reuse a local QEMU image. The script builds a temporary test executable and checks IPv4 and IPv6 external connections. WARP uses a local reference peer.

## Xray inbounds

Set `NETARO_XRAY_IMAGE` on the agent to the full verified local image ID. Tests use netaro-phase0 with Xray 26.11.9, Bash and coreutils. Docker runs on the agent without exposing its socket to Xray containers. Netaro derives each inbound’s loopback TCP API port from its ID in the range 20000–29999. Keep that port free. Proxies can run without tunnel interfaces. For vless set SNI and a controlled Reality target as IPv4:443 or [IPv6]:443. Shadowsocks uses 2022-blake3-aes-256-gcm. Leave proxy profile internal addresses empty.

For `vless` supply up to 32 native Xray rules in `Resource.Fallbacks` or paste the array into the console Fallbacks field.

```json
[
  {"alpn":"http/1.1","path":"/status","dest":"127.0.0.1:8080"},
  {"dest":"127.0.0.1:8081"}
]
```

Run each destination separately as a local TCP service on `127.0.0.1` or `[::1]`. Exclude console, Xray API and overlapping inbound ports. Optional `name` must match the lowercase SNI. Allowed `alpn` values are `http/1.1` and `h2`. Use `xver` from 0 to 2. Omit paths for HTTP/2. Only enable PROXY protocol via `xver` if the receiver supports it.

These rules handle streams Xray passes to fallback inside established REALITY connections. Ordinary HTTPS without REALITY negotiation follows `Target`. The inbound needs an active profile. Fallback services receive data outside VLESS profile authorization and accounting. Use dedicated services with their own access controls.

The console lists formats for active profiles. `POST /export` accepts `format=file` by default for all inbounds, `format=qr` for WireGuard, AWG and proxies, and `format=uri` only for proxies. The master rejects incompatible formats before contacting the agent. Client JSON starts local SOCKS on 127.0.0.1:1080. QR codes encode a proxy URI or tunnel configuration. Links contain secrets. See the [XTLS proposal](https://github.com/XTLS/Xray-core/discussions/716) and [SIP002](https://shadowsocks.org/doc/sip002.html). Extract IKEv2 ZIP files. Mobile clients have not been verified.

## Other inbounds and exits

Create separate awg1.5, awg2.0 and awg3.1 instances. Tests import .conf via `awg setconf` after removing Address and assigning it separately. Choose parameters explicitly. Versions are not negotiated.

For openvpn-udp, openvpn-tcp and ikev2 set `NETARO_PKI_IMAGE` to the netaro-pki image ID. OpenVPN uses the first subnet address and .ovpn files. IKEv2 needs UDP 500 and 4500 and Linux XFRM. Its archive targets swanctl. Linux clients were tested for these protocols.

Open **Exits → Add exit** and select WireGuard, AmneziaWG or **WARP → Use existing profile**. Enter a name, upload a client `.conf` or paste its contents, and confirm. The gateway must be online and support the selected protocol. The agent receives the profile in a one-time job and stores it encrypted. Check the exit status and select it in a policy.

When adding or replacing an AmneziaWG exit, paste an AmneziaVPN `vpn://` key into the configuration field or upload it as a text file. The export must include an AWG client profile. If it contains several, the default AWG profile is used. Treat the key as a password.

To replace a profile, open **Configure exit → Replace configuration**. Upload or paste the new configuration for the same protocol and confirm. The exit retains its name, rules, health checks and enabled state. Active exits reconnect. Stopped exits stay stopped. Omitting ListenPort keeps the existing local port. Leave the switch off to edit individual fields.

On replacement the gateway keeps the previous credentials separately and checks the new configuration on first startup. If startup or verification fails, the gateway automatically restores the previous configuration and reports the rollback under Exits. Switching can briefly interrupt traffic. After successful verification, later outages do not trigger rollback.

Set **Check URL for replacements** separately for each exit.

- Leave it empty for automatic checks. The gateway checks the public IP with Cloudflare (1.1.1.1), then tries resolving example.com over HTTPS with Google (8.8.8.8) and Quad9 (9.9.9.9) if needed. One success is enough. WireGuard and AWG without full IPv4 coverage in AllowedIPs use a peer handshake in automatic mode.
- With a custom URL the gateway sends up to three GET requests through the new exit to that destination only. Each attempt has a 2.5 second timeout. A 2xx response passes. Redirects are rejected. Examples include `https://example.com/health` and `http://10.0.0.5:8080/ready`. The default scheme is HTTPS. URLs are stored in plain text. Credentials and query parameters are rejected. Hostnames use public DNS over HTTPS through the same exit. For private networks enter an internal IP.

Profiles up to 64 KiB must have one `[Interface]`, one `[Peer]`, IPv4 and optional IPv6. AWG settings come from the file. The gateway uses host prefixes /32 and /128. The master resolves Endpoint at import and selects a port if ListenPort is absent. PersistentKeepalive defaults to 25 seconds. AllowedIPs restricts peer networks. Netaro policies control DNS and routing. Hooks such as PostUp are rejected. Existing exits retain their keys and settings.

WARP and SOCKS5 require the egress engine and access to `/dev/net/tun`. The master selects a TUN subnet unused by Netaro. For WARP upload a WireGuard profile with the assigned addresses and keys. Include provider-specific Reserved bytes in [Peer] or [Interface] as `Reserved = [11,22,33]` or Base64 when supplied. This imports the private key in the same step. WARP registration remains available separately.

For SOCKS5 paste a single line or upload a .txt file containing `host:port`, `socks5://host:port` or `socks5://user:password@host:port`. URL-encode special characters in credentials. The agent stores the password encrypted.

The `policy` action in `POST /api` replaces the full policy. Rules contains ordered Destination and Exit pairs. Destination is an IPv4 or IPv6 prefix or a name in Domains, a map of address lists for both families. List matches take precedence. RequireDomain blocks remaining addresses. Names sharing an IP are indistinguishable at this layer. DNS limits port 53 to policy resolvers. RateKB limits profile upload in KiB/s. Groups maps names to exit IDs. Balance distributes profiles across a group. Detected failure selects the next allowed exit. Connectivity loss behind a running interface may go undetected.

Under Routing, select a default exit or add the first rule. Saving creates the policy. Click a rule to edit its lists, exit and limits. Strict routing has its own switch. Advanced options control per-client rates, outbound IP and Docker access. Configure DNS on the VPN server DNS tab.

By default, VPN clients on direct routes can connect to published Docker ports at the server address when the firewall permits it. The agent checks the port binding and DNAT mapping on standard Docker bridges. Loopback publications are excluded. Enable “Allow direct access to Docker containers” to also allow connections to internal container addresses. Direct access also depends on Docker’s network policy.

New console objects use UUIDv7 IDs and separate names. Renaming a firewall template preserves its ID. API creation including Batch entries requires lowercase hyphenated UUIDv7. Start fresh directories and re-enroll gateways because earlier database and backup schemas are incompatible. Invitation tokens, access keys and session secrets are independent of IDs.

In exit and WARP settings Reserved accepts a three-byte array such as `[11,22,33]`. Batch operations share the primary transaction.

Under Access, open Users, Devices or Profiles. Search by device name or IP to find the owner. The user card lists devices across gateways, the global limit and individual gateway restrictions. A gateway expiry applies even with a zero quota. To suspend a phone alone, select Disable device on its card. Disabling a user affects all their devices. Re-enabling access preserves individual profile pauses.

Check the affected gateways and profiles before confirming a suspension. The console identifies profiles already paused. After the change, review each gateway's status in the user card. Previous access can continue while a gateway is unreachable. A recent report for an earlier revision shows as pending. If someone changes a profile again, the console shows Changed again. Profiles already paused separately do not require a new confirmation when disabling their owner. Applied confirms the configuration change and does not indicate that the device is online. Resuming a profile keeps other restrictions in effect.

Use Ctrl+K or ⌘K to find profiles across gateways by name, IPv4 or IPv6. Selecting a result opens its gateway. Searches and filters survive section changes until the console reloads. Bulk policy changes include selected profiles hidden by filters. Both the toolbar and the confirmation show the hidden count.

Choose the gateway and device when issuing a profile. If the device already has a profile on that server, open it from the form. After revocation, wait for the profile to reach the archive before issuing a replacement. Profiles includes bulk actions and the selected gateway’s archive. For multiple gateways, the All gateways tab shows the combined list. Downloads require a current application report without errors or blocks.

The console supports GiB, MiB and bytes. In requests, enter integer bytes for global and Unix seconds for expire-user and expire-device. Both limit fields are mandatory. Explicit zero clears the corresponding restriction. Empty fields and exponential notation are rejected. `measurement required` means the first trustworthy sample is pending.

The global action sets a monthly byte limit using the user's Resource.ID and Resource.Global. Zero removes it. Local limit remains independent. Accounting uses UTC months, 15-second reports, up to 60 seconds offline and local readings valid for up to 10 seconds. The console shows reading age. Unconfirmed totals continue after last profile deletion. Previous-month confirmation cannot authorize the current month. Decreasing totals require reconciliation. Exclusion stops reports and downloads. Stopping traffic on an isolated gateway requires local access.

DNS transport options are UDP or TCP on 53, DNS over TLS on 853 and DNS over HTTPS on 443 with POST to `/dns-query`. Use public IPs for ordinary resolvers. For TLS optionally provide the certificate name per server. Otherwise validation uses the IP. Primary and fallback use the same secure transport for DoT or DoH. Certificate failure never downgrades to plaintext.

To use **Amnezia DNS** on an exit, open advanced client DNS settings, select UDP or TCP, then choose Amnezia DNS from the DNS presets. Select a WireGuard or AmneziaWG exit running Amnezia DNS. Its `AllowedIPs` must cover `172.29.172.254` and the service must be reachable through the tunnel on port 53. Netaro does not install the service. In the API, set `DNS` to `172.29.172.254` and `DNSExit` to the exit UUID. Direct and automatic modes are unavailable for this address. The preset clears the fallback. If you add a public fallback, it uses the same exit.

The gateway uses this transport for policy lookups. For WireGuard, AmneziaWG and OpenVPN, the agent receives port 53 requests to configured DNS servers on the tunnel interface. Enable DNS through Netaro to redirect other port 53 destinations too. DNS exit controls both primary and fallback resolvers. In Automatic mode (no `DNSExit`), client queries follow routing rules for the resolver IP and the gateway resolves domains directly. Choose Via the ingress gateway (`direct`) or a specific exit (UUID) to send client queries, domain rule refreshes and domain diagnostics through that route. This applies to UDP, TCP, DoT and DoH. An unavailable exit never falls back to the ingress gateway. Applications using their own DoH bypass this interception. Master DNS covers cluster service lookups.

When the gateway uses DoT or DoH, Netaro filters AAAA records and HTTPS/SVCB `ipv6hint` parameters in replies to tunnel clients. The agent clears the AD flag on modified responses. Clients performing their own DNSSEC validation may reject these responses. Each IPv6 address is checked against its own route. If the selected exit has no IPv6 address, Netaro omits that answer. If none remain, the client receives a successful response without AAAA records and can still use the A record. Groups account for enabled members and the fallback. Direct routes, temporary outages and explicit denies do not trigger filtering. Route checks in the panel show the original addresses. Applications using their own DoH or DoT and plain DNS redirects that bypass the agent’s resolver are unaffected.

For dynamic Domains entries provide an empty array and configure DNS. The gateway queries A and AAAA using the route selected by `DNSExit`, caches results for 60 seconds by default (`DNSTTL` accepts 5–60 seconds and `DNSTimeout` accepts 100–1000 ms, with 0 selecting defaults) and closes the policy if both resolvers fail. WG and AWG group members require a handshake within 180 seconds. SOCKS5 and WARP checks verify engine startup.

## Usage reconciliation

For `permission expired` check profile expiration, global grant age and counter polling duration. For `mark conflict` or `routing table conflict` inspect `ip -4 -N -d rule show` and `ip -4 -N route show table all`. Preserve routes owned by other services.

If the agent cannot open its database, check nftables cleanup errors. If `identity` is also unavailable or nftables permissions are missing, isolate gateway client traffic while retaining management access. Restore a consistent set before starting the agent.

For `clock confirmation required` check both UTC clocks and master connectivity. A backward clock step, a sampling gap over a minute or clock drift over five seconds requires a consistent time response from the master. Limited or expiring profiles stay closed until then. `settle` cannot confirm time.

Limited profiles wait for the first reading. Missing initial samples alone require no manual reconciliation. Later gaps retain the last RX/TX baseline. Xray requires both directions from the same run. The started field records container StartedAt. After restart the first new readings count fully and the prior remainder requires reconciliation. A decreasing counter adds the new value and marks a source generation change. Uncertainty blocks the owner's limited profiles on that gateway. Inspect the corresponding local database read-only.

```bash
format_ids() {
  sed -E 's/([0-9a-f]{8})([0-9a-f]{4})([0-9a-f]{4})([0-9a-f]{4})([0-9a-f]{12})/\1-\2-\3-\4-\5/g'
}
sqlite3 -readonly gateway/gateway.sqlite "SELECT CASE typeof(id) WHEN 'blob' THEN lower(hex(id)) ELSE id END,lower(hex(owner)),rx,tx,epoch,started,missing FROM samples WHERE uncertain=1" | format_ids
sqlite3 -readonly master/master.sqlite 'SELECT lower(hex(owner)),lower(hex(gateway)),month,seq,bytes,reading FROM totals WHERE fault=1' | format_ids
```

After checking readings and the cause of the reset, acknowledge only the affected row. Substitute its values for the field names.

```bash
netaro settle gateway SOURCE RX TX
netaro settle-total master OWNER GATEWAY MONTH SEQ BYTES
```

SOURCE is the source ID and includes the key generation for Xray. For an active source with missing=1 restore measurements first. For a retired source wait for full application of a snapshot excluding it. Master reconciliation requires matching sequence and total. Confirmation preserves the cumulative maximum. Use cumulative bytes for settle-total. The reading field shows the latest agent value. After a drop from 40 B to 0 and reconciliation, a new 5 B reading gives 45 B total. Another decrease requires another check. These commands cannot reconstruct missing traffic.

## Telegram and Mini App

Status commands and menus show the current UTC month's recorded bytes in both directions including profiles deleted that month. Gateway reports arrive with a delay. Counter changes alone do not trigger status notifications.

Channels default to disabled. Open Telegram settings, enter the bot token and confirm. Bind a Netaro user to their numeric Telegram ID to enable profile delivery. Under **Cluster settings → General → Netaro public URL**, select **Edit URL** and enter the public HTTPS address for links. Restoring an archive clears that address. When testing behind a separate HTTPS proxy expose only `/telegram`, `/app`, `/mini` and `/once/`. Keep administrative paths private and exclude secrets and single-use URLs from proxy logs.

The [Bot API](https://core.telegram.org/bots/api) uses `POST /telegram` with a webhook secret. The bot replies in private chats. With the client portal enabled and a public HTTPS address configured, `/start` shows a Mini App button and issues a single-use code for one minute. `/app` uses server forms. `/status`, `/file GATEWAY INSTANCE PROFILE` and `/revoke GATEWAY INSTANCE PROFILE` share permissions. Links under `/once/` expire after one minute when issued by the bot or five minutes when issued by the console. GET shows a confirmation form. The first POST consumes the link. Clients with [signed launch data](https://core.telegram.org/bots/webapps#validating-data-received-via-the-mini-app) use `POST /mini` with the X-Telegram-Init-Data header and command field.

Enable notifications for bound users. The master checks owner profiles and quotas at startup and then every 15 minutes. The first profile list establishes a baseline. Administrator incidents are polled roughly once a second. Tests use a local handler. Administrators can select categories and language, pause the bot without losing settings and enable a private-chat sign-in button. It opens the normal sign-in page. Keep the administration interface private. The bot truncates long notifications at a line boundary and directs readers to the console.

## nft timeouts under load

Keep the agent in its own systemd service. In Docker, run unrelated CPU-intensive jobs in a separate container with its own cgroup. Check `/proc/<pid>/cgroup` for each process. This can reduce scheduling delays for the agent and its children even with equal priorities and the same CPU set. It does not guarantee completion within four seconds.

If timeouts recur, sample the first two fields of `/proc/<pid>/schedstat` while `nft` is running. They give CPU time and run queue delay in nanoseconds. Compare them with the process state, `wchan` and `/proc/<pid>/io`. A zero `nr_throttled` in `cpu.stat` does not rule out CPU contention. Check the installed rules before retrying manually because the kernel may have already committed the transaction.

## Memory management

On Linux the master and agent sample host memory and visible cgroup limits, including parent groups, once a second. Each process sets a soft Go memory limit of up to 70% of the budget and reduces it as external usage grows. A stricter `GOMEMLIMIT` takes precedence. The SQLite page cache target is 512–2048 KiB per connection. Kernel memory, VPN engines and `nft` share the machine. Sudden spikes can still trigger OOM. On cgroup v2 check `memory.current`, `memory.peak`, `memory.events` and `memory.pressure`.

- At 80% usage Netaro reduces DNS admission, idle DoT connections and reuse of subscription files.
- At 90% the master defers scheduled backups, release checks and subscription refreshes. The normal list import concurrency limit is one up to 512 MiB, two up to 1 GiB and four above that. Busy imports return HTTP 503 with `Retry-After`. Forms exceeding the smaller of one sixth of the budget and one third of available memory, with an 8 MiB floor, return HTTP 413.
- At 95% the agent rejects new dynamic DNS bindings and address changes. Renewals with unchanged addresses, blocking and revocation remain available.

Linux PSI `some avg10` of 2% and 10% can also trigger the first two stages. Recovery is automatic with three percentage points of hysteresis on memory usage. If DNS rejections increase, check the number of unique names seen over the TTL window.

## SQLite upgrades and time

Use new data directories for both the master and the agents. Databases from the previous generation and backups containing them are incompatible with this schema. Keep the old directories and verified backups with the previous binary. Point the new installation at separate directories.

Netaro checks the role and database format with `PRAGMA application_id`. Each role starts at migration 1. Migration 2 adds indexes on the master and the pending usage queue on the agent. Netaro checks `PRAGMA user_version` and applies migrations in one transaction. A failure rolls back the transaction and the version number. Netaro rejects unversioned databases and versions outside the selected role’s range.

To roll back after a successful upgrade, stop services, retain the current state separately and run the previous binary's `recover` on the pre-upgrade backups in a new directory. Check the report before switching services. Changes since the backup will be absent. Reverting binaries and image tags leaves the database upgraded. Never lower `user_version` manually.

Expiration times, calendar months, hourly chart windows, application logs and panel dates use UTC. Enter both the date and time for client access to expire. To include the entire last day, set expiration to 00:00 UTC on the following day. Existing Unix timestamps keep their original instant.

## Backups

The agent database requires `target.checksum`. Use clean state and restore only compatible schemas. Older test databases lacking checksums cannot migrate automatically.

In the recovery report `release` shows the build version (a release tag supplied at build time takes precedence over the Go module version), VCS revision with optional `+dirty` suffix or `devel` when metadata is absent. Revisions are followed by saved resource errors, blocks and pending deletions. For `certificate outside validity period` check time and the affected certificate. The engine cannot use it until corrected. `complete=true` confirms set completeness without guaranteeing every inbound is ready.

Generate the key once. Store it separately from backups. Give each role a private copy during the operation. Run backup commands as the appropriate owner.

```bash
netaro backup-key vault.key
netaro backup master master vault.key master.bin
netaro backup agent gateway vault.key node.bin
netaro recover restored vault.key master.bin node.bin
```

During recovery the agent reconciles report sequences with the master backup. If an older gateway copy has a lower total, review fault=1 rows as described above. Global limits stay blocked until reconciliation.

For multiple gateways list their files after master.bin. A damaged agent file causes the command to check remaining copies, print the reason and return an error. The report shows complete=false for an incomplete set. Unreadable archives identify the filename and missing nodes. Healthy nodes can be confirmed separately. A damaged master backup stops recovery.

Restore into a nonexistent directory on an isolated machine. Stop previous roles and prevent concurrent access. Check completeness, backup times, revisions, failures, deadlines, remaining allowances and permissions. Equally stale backups can restore access revoked later. Mismatched configurations isolate the affected node and disable confirm. Choose a consistent set and repeat in a new directory. With matching snapshots an individual inbound failure leaves others available. Assign restored/master and restored/ID to separate owners with directories 0700 and files 0600. The master has a new password and certificate. Save the password when the recovery command prints it once. Start the recovered master as its owner in a separate terminal with `netaro master restored/master 127.0.0.1:8443` for this local example. Replace `ID` with the gateway ID and `ID/REVISION` with the reviewed value in `restored/ID/pending`. Start the gateway only after confirmation.

New master archives include `panel.path`. The master generates a missing path on startup after restoring an older archive. When returning a restored master to systemd, use the directories and ownership expected by its service.

```bash
netaro confirm restored/ID ID/REVISION
netaro agent restored/ID 127.0.0.1:8443
```

## Reproducing tests

Use pinned images. Docker rebuilds for a new release may change IDs. Verify provenance and platform, update the candidate source registry, rebuild the agent and rerun the entire environment before publication.

For the full suite, run [`make integration`](../tests/README.md) on an isolated host. The manual steps below are for individual tests and custom builds.

Prepare the [test image and nginx](../tests/phase0/README.md). For Linux arm64, tag a verified AWG image as `netaro-local:awg`. The `make docker-awg` target produces `netaro-awg:ci`, so check its ID before tagging it for the tests. For locally rebuilt Xray, PKI and egress fixtures, run `export NETARO_TEST_LOCAL_BUILDS=yes` in the test shell. This does not override AWG verification. Run the following from the repository root with Docker.

```bash
mkdir -p bin
make frontend
go test -count=1 -run '^TestRecheck' ./internal/agent
go test -race ./internal/agent
NETARO_LOAD=1 go test -count=1 -v -run TestLoad ./internal/agent
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o bin/netaro-linux-arm64 ./cmd/netaro
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -c -o bin/netaro-test ./internal/agent
make docker
bash tests/control.sh
bash tests/panel.sh
bash tests/panel.sh exit
NETARO_TWO_GATEWAYS=yes go test -count=1 -timeout 3m -v -run TestTwoGateways ./internal/agent
docker build -t netaro-egress -f tests/egress.Dockerfile tests
NETARO_EXIT_IMAGE="$(docker image inspect netaro-egress -f '{{.Id}}')" NETARO_AWG_IMAGE="$(docker image inspect netaro-local:awg -f '{{.Id}}')" go test -count=1 -v -run TestEgress ./internal/agent
docker build -t netaro-pki -f tests/pki.Dockerfile tests
NETARO_PKI_IMAGE="$(docker image inspect netaro-pki -f '{{.Id}}')" go test -count=1 -run TestCertificates -v ./internal/agent
docker build -t netaro-xfrm-vm -f tests/xfrm.Dockerfile tests
bash tests/xfrm.sh
bash tests/xfrm.sh restart
# On arm64 with qemu-system-aarch64 and a local netaro-local:awg image
bash tests/awg-kernel.sh
bash tests/awg-kernel.sh soak
# Only on an isolated host with local docker:29.4.0-dind.
# Starts a disposable privileged container without networking or the host socket.
bash tests/nested.sh
bash tests/proxies.sh
docker build -t netaro-qr-png -f tests/qr.Dockerfile tests
CHECK_QR=1 bash tests/proxies.sh
docker run --rm --network none --cap-add NET_ADMIN --tmpfs /tmp -e NETARO_ISOLATED=yes -v "$PWD/bin/netaro-test:/check:ro" netaro-phase0 /check -test.v -test.run '^TestListenerUDP$|TestIntegrityLiveSubnet|TestRepeatReplies|^TestCLive(Missing|Denial)$|^TestLive(Port|Lease|Partial)?$'
NETARO_AWG_IMAGE="$(docker image inspect netaro-local:awg --format '{{.Id}}')" go test -count=1 -run TestManaged -v ./internal/agent
```

### Separate Linux amd64 environment

Use Docker with linux/amd64 support, qemu-system-x86_64 and qemu-img. These Bash commands run from the project root and create separate tags without changing arm64 images.

```bash
set -euo pipefail
mkdir -p bin
make frontend
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/netaro-linux-amd64 ./cmd/netaro
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -o bin/netaro-test-amd64 ./internal/agent
docker build --platform linux/amd64 -t netaro-check:awg-amd64 -f build/awg.Dockerfile .
docker build --platform linux/amd64 -t netaro-check:phase-amd64 - < tests/phase0/Dockerfile
sed 's/^FROM netaro-phase0/FROM netaro-check:phase-amd64/' tests/pki.Dockerfile | docker build --platform linux/amd64 -t netaro-check:pki-amd64 -
docker build --platform linux/amd64 --build-arg PKI_IMAGE=netaro-check:pki-amd64 -t netaro-check:vm-amd64 - < tests/xfrm.Dockerfile
sed 's/^FROM netaro-phase0/FROM netaro-check:phase-amd64/' tests/egress.Dockerfile | docker build --platform linux/amd64 -t netaro-check:egress-amd64 -
(
    export NETARO_ARCH=amd64 NETARO_TEST_BIN="$PWD/bin/netaro-test-amd64"
    docker run --rm --platform linux/amd64 --network none --cap-add NET_ADMIN \
        -e NETARO_ISOLATED=yes -v "$NETARO_TEST_BIN:/check:ro" netaro-check:phase-amd64 /check -test.v -test.timeout=3m
    bash tests/xfrm.sh
    bash tests/xfrm.sh restart
)
```

Tests that substitute utilities need executable scripts in the temporary directory. A noexec mount on /tmp causes permission denied. The run above uses a disposable container layer. In QEMU look for `DIAGNOSTICS PASS`, `SIX PASS`, `XFRM PASS` and two `RESTART PASS` markers across two boots. The default VM run starts engines directly. The `faults` scenario also extracts sing-box from the egress image. The next environment checks Docker management.

### Docker management on amd64

Install qemu-system-x86_64, cpio and Docker. Prepare local tags netaro-check:vm-amd64, netaro-check:phase-amd64, netaro-check:pki-amd64, netaro-check:awg-amd64 and netaro-check:egress-amd64. Use four engine images with [pinned IDs](../internal/domain/release.go). Package or metadata changes can alter IDs. Build the VM image using the preceding section. Run `docker pull --platform linux/amd64 nginx:1.31.4-alpine3.24` before the test. The script exports this exact platform with `docker save --platform`.

```bash
docker pull --platform linux/amd64 nginx:1.31.4-alpine3.24
bash tests/docker-amd64.sh
```

The script builds the fixture and transfers the test binary and images into a disposable VM without an external interface. Tests stop only the guest's own dockerd. The host Docker socket stays outside. Success ends with `DOCKER AMD64 PASS` and exit code 0. Run tests/docker-guest.sh only as PID 1 inside this VM.

### QEMU tests inside Docker

Use the VM, AWG and egress images above for both architectures. Docker runs QEMU in a separate network-disabled container without extra privileges or Docker socket access. The guest has no external NIC. Test interfaces and namespaces live in its kernel. Preparing amd64 initramfs on arm64 requires support for running linux/amd64 containers.

Run these Bash commands from the project root. Logs go into a new temporary directory. Each measurement window runs one six-inbound test. Figures measure emulated TCP echo throughput.

```bash
set -euo pipefail
export LC_ALL=C NETARO_QEMU_IMAGE=netaro-check:qemu
logs=$(mktemp -d)
echo "$logs"
docker build -t "$NETARO_QEMU_IMAGE" - <tests/qemu.Dockerfile
for arch in arm64 amd64; do
    export NETARO_ARCH="$arch" NETARO_TEST_BIN="$logs/check-$arch"
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -tags nofrontend -c -o "$NETARO_TEST_BIN" ./internal/agent
    bash tests/xfrm.sh | tee "$logs/$arch-bench.log"
    awk -f tests/vm-budget.awk "$logs/$arch-bench.log"
    for mode in reboot restart faults; do
        bash tests/xfrm.sh "$mode" | tee "$logs/$arch-$mode.log"
    done
done
```

- `reboot` restarts the guest kernel inside one QEMU process. `restart` launches QEMU twice with one disk. Both verify the temporary disk serial and changed boot ID. The disk is removed on completion.
- `faults` checks engine failure output. Logs record only whether a synthetic marker appeared. Never retain raw utility output containing real keys.
- `tests/vm-budget.awk` checks all six measurement pairs, policy application and tightening times, CPU and memory. Missing data or exceeded thresholds produce a nonzero exit.

## Host protection

On a gateway running the master, the recommended and strict presets use the TCP port the master listens on. After a port change, open host protection and review the draft. The console updates the standard SSH and HTTPS rule pair in the draft and preserves trusted source restrictions. Check custom rules manually. The active firewall changes only when you apply the draft. A separate gateway without a local console does not need to open the master port.

Before applying changes check the SSH port, trusted networks and console access from a separate device. The nftables trial lasts 120 seconds. Open a new SSH connection and confirm on each gateway. If disconnected, wait for the kernel rule to expire. Existing sessions can survive a block, so always test new connections.

Automatic blocks require agent access to the SSH journal via `journalctl` with `_COMM=sshd` and `_COMM=sshd-session` filters. Verify entries on the host. Containers without the system journal cannot use this feature. When investigating a block check trusted addresses and unblock the specific IP in the console.

Network diagnostics return results on request. Downloads can contain host addresses, routes and rules. Redact sensitive details before sharing outside the team.

## Rolling agent updates

Open `#/cluster/maintenance`, choose Stable or Unstable with source builds disabled and check for updates. Select gateways in deployment order and choose **Update agents**. The default pause after the first gateway lets you check connectivity before resuming. Uncheck it for automatic progression. The master persists the queue in SQLite so you can close the browser.

Stable offers only final releases. Unstable selects the highest SemVer including prereleases, even for gateways running stable builds. For example, Unstable can upgrade `v0.3.0` or `v1.0.0-rc.3` to `v1.0.0-rc.4`. Both channels prevent downgrades. **Pre-release** identifies previews and **Latest** marks the release designated by GitHub. To build from a branch, enable **Build from source** and run `sudo netaro update` on the server. If the installed agent and systemd hook only accept stable tags, first update both from the full archive of the desired release.

The master retrieves the list of releases and `netaro-binaries.sha256`. Each agent fetches the same manifest and its own Linux amd64 or arm64 binary from GitHub Releases over HTTPS. Both peers trust the official repository. SHA-256 checks integrity without a separate publisher signature. Allow outbound HTTPS to GitHub and its release asset hosts. Agents need both `remote-update-v1` and `agent-pull-v1`. The latter requires the systemd hooks and `NETARO_PULL=1`. Use the orchestrator for containers.

The installer verifies the digest, version, database schema and configured engines before replacing the agent binary. Use a full host update for incompatible schema or engine changes. If the trial crashes or fails to receive master confirmation within 90 seconds, systemd restarts the service and restores the previous binary. Check the service log on failure.

Each gateway has ten minutes for readiness and download, then four minutes for activation and confirmation. The master waits for the installed digest, version and fully applied configuration before advancing. Failure or timeout stops the queue. Verify the installed version after a network interruption. You can stop the queue before activation or while paused. Previously successful gateways retain the new build.

## Installing a locally staged binary with systemd

Use the `NETARO_STAGE` in the target service unit. The master and a dedicated agent use `/opt/netaro/stage`. The local `netaro-agent.service` uses `/opt/netaro/gateway/stage` and `/opt/netaro/gateway/promote`. Reserve write access for root. Update container images through the orchestrator.

1. Obtain a trusted Linux binary for the node architecture and independently verify the release checksum. Remove the prior readiness marker during preparation. Place the binary named `netaro` in the target service staging directory with mode 0755. Write `stage/sha256` last, mode 0644, containing the expected SHA-256 as 64 lowercase hex digits without a filename.
2. Select the node, compare the console hash and confirm. The service checks the file and requests restart. At startup the privileged systemd script verifies SHA-256 and `version` again, saves the old binary in `stage/previous`, replaces it and moves the marker to `stage/installed`.
3. For gateways wait for job success, matching installed hash and application of the current revision. The next step stays blocked until all three conditions hold. After 150 seconds you can end monitoring manually after checking the node. This leaves the installation in place. To roll back, stop the service, verify and restore the old binary and matching marker, restart and check connectivity.

## Subscriptions and domain patterns

The catalog fills source URLs in the form. Enter one source per line. A composite subscription requires at least one remote source, for example `https://example.org/geosite.dat#geosite:youtube`. Merging removes duplicate entries. Failed refreshes preserve the previous list.

Enable dynamic DNS patterns when publishing a list or group scenario. Configure policy DNS and permit access to it if default policy blocks traffic. New names then need no republication. With the option off, the policy includes concrete matches from known names and supplied candidates.

- `domain:example.org` includes the domain and its subdomains. `subdomain:` and `sub:` select only subdomains. `full:` and `exact:` match only the specified name.
- `keyword:` matches a substring, `suffix:` a string ending and `regexp:` a regular expression against the lowercase name without the trailing dot. `exclude:private.example.org` excludes that name and descendants from all dynamic matches in the policy.
- The gateway pairs VPN client queries with primary or fallback replies on UDP and TCP port 53. It follows CNAME chains for A and AAAA. On receiving a new address it updates rules before forwarding the reply. Binding lifetime follows record TTL and policy DNS settings with a two-second minimum. A new policy generation drops old bindings.
- Only regular expressions are limited to 4096 per policy. The gateway sizes its active DNS cache according to available memory. Client DoH, DoT, local caches and proxy-internal DNS are invisible to the gateway. Use static expansion for Xray profiles.

Edit provider URLs in source settings. The master verifies the revision and updates linked subscriptions atomically. Lists retain five prior versions by default. Configure retention alongside the refresh interval. Inspect URLs and entries before restoring. Open details for full large lists. Preview shows up to 1000 matches. Applying the whole selection requires explicit choice. The 4 MiB policy request contains versioned references. The master resolves them on save.

For a group scenario choose lists and one policy per gateway. Select direct access, exceptions for Russia or service-specific exits. Review rules before publishing. Results appear per gateway. A failed operation leaves successful changes on other gateways intact.

## Console certificate issuance

The installer and maintenance menu offer a direct HTTPS choice on port 443. For a domain, point the A and AAAA records at this master and let TLS-ALPN-01 reach Netaro directly. The master queues domain issuance in the existing certificate scheduler, stores the private key encrypted, and suspends the automatic IP order. Selecting IP again disables the direct domain renewal. To use a different renewal method, manage it under HTTPS in the panel. Selecting a direct domain does not change public URLs used for Telegram or client links.

The direct domain installer checks that every resolved address belongs to a public interface covered by the listener. The renewal worker rechecks DNS before each direct domain order and defers a failed check for an hour. A valid certificate already stored for the selected hostname can be reused after switching back from IP mode. External PEM imports must pass the console certificate checks and system chain verification. The installer copies the key into encrypted storage and does not follow subsequent changes to the source files.

In IP mode on an installed master with a public IP on port 443, Netaro automatically requests and renews a Let's Encrypt certificate for that IP using TLS-ALPN-01. Allow inbound TCP connections to port 443 so the CA can validate the address. Netaro applies renewed certificates without restarting and keeps the pinned certificate for gateway connections. Installations without a public IP use the internal certificate for `netaro.internal`.

When Nginx connects to the master over `127.0.0.1`, set `NETARO_TRUSTED_PROXY=127.0.0.1` for the master. In Nginx overwrite the incoming address with `proxy_set_header X-Real-IP $remote_addr;`. Use the actual loopback peer and keep the proxied master listener on loopback.

For Cloudflare select automatic Cloudflare validation under cluster HTTPS settings. Enter the domain, Zone ID and a DNS Edit token limited to that zone. Accept the certificate authority terms and confirm. The master encrypts the token for renewals and deletes the challenge record by ID. A domain pinned on the host takes precedence. This method needs no external helper.

For external HTTP-01 or DNS-01 validation pin `NETARO_ACME_HOST=panel.example.org` on the master. Install `build/acme-helper.sh` as root with mode 0755 outside the data directory and set `NETARO_ACME_HELPER=/opt/netaro/acme-helper.sh`. Install Bash and any missing utilities separately in minimal images. Let's Encrypt is the default. Override with `NETARO_ACME_DIRECTORY`. Set `NETARO_ACME_TERMS=accepted` only after accepting the selected authority's terms.

- HTTP-01 requires a dedicated absolute path in `NETARO_ACME_WEBROOT`. Grant the master write access and web server read access. Serve its contents at `/.well-known/acme-challenge/` on port 80 for the selected hostname.
- To manage this path from the console install `build/acme-nginx.sh` with the same permissions. Set `NETARO_PROXY_HELPER=/opt/netaro/acme-nginx.sh` and `NETARO_NGINX_INCLUDE_DIR`. Include `*.conf` from the dedicated directory inside the hostname's HTTP `server` block. The script writes `netaro-acme.conf`, runs `nginx -t` and `nginx -s reload` and restores the previous file on failure. Where privileges are required use a trusted wrapper with a fixed environment and restricted permissions. Keep the master unprivileged and prevent it writing privileged configuration.
- For DNS-01 install `nsupdate`, set `NETARO_DNS_SERVER` to the RFC 2136 server and `NETARO_DNS_KEY` to the TSIG key path. Restrict changes to TXT on the hostname's `_acme-challenge` record. The script waits 20 seconds after insertion and removes only its own value.

Restart the master and select issuance under HTTPS. It checks the queue every 15 seconds, schedules renewal 30 days before expiry and retries failures after one hour. Protect `acme-account.der` in the master directory with mode 0600. Account and site keys use P-384. The certificate request uses ECDSA SHA-384. Changing the console certificate preserves master identity for gateways.

## Logs, notifications and sign-in

For separate journal export set `NETARO_EXPORT_JOURNAL=yes` on the agent and restart. Request the archive in node maintenance. The agent gzips `journalctl --no-pager -o short-iso-precise` output. Timeout or more than 24 MiB uncompressed fails the operation. Journals can contain secrets. Store them separately from backups and review before sharing.

The master stores the token, backup chat ID and webhook secret encrypted with AES-GCM. Leave token and secret empty when editing to retain them. When replacing the token enter the new bot secret for incoming commands. Register an HTTPS webhook in Telegram at `/telegram` with the same 24–256 character secret using only ASCII letters, digits, `_` and `-`. Outbound backups work without a webhook. Reconfigure after recovery.

Chat discovery requires a working webhook. Request a console code and send the command in the desired chat within five minutes. Check the discovered ID, confirm saving and send a test. Discovery alone leaves the recipient unchanged. The test dialog accepts an unsaved token and chat. An empty token requires an enabled bot and the saved chat.

[Telegram message examples](telegram-notifications.md) cover every category. The bot announces incident start and resolution and groups repeats and routine changes in a 15-minute digest. Select sign-in and console protection for repeated failures and blocks, or gateways and backups for connectivity and delivery. All times use UTC.

SQLite preserves notification state and outage durations across master restarts. Changing the bot token, backup chat, language, event selection or client access clears the administrator queue. Bound users receive profile changes and warnings at 90% usage.

To invite a client enable the client portal and configure the webhook. Select the user and enter your bot name in the invitation dialog. Verify the name before sharing. Links last five minutes and new invitations replace old ones. After the client starts the bot, verify their Telegram ID through a trusted channel and confirm the binding. Opening the link alone grants no profile rights.

Connect the authenticator and verify a code before requiring TOTP. TOTP cannot be disabled while mandatory.

## Routing and DNS

Under Routing → Rules, combine lists and a manual destination in a single rule. The gateway receives a snapshot of the selected versions. Refresh the list in its card and save the rule to apply a newer version. Domain lists require a policy DNS resolver. Disabled rules retain their settings and are skipped.

Balancing assigns each client an exit from the selected pool. When all members are unavailable, the rule uses its own fallback. An unavailable fallback exit blocks traffic. Default balancing only applies after explicit rules have been checked.

Clients share the rule’s upload and download limits in Mbps. The monthly quota in GB (10⁹ bytes) combines both directions on the gateway. The period starts at 00:00 UTC on the first of each month. Notify only displays a warning on the rules page and keeps traffic flowing. Block stops matching traffic until the quota changes or the next period starts. On routing updates the agent restores usage from nftables and the local store. A sudden shutdown can lose usage since the last checkpoint.

- Select a policy under routing rules. `Strict` blocks the policy when domain rules require different exits for a shared IP. Missing current answers for dynamic domains block both modes. `RequireDomain` separately excludes IP rules and direct default routing. For strict tunnels with domain rules the agent checks the visible name in the first HTTP request on TCP/80, TLS ClientHello on TCP/443 and QUIC Initial v1/v2 on UDP/443. Rule names must match the destination address. Unknown names for domain-listed addresses are rejected. Other addresses follow IP rules. Shared-IP exit conflicts still block the policy. Encrypted session contents and names hidden by ECH are unavailable.
- Set the primary resolver and optional `DNSFallback` under VPN server DNS. Policy resolution gives the primary half the timeout. The fallback receives the remaining time on failure or lack of a suitable address. The cache accounts for both resolvers.
- `DNSRedirect` directs tunnel clients' TCP and UDP port 53 traffic to the first configured resolver for the address family. Direct queries to either configured resolver retain their destination. For automatic plaintext DNS, normal routing, quotas and restrictions apply after translation. An explicit DNS exit sends queries to the agent’s DNS listener. Missing matching resolvers block the query. DoH and DoT bypass redirection.
- `ClientDNS` adds addresses to new WireGuard, AmneziaWG and OpenVPN exports. Reimport profiles to receive them. `DNSHistory` logs plain tunnel client DNS over UDP and TCP port 53 and rule lookups. Client records include time, name, profile, source and actual resolver after DNAT. Gateway records include up to 16 answer addresses. The agent retains the last 100 records within 24 hours in memory. The master stores the latest report in its database and filters expired records on read. Database snapshots can contain this data. Consider it when granting access and retaining backups.
- Name checks and DNS history require Linux NFQUEUE. The agent opens queues automatically when inspection is first needed. No manual configuration or open network ports are required. Queue numbers are local to the agent network namespace.
- With a two-queue budget, heavy UDP DNS traffic can temporarily use both queues. The agent gives the first queue back when web traffic becomes busy and preserves DNS dispatch during active TCP DNS streams.
- The agent selects 1, 2, 4 or 8 queues based on available CPUs, GOMAXPROCS, MemAvailable and visible cgroup limits. The thresholds for 2, 4 and 8 queues are respectively 2, 4 and 8 CPUs and 192, 384 and 768 MiB of available memory. With normal memory pressure, retaining 2, 4 or 8 existing queues requires 64, 192 or 384 MiB respectively. Receive buffer requests total at most 32 MiB before kernel overhead. Smaller systems use a single queue. At startup with multiple queues, the first half handles HTTP/TLS and QUIC and the second half handles DNS.
- Queue numbers start at 31753. If an extra queue is busy at initial registration, the agent selects a smaller available set. If 31753 is unavailable, the agent cannot apply rules requiring inspection. Fields 6 and 7 in /proc/net/netfilter/nfnetlink_queue show queue overflow and netlink delivery drops.
- In automatic mode the agent checks load and resources during reconciliation, at most once per second. It grows to the available limit on an increase in drops, a backlog of at least 64 packets on any queue, or at least 12,000 packets/s on any queue. It halves the count after 15 seconds averaging below 2,000 packets/s per queue with every queue below 6,000 packets/s. Lower resource limits take effect without this delay. Incomplete queue statistics leave the current set in place.
- To handle simultaneous bursts, the agent counts distinct profiles with a parsed DNS question in the sampling interval. Subject to the resource budget, it keeps at least two queues for 33–64 profiles, four for 65–128, and eight for 129 or more. Multiple addresses belonging to a profile count once. Counting stops at 129 profiles. This leaves access rules and DNS validation limits unchanged.
- At first publication of inspection clients, automatic mode selects 1, 2, 4 or 8 pending DNS question partitions using the same resource thresholds. Explicit queue settings use one partition. Each partition holds at most 4,096 outstanding questions for up to 10 seconds. The client address selects a stable partition even when the queue count changes. This bounds the total at 32,768 entries. A full partition cannot evict other partitions' questions. The shared OpenVPN UDP and Shadowsocks listeners each request a 4 MiB receive buffer, subject to the host socket limit. The agent does not change host sysctls.
- With at least 129 active DNS profiles and eight queues, DNS can use all eight alongside web traffic. The active web mapping stays in place. Shared workers can add latency under overload. When activity subsides, the agent waits at least 15 seconds before returning to a separate DNS range if resources permit. Each queue reuses a single 128 KiB receive buffer in addition to kernel socket buffers. The agent checks packets individually and rejects truncated payloads.
- The agent starts workers before switching only the queue selection rules in one nftables transaction. Active HTTP/TLS or QUIC traffic keeps its range, so some workers may temporarily also handle DNS. Active DNS over TCP defers DNS remapping. Retired sockets close after two empty samples with no new arrivals and completion of deferred verdicts. If a switch fails, the agent retains workers until the previous rules are confirmed. Resizing requires no agent restart or VPN reconnection. A burst before the next sample or sustained overload can still cause loss.
- Existing explicit settings retain their behavior. `NETARO_PARALLEL_INSPECTION=yes` takes precedence and requires all eight queues 31753–31760. Otherwise `NETARO_SEPARATE_DNS_QUEUE=yes` requires two queues 31753–31754. An explicit `no` with neither option enabled selects one queue. Leave both variables unset for automatic sizing. Restrictions and accounting still apply after name checks.

## Choosing an AmneziaWG engine

For AmneziaWG 1.5 and 2.0 the agent advertises `kernel-awg` when `awg` and the `amneziawg` module are available. For 3.1 the agent also applies a test configuration to a temporary down interface with no peers and reads back the generated HeaderProtectionKey via `awg showconf`. The agent deletes the interface after the check. If this check fails, the agent does not offer the kernel engine for 3.1. The Go engine needs a verified image and TUN. On APT hosts, selecting `awg` starts `netaro-awg.service` during installation. `netaro update` checks the CLI and the on-disk module for the running kernel and retries setup if necessary. Go remains available on failure. See `journalctl -u netaro-awg` for details.

The installer checks the active `awg` executable separately from the module. If APT leaves it missing or older than `3.1.20260812`, Netaro verifies the pinned tools archive using SHA-256, builds the CLI and installs it at `/usr/local/bin/awg`. It keeps recognized current or newer releases. The agent still checks protocol support on the running module.

Under VPN server → Gateway engines → AmneziaWG, select the target engine next to the server. The agent restarts running servers automatically with a brief interruption. Stopped servers stay stopped. The `awg-engine` action changes only `KernelAWG`, preserving the server ID, key and port. If the new engine fails to start, the agent automatically restores the last working engine and reports the result in the panel. If both engines fail, the panel shows an error.

## Telegram backups

Enter a numeric backup chat ID in Telegram settings. Preserve the minus sign for groups. Clear the field to remove the recipient. The automatic backup password is stored with encrypted bot settings. An empty field retains the password. Without a password encryption uses the master key. Profile management bindings do not grant backup access. Request one delivery or confirm a schedule. Scheduling defaults to off.

`netaro.zip` contains encrypted `master.bin` and one encrypted `gateway-<ID>.bin` per registered gateway. ZIP filenames are visible. Store the key separately as it is excluded. Maximum size is 48 MiB with up to 64 gateways.

For combined backups set `NETARO_SHARE_BACKUP=yes` and `NETARO_BACKUP_KEY_FILE` on each agent. The master and participating gateways require the same private recovery key. Transfer it securely and restrict reading to the service. Enable sharing only within one trusted group. The key and archive together allow recovery of any included node's secrets. Agents default to no sharing. With a password the master re-encrypts gateway snapshots before packaging. The password alone restores that ZIP. Node key files are still needed during collection.

Agents check applied revisions every 30 seconds and publish only when the received revision is fully applied. They refresh on a revision change or after four minutes. The master accepts registered gateway snapshots over mTLS and checks certificates, epoch and revision. Wait for fresh snapshots after a master restart. Copies older than ten minutes are excluded. Before releasing the ZIP the master tests recovery in a private temporary directory. Missing current copies, failed recovery or revision conflicts prevent incomplete delivery.

In gateway backup settings open the master backup download and select the complete set. To restore, select the ZIP in the master field and leave gateways empty. Separate files also work. Recovery creates a new directory. Running services keep their existing data.

The first delivery is due after 24 hours or seven days. The master checks once per minute. Lost Telegram acknowledgment causes no automatic repeat for that period. Check the chat before manual retry. Re-enable scheduling after changing recipient, token or backup password, or restoring the database.

## Testing the AmneziaWG kernel module

`tests/awg-kernel.sh` needs local Linux arm64 images `netaro-xfrm-vm` and `netaro-local:awg`. It fetches `amnezia-vpn/amneziawg-linux-kernel-module` tag `v3.1.20261113-02`, verifies commit `63ed35de3d3f135b17e8eae0b84949e7700303be` and builds against guest kernel headers. Only disposable QEMU loads the module. The guest has no external NIC and runs its own Docker without the host socket.

For each of 1.5, 2.0 and 3.1 the test starts Go, switches to the kernel and returns to Go without separate stop and start commands. The client reconnects each time with its original profile. `soak` sends bursts of 50 packets of 1200 bytes for at least 150 seconds per kernel server. Between bursts the agent reapplies configuration and reports to the master. Each burst must be lossless.

## Testing Telegram delivery

`TestTelegramLiveBundle` creates a temporary master and two gateways, collects encrypted backups over mTLS and opens a local console for eight minutes. One document containing test data goes to Telegram. A temporary key is removed after testing. No live cluster data is used.

Build the console with `make frontend` first. Open the URL printed by the test and use the temporary password displayed next to it. Save the token and test chat ID in Telegram settings, request backup delivery and confirm the recipient. The test waits for this manual operation.

```sh
go test -tags live_telegram -count=1 -run '^TestTelegramLiveBundle$' -v ./internal/agent
```

Success means Telegram acknowledged the document. Check the chat before retrying a lost acknowledgment.

## Maintenance and exit settings

Gateway list sources include seven catalog URLs, four country templates and two ASN templates. Preserve `{cc}` and `{asn}` placeholders. For a subscription choose Country and enter a two-letter code or ASN and enter the autonomous system number. Set the cluster-wide refresh interval in whole hours. Zero disables automatic refresh.

Under **Cluster settings → History retention**, select **Configure retention**. Set DNS retention to 1–100 records per gateway, detailed traffic retention to 1–2160 hours and whether to record exit traffic. Changes apply with new reports.

Grouped WG and AWG exits support check intervals up to 300 seconds and 1–10 failed checks. Zero checks on each application. The threshold applies only after a successful check. An unreadable or mismatched key immediately removes an exit from consideration.

For console WARP registration read and accept the provider's terms. The provider receives the public key. Verify job completion on the gateway before changing configuration again. The master holds the private key in memory for transfer for two minutes and loses it on restart. If the gateway misses it, import or register again.

## Console administration

- In general cluster settings, edit the master DNS and select a preset or enter public IP addresses manually. The fallback server is optional. To restore system DNS, disable the fallback and clear the primary address.
- Both servers use the selected transport — UDP or TCP on port 53, DoT on 853, or DoH on 443 (POST to `/dns-query`). For DoT and DoH, specify each server’s certificate hostname or leave it blank to verify the certificate against the IP address. If the primary server is unavailable, the master retries with the fallback over the same transport. TLS failures never trigger a plaintext retry.
- Configure release channel and check interval under cluster maintenance. Zero disables automatic checks.
- Under VPN server DNS select the desired policy. With no existing policy, saving creates one with direct routing. To use another route create the policy under routing first.
- Save the Telegram token and choose a chat. Route messages and backups via a gateway WG, AWG or WARP exit or a SOCKS5 endpoint. The master uses unauthenticated SOCKS5 directly. Authenticated SOCKS5 runs through the gateway agent. The agent connects to `api.telegram.org:443` through the selected tunnel. The master establishes HTTPS. Direct fallback requires explicit opt-in and is possible only before TCP connects. Once transmission begins there is no direct replay. Send a test message first. Backups need a separate recipient and ready snapshot set.
- In address settings assign an inbound to profiles and distribute updated configurations. Choose a local interface address for outgoing traffic. Check new connections since existing conntrack entries may retain an earlier address.
- Request engine installation or updates only on agents with netaro-awg.service and reachable APT repositories. If amneziawg-dkms and amneziawg-tools packages are unavailable, the service installs dependencies and running kernel headers, checks GitHub source archive SHA-256 values, builds with DKMS and installs awg if missing. Secure Boot requires a trusted module signing key. When upgrading an existing agent verify the host has /opt/netaro/awg-install. Check installation status. Loaded modules are not replaced automatically. Plan reboot separately.
- Select normal agent shutdown behavior under diagnostics. A crash bypasses the shutdown handler.
- Run `netaro demo 18444` for isolated viewing. Startup prints the address and temporary password. Normal shutdown removes demo data.

Expand traffic by rule and popular destinations in profile traffic history. The bottom section shows actual IPs and directional volumes. DNS names are hints because multiple domains can share an IP. Counters cover the current rule load, include access attempts and expire independently by direction after 120 idle seconds. The master receives up to 1024 top records by volume per gateway. When full, new addresses wait for space while rule processing continues.
