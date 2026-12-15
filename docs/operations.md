# Operate a Netaro panel

## Install and connect gateways

1. Run `sudo bash install.sh` on the first server. Press Enter to create a panel. Enter a domain or press Enter again to use the detected public IP, then choose an administrator password. Behind NAT, enter the public IP manually if needed. For unattended installation, set `NETARO_PASSWORD_FILE` and optionally `NETARO_ACME_DOMAIN` to a domain or public IP. Without either a detected or supplied address, setup stops. The installer preserves a customized `netaro.conf`.
2. Move `data/cluster/recovery.key` to secure storage outside the installation. Keep it separate from every gateway.
3. Sign in using the panel path printed by the installer. From the installation directory, run `sudo data/bin/netaro cluster panel-path --data data/cluster` to retrieve it. Its own gateway is already registered. Use **Overview → Add** to create clients, exits and users or invite gateways.
4. Verify that the new gateway can reach the panel over HTTPS. Fresh panels use port 443 with TLS-ALPN-01 for IP certificates or HTTP-01 on port 80 for domains. Keep the validation port reachable for renewal. The connection must preserve client TLS certificates.
5. On the master, select **Gateways → Invite gateway**. Enter a name and copy the link. The invitation expires after 10 minutes and can be used once. Treat the entire link as a secret.
6. On the new server, run `sudo bash install.sh` from the Netaro directory. Paste the entire link at the first prompt, which hides the input. The same link works at the `--join` prompt. If the link uses a local HTTP address, the installer asks for a reachable HTTPS address. For unattended enrollment, run with `--join` and set `NETARO_MASTER_URL` and `NETARO_INVITE_FILE`. If the gateway uses a private CA, set `NETARO_CA_FILE` to the trusted PEM file.
7. Check that the new gateway comes online alongside the first one. Select it to manage clients and settings. The managed server runs no separate admin panel.

For a public IP certificate, select **HTTP-01 (80)** or **TLS-ALPN-01 (443)** in the HTTPS certificate settings. To bootstrap a panel with TLS-ALPN-01, set `ACME_CHALLENGE=tls-alpn-01` and expose its HTTPS listener on public TCP port 443. For a separate cluster master, choose TLS-ALPN-01 during installation or set `NETARO_ACME_CHALLENGE=tls-alpn-01`. New masters using this mode publish HTTPS on port 443 by default. If an external load balancer handles that port, it must pass the original TLS connection through to Netaro so the ACME handshake and gateway client certificates reach the same listener.

### Change the master address on an enrolled gateway

Bring up the same cluster at its new HTTPS origin with a certificate valid for that address. From the Netaro installation directory on each gateway, run:

```sh
sudo data/bin/netaro cluster set-master --data data/cluster --master https://panel.example.com
```

The command uses the gateway's existing key to verify its registration at the new address. It saves the address only after the master accepts the gateway and reports the same cluster ID and a current generation. The running VPN manager then reconnects its agent using the new address while the VPN continues serving traffic. If the certificate authority changes, pass `--ca /path/to/ca-bundle.pem`. By default the gateway keeps its existing trust configuration. Once the gateway uses a DNS name, future moves can keep the same HTTPS origin and update DNS.

### Existing installations

Back up `data/` and `netaro.conf` before updating. An update of a legacy standalone router migrates its administrator settings and registers the existing gateway. Sign in again and store the recovery key separately. On the first start after this update, Netaro assigns a random panel path to existing installations. The update prints the path. On a separate controller, retrieve it with `sudo docker compose -f build/compose.yml --profile master exec -T master netaro cluster panel-path`. Use the recovery procedure below for an existing master handover.

### Import an AmneziaWG server

To migrate an existing AmneziaWG server, stop it and set `NETARO_AWG_IMPORT_FILE` to its `.conf` path. If the stopped container already uses the name `amnezia-awg2`, free that name first. The import preserves the server key, interface settings and peers. Make subsequent changes in Netaro.

The initial UDP port defaults to `51820`. Set `NETARO_AWG_PORT` to change it.

## Local configuration

Edit `netaro.conf` or the file passed to `--config`. To reload settings without restarting, run `docker kill --signal=HUP netaro` with Compose or `kill -HUP <PID>` for a standalone process. Restart the node if you change the data directory or managed AWG server.

### Telegram WebApp

Enable Telegram in the panel. Use a publicly reachable HTTPS address with a trusted certificate. Notifications and encrypted backups can still go to a group. For interactive access, open the bot in a private chat and press **Start**, then **Open Netaro**. The chat menu opens the same WebApp. Chat commands and interactive bot cards have been removed.

- **Administrator**. Enable the admin panel in Telegram and specify the administrator’s private chat ID. You may leave it blank if that private chat already receives notifications. Telegram opens the existing Netaro panel. Sign in with your normal panel credentials and any configured second factor. The panel retains its normal session and permission checks.
- **Client**. Enable the client portal and open a bot invitation. The WebApp uses the same page as a client’s personal link, including traffic, limits, QR code and configuration. It can switch between up to 12 linked profiles per gateway. Revoking a personal link removes access to that profile. Reopen the WebApp if the Telegram launch data expires after 30 minutes.

The administrator role takes precedence. Telegram launch data identifies the destination and never grants a panel session. The standalone launch URL is `/s/mini`. In a cluster, update the master and then each gateway. Configure the public URL on the master. Each gateway uses its own bot and opens `/s/<gateway-id>.mini` on the master. The master routes the request to the selected gateway and opens the cluster panel with that gateway selected for administrators.

A reverse proxy must forward the panel path and `/s/`, including streaming responses and the `X-Telegram-Init-Data` header. Keep this header out of logs.

## Check a router after a restart

Run these commands on the router.

```sh
sudo bash install.sh --info
sudo docker compose -f build/compose.yml --project-directory . logs --tail 100
```

The boot service runs before Docker. The managed AWG container loads startup rules from `data/node.sqlite` before it accepts VPN traffic. If startup fails, check the AWG logs for a missing configuration or a failure to apply the rules.

A node can keep serving VPN traffic with its last applied policy while the master is offline. The master may show cached data during a disconnect. After the node reconnects, check the operation result before repeating a change.

### Exit availability checks

Select a gateway in the panel and open **Server → Engine and resources → Exit health checks**. Set the interval in seconds and the number of consecutive failed probes before failover. Each gateway saves its own overrides and applies them on its next routing cycle. Clear a field to use the gateway configuration.

The gateway can also set deployment defaults in its local `netaro.conf` with `EXIT_CHECK_INTERVAL` and `EXIT_FAILURE_THRESHOLD`. For example, use `EXIT_CHECK_INTERVAL=15` and `EXIT_FAILURE_THRESHOLD=2` to apply the same settings to tunnel and SOCKS5 exits. With both sources omitted, the probe interval is 60 seconds. SOCKS5 retries after 6 seconds following the first failure. The default failure threshold is 3 for tunnels with previously verified Internet access and 2 for SOCKS5. The gateway applies probe results on its routing cycle, controlled by `RECONCILE_INTERVAL`. A successful probe clears the failure count. Tunnel handshake freshness and the separate SOCKS5 UDP capability check use their own timing.

## Recover the shared panel

When the former master cannot resume service, run recovery on an enrolled gateway.

1. Stop or isolate the former master. Keep it isolated throughout recovery. Two active masters can accept conflicting changes.
2. Locate the recovery key and choose a node with a recent replica. To supply an exported replica, set `NETARO_REPLICA_FILE` to its path in the installer environment.
3. On the selected node, run `sudo env NETARO_OLD_MASTER_ISOLATED=yes bash install.sh --promote`. Configure HTTPS and supply the recovery key when prompted. For emergency promotion from local state, supply a new administrator password.
4. Verify the shared panel address, sign in and check the gateway list. Review pending operations before submitting more changes.

For unattended promotion, the installer accepts `NETARO_RECOVERY_FILE` and `NETARO_RECOVERY_PASSWORD_FILE`. The isolation flag records your confirmation. It does not stop the old master.

Before returning the former master as a node, move any remaining `data/cluster/recovery.key` out of the installation. Create an invitation on the new master. Run `sudo bash install.sh --demote` on the former master and supply the new address and invitation.

See the [installer](../installer/cluster.sh) for role checks and the [recovery implementation](../internal/cluster/recovery.go) for replica handling.
