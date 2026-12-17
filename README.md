# Netaro

Netaro manages AmneziaWG servers on Linux. The Go binary includes the web panel. [MIT license](LICENSE).

## Features

- Manage containerized AmneziaWG servers, VPN clients, profiles and `vpn://` links.
- Route IPv4 and IPv6 traffic by address or domain. Use AmneziaWG, WireGuard, Cloudflare WARP and SOCKS5 exits with failover and load balancing.
- Track traffic and set monthly quotas, expiration dates and rate limits.
- Protect administrator sign-ins with TOTP or passkeys. Create backups, receive notifications and manage clients through Telegram.

## Quick start

Use Debian 11+ or Ubuntu 22.04+ on amd64 or arm64 with Docker Engine, Docker Compose, systemd, nftables, iproute2, Python 3 and `/dev/net/tun`.

To install the latest release in `/opt/netaro`, run this on the first server with `curl`, `tar`, `jq` and `sha256sum` installed.

```sh
curl -fsSL https://github.com/wireguild/netaro/releases/latest/download/install.sh | sudo bash
```

If you already have the source tree, run this from its root instead.

```sh
sudo bash install.sh
```

Press Enter to create a panel with a local gateway. The installer configures HTTPS on TCP port 443 and requests a Let's Encrypt certificate.

- **Public IP** — Press Enter at the HTTPS prompt to use the detected address, or type the public IPv4 or IPv6 address yourself. Keep TCP port 443 reachable for validation and renewal.
- **Domain** — Enter a DNS name such as `panel.example.com` that points to the server. Keep TCP ports 80 and 443 reachable. Let's Encrypt uses port 80 for validation and renewal.

Choose an administrator password of at least 10 characters. **Move `data/cluster/recovery.key` to secure storage outside the installation.**

Open the HTTPS URL printed by the installer once the certificate is ready. Select **Overview → Add** to create your first client.

## Maintenance

The GitHub installer saves the update source in `netaro.conf`. Choose **Gateway settings → Maintenance → Update channel** for each gateway. **Stable** (default) checks published GitHub releases only and uses the bundled Linux binary for the gateway architecture. **Unstable** checks the latest commit on `master` and builds that exact revision on the server. Switching channels does not install an update. Select **Check for updates** and confirm the version. Staged updates require Stable on each gateway.

Automatic checks run every 24 hours by default. Choose a longer interval in whole hours in the same dialog. Manual checks restart the interval. For one minute after a check, all administrators on that gateway receive the cached result for the selected channel and a retry delay. Switching channels does not bypass this limit. The console links to available releases and lists differing gateway versions. For a mixed fleet, check any unreported versions first, select Stable on all gateways, then use staged updates and verify connectivity at each step.

Saving a channel with an empty `AWGR_REPO` selects `wireguild/netaro`. A configured repository takes precedence. The panel stores its channel in gateway settings. For manual GitHub installs, set `AWGR_CHANNEL=stable` or `AWGR_CHANNEL=unstable` explicitly. Older panels without a channel selector can upgrade once using the latest GitHub installer with `--update`.

From the installation directory, run `sudo bash install.sh` with `--info` to check status, `--restart` to restart services or `--update` to update them. Back up `netaro.conf` and `data/` before updating. The `--uninstall` option removes services and keeps the data.

```sh
docker compose -f build/compose.yml --project-directory . logs
```

## Documentation

- [Operations](docs/operations.md) covers HTTPS, gateway enrollment, AmneziaWG imports and recovery. See the [example configuration](netaro.conf.example) for settings.
- [Routing](docs/routing.md) explains subscriptions, exits, DNS and IPv6.
- [Server protection](docs/protection.md) covers firewall trials, SSH bans and emergency recovery.
- [Storage](docs/storage.md) explains SQLite migrations and rollback.

## Local demo and development

See the [Go architecture guide](docs/architecture.md) to trace a gateway operation or a routing change.

Install Go 1.27.5 or later and the [frontend prerequisites](frontend/README.md#development).

```sh
make deps
make build
./bin/netaro demo
```

Open the [local panel](http://127.0.0.1:8080/) and sign in with `netaro-demo`. Add `--traffic` to simulate traffic. The demo removes its temporary data on shutdown.

Check the embedded version with `./bin/netaro version`. Set it explicitly with `make build VERSION=v1.2.3` or `make docker VERSION=v1.2.3`. Local Go builds otherwise use Go module metadata. CI uses the tag or the full commit SHA. Release archives carry the tag in `build/VERSION`.

Run `make check` for the main checks and `make lint` for Go linting. See the [test guide](tests/README.md) for integration tests and benchmarks, the [panel API](docs/panel-api.md) for requests and live updates, and the [AmneziaWG module](kernel/amneziawg) for patches and licensing.

Pushing a new Git tag starts [Release](.github/workflows/release.yml). It publishes `install.sh`, `netaro.tar.gz` and `netaro.tar.gz.sha256` only after [Linux checks](.github/workflows/ci.yml) pass for the tagged commit.

To recover an incomplete release, open **Actions → Release → Run workflow** on the default branch and enter the existing tag. The workflow reruns Linux checks for that tag, checks existing files byte for byte and uploads only missing files. If a file differs, publication stops before any upload.
