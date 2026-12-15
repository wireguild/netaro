# Netaro

Netaro manages AmneziaWG servers on Linux. The Go binary includes the web panel. [MIT license](LICENSE).

## Features

- Manage containerized AmneziaWG servers, VPN clients, profiles and `vpn://` links.
- Route IPv4 and IPv6 traffic by address or domain. Use AmneziaWG, WireGuard, Cloudflare WARP and SOCKS5 exits with failover and load balancing.
- Track traffic and set monthly quotas, expiration dates and rate limits.
- Protect administrator sign-ins with TOTP or passkeys. Create backups, receive notifications and manage clients through Telegram.

## Quick start

Use Debian 11+ or Ubuntu 22.04+ on amd64 or arm64 with Docker Engine, Docker Compose, systemd, nftables and `/dev/net/tun`.

To install the latest release in `/opt/netaro`, run this on the first server with `curl`, `tar`, `jq` and `sha256sum` installed.

```sh
curl -fsSL https://github.com/wireguild/netaro/releases/latest/download/install.sh | sudo bash
```

If you already have the source tree, run this from its root instead.

```sh
sudo bash install.sh
```

Press Enter to create a panel with a local gateway. Choose an administrator password of at least 10 characters. **Move `data/cluster/recovery.key` to secure storage outside the installation.**

The panel listens on the server’s loopback interface. To access it from your computer, open an SSH tunnel and keep it running.

```sh
ssh -N -L 8080:127.0.0.1:8080 user@server
```

Open `http://127.0.0.1:8080/<panel-path>/` using the path printed by the installer. Select **Overview → Add** to create your first client.

## Maintenance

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

Install Go 1.27.5 or later and the [frontend prerequisites](frontend/README.md#development).

```sh
make deps
make build
./bin/netaro demo
```

Open the [local panel](http://127.0.0.1:8080/) and sign in with `netaro-demo`. Add `--traffic` to simulate traffic. The demo removes its temporary data on shutdown.

Run `make check` for the main checks and `make lint` for Go linting. See the [test guide](tests/README.md) for integration tests and benchmarks, the [panel API](docs/panel-api.md) for requests and live updates, and the [AmneziaWG module](kernel/amneziawg) for patches and licensing.

Pushing a new Git tag [publishes](.github/workflows/release.yml) `install.sh`, `netaro.tar.gz` and `netaro.tar.gz.sha256` to GitHub Releases.
