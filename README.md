# Netaro

**English** · [Русский](README.ru.md)

Manage Linux VPN and proxy gateways from one HTTPS console. Run **WireGuard, AmneziaWG, OpenVPN, IKEv2, VLESS Reality and Shadowsocks** side by side. Give each device a separate profile per server and revoke one profile without disconnecting the others.

[Documentation](docs/README.md) · [Protocol requirements](docs/engines.md) · [Releases](https://github.com/wireguild/netaro/releases) · [MIT license](LICENSE)

The same executable runs in two roles. The **master** serves the console and API, stores the desired configuration and issues invitations. The **agent** runs on each gateway, applies routing rules, enforces quotas and reports usage. You can set limits per gateway or across gateways, configure DNS and outbound routes, and receive [Telegram alerts](docs/telegram-notifications.md).

## Try the console locally

With a [local build](#build-and-test), run the demo without installing a service or connecting a gateway.

```sh
bin/netaro demo 18444
```

Open the printed login URL and use the temporary password shown in the terminal. The demo listens only on `127.0.0.1`, uses sample data and removes its temporary directory on normal shutdown.

## Install on Linux

Use a clean Linux host (amd64 or arm64) with systemd. The default installation runs the panel and VPN gateway on the same host.

> **Start with a clean installation.** The installer refuses an occupied directory. Databases, configuration and backups from the previous cluster format are incompatible. Keep the old deployment intact on a separate host. Restrict the administration port to trusted administrators and gateways.

### Quick install on one host

On a clean Linux host with systemd, curl, tar and sha256sum, set `TAG` to the release you want to install. The example uses `v1.0.0`. Without a tag the installer selects the latest stable release.

```sh
set -o pipefail
TAG=v1.0.0
curl -q -fsSL "https://raw.githubusercontent.com/wireguild/netaro/$TAG/install.sh" | sudo bash -s -- --tag "$TAG"
```

The script downloads `netaro-install-linux-ARCH.tar.gz` with the prebuilt binary and engines for the host (amd64 or arm64), without Netaro sources. It verifies SHA-256 and removes temporary files after installation. With a terminal and no arguments, the installer opens a menu. Without a terminal, all engines are installed by default. For WireGuard only, append `--engines wireguard` after `--tag "$TAG"`. To enroll an agent with an invitation or verify the release manually, download the archive as described below.

### Install from source

Use `--source` to build Netaro and the panel on the host. Before building, the installer installs missing dependencies (Docker, Buildx, jq and system tools) from configured APT repositories and starts Docker if needed. If APT or the required packages are unavailable, install the dependencies manually. Set `URL`, then choose one command.

```bash
URL=https://raw.githubusercontent.com/wireguild/netaro/master/install.sh

# Specific tag
curl -q -fsSL "$URL" | sudo bash -s -- --source --tag v1.0.0-rc.5

# Current commit on the master branch
curl -q -fsSL "$URL" | sudo bash -s -- --source --master
```

The `--master` flag selects the branch. The positional argument `master` installs only the panel. For WireGuard only, append `--engines wireguard` after the version options. Both modes skip engine image builds. Other modes build all four images and install the selected engines.

### Verify the release

Download `netaro.tar.gz` and `netaro.tar.gz.sha256` from the [same release](https://github.com/wireguild/netaro/releases). On each host, run the following in the download directory. Continue only if the checksum passes.

```sh
sha256sum -c netaro.tar.gz.sha256 && tar -xzf netaro.tar.gz && cd netaro
```

### Install on one host

```sh
sudo ./install.sh
sudo systemctl status netaro.service netaro-agent.service
```

The installer starts the panel, creates a one-time invitation and registers the local gateway automatically. On APT-based hosts it installs missing tools. On other distributions install iproute2, nftables, wireguard-tools and curl first. Use `install.sh standalone LISTEN_IP:PORT` to choose another listener.

Run `./install.sh` as root without arguments. If you have only the script and no binary, it downloads the latest stable GitHub release after confirmation. Choose `1` for the panel and local gateway, enter a port or listen address (default `[::]:443`), choose IP or domain on port 443, then select engines. For example, `2` installs WireGuard alone and `3,4` adds AmneziaWG and Xray. Review the settings and enter `y`. Pressing Enter at the confirmation prompt cancels installation.

Press Enter at the engine prompt to install all engines. Non-interactive installs use the same default. WireGuard is always included. Select `awg` (AmneziaWG), `xray` (VLESS Reality and Shadowsocks), `pki` (OpenVPN and IKEv2) or `egress` (SOCKS5 and WARP). Use `--engines wireguard` for WireGuard alone.

Add engines from the same release archive. The `engines` command preserves other engines and enrollment. Restarting the gateway may briefly interrupt connections. The panel stays online.

```sh
sudo bash install.sh --engines awg,xray
sudo bash install.sh engines pki
sudo bash install.sh engines all
```

To add the local gateway to an existing master on the same host, run the following with the master's reachable loopback address. This starts only the agent service and leaves the existing master data and configuration in place.

```sh
sudo bash install.sh local-agent 127.0.0.1:443
```

### Start a dedicated master

For separate hosts, replace `10.0.0.10` with a master address reachable from the gateway and your workstation.

```sh
sudo bash install.sh master 10.0.0.10:443
sudo systemctl status netaro.service
```

### Run the installer again

Run `sudo netaro-setup` without arguments in a terminal. The menu opens without contacting GitHub and shows the installed version and host role. If the command name is already taken, run `sudo /opt/netaro/install.sh`.

- **1. Update Netaro.** Review the selected channel and confirm the update and service restart.
- **2. Manage gateway engines.** List engines, check for updates, add engines, or update or roll back one group or all groups. Use the same release archive to add engines. On a panel-only host, this option adds a local gateway instead.
- **3. Show panel URL.** On a panel host this prints the direct login URL with the current path. It never displays a password. An external reverse proxy may use a different address.
- **4. Reset admin password.** Type `RESET`. The installer stops a running panel, changes the password and starts the service again. All sessions end. Two-factor settings and passkeys stay unchanged. Save the new password when it appears, as it is shown only once. Update Netaro first if the installed version lacks this command.
- **5. Panel HTTPS.** Select an IP or domain and confirm the panel restart. This ends current sessions and preserves the login path and password. If Cloudflare or an external ACME helper already manages renewals, review the HTTPS settings in the panel first.
- **6. Restore admin panel access for a VPN user.** Run `sudo netaro-setup` on the panel host over SSH or from the server console. Choose `6`. The menu lists 15 users per page with active VPN profiles and no panel permission. Enter `/name` or `/partial-ID` to search, `/` to reset, and `n` or `p` to change pages. Enter a user number, verify the name and ID and confirm with `y`. Services stay online and the password stays unchanged.
- **7. Uninstall Netaro** (3 on a gateway-only host). Type `DELETE` to remove local services, settings and data.
- **0 or Enter.** Exit the main menu or return from a submenu.

### Independent engine updates

Select a group on the gateway engines page and confirm the operation. The same operations are available on the gateway host.

```sh
sudo netaro engines list
sudo netaro engines check
sudo netaro engines update xray
sudo netaro engines update all
sudo netaro engines rollback xray
```

Groups are `awg` (AmneziaWG Go), `xray` (VLESS and Shadowsocks), `pki` (OpenVPN and IKEv2), and `egress` (sing-box). Versions use image IDs. Omitting the group selects all installed groups. Rollback swaps the previous and current images. Kernel modules are managed separately.

Once a day the gateway checks AmneziaWG Go and Tools tags, stable Xray and sing-box releases on GitHub, and Alpine packages for OpenVPN and strongSwan. The panel shows installed and upstream versions. Installation is explicit. The gateway builds images locally with Docker and needs access to upstream repositories, build support and disk space. The Netaro binary stays unchanged.

Verification uses SHA-256 for Xray and sing-box, exact Git commits for AmneziaWG, and signed Alpine packages. The updater checks platform, executable startup and protocol support. Restarting the agent may briefly interrupt service. It attempts rollback if the service or previously running containers fail to recover. Netaro upgrades retain independently installed images.

### Update a systemd host

Open Netaro updates in the panel. Stable selects the highest stable SemVer release. Unstable also includes prereleases. To build from a branch, enable **Build from source** under Unstable and select a branch (default `master`). The panel shares its setting with the master CLI. A separate agent stores its own choice. Changing the channel does not install an update.

When upgrading from an older version, a saved `unstable` setting without a branch becomes `unstable:master` to preserve source builds. To switch to prebuilt releases including previews, run `sudo netaro update channel unstable`.

```sh
sudo netaro update channel
sudo netaro update channel stable
sudo netaro update channel unstable
sudo netaro update channel unstable refactoring
sudo netaro update
```

Use `sudo netaro update stable` or `sudo netaro update unstable` for a one-time GitHub release update. The updater checks SHA-256 and skips older releases. Use `sudo netaro update unstable master` to build from source, replacing `master` with another trusted branch if needed. Source builds require Git, curl and Docker Buildx and retain verified engine images.

The command fetches the package once and runs its `scripts/apply-update.sh` under the same lock. New installation steps take effect during that run. Packages without this file are rejected before any components are replaced.

For a trusted local archive, run `sudo netaro update ./netaro.tar.gz` with `netaro.tar.gz.sha256` alongside it. The updater replaces the scripts in `/opt/netaro/scripts/` together with the binary and attempts to restore them on failure.

If the host lacks `/opt/netaro/scripts/update.sh`, verify the new release checksum and extract the archive as described above. From the extracted `netaro/` directory, run `sudo bash -p scripts/update.sh ../netaro.tar.gz`. This upgrades the existing installation and installs all three scripts. Use `sudo netaro update` for subsequent upgrades.

The command updates the panel, local services and selected engines. It checks protocol availability before restarting, preserves settings and keeps unselected engines disabled. Expect a brief interruption. On startup failure it attempts to restore binaries, engine settings and image tags. Back up your data first because rollback does not restore databases.

### Uninstall from a systemd host

Run `sudo netaro uninstall` and type `DELETE`. For automation use `sudo netaro uninstall --yes`. This removes local Netaro services, gateway network resources, the master service account and all of `/opt/netaro`, including keys, settings and backups stored there. System packages and external backups are retained. Run `sudo bash install.sh` from the extracted release for a fresh installation.

### Sign in

The installer creates the `netaro` system user and refuses an existing account of that name. By default the master listens on all interfaces over HTTPS on port 443. To limit where it listens, pass an explicit address such as `127.0.0.1:8443`. The master accepts port 443 or ports from 1024 to 65535.

On port 443, the installer offers two HTTPS options. Netaro requests and renews a Let's Encrypt certificate for the selected address.

- **1. Server IP.** Netaro detects a public address automatically. Without one, installation falls back to the internal certificate for `netaro.internal`.
- **2. Domain name.** Point any DNS A and AAAA records at the server. Enter a hostname without a scheme or port, such as `panel.example.org`, and confirm the terms. For unattended installation from an archive after accepting the terms, use `sudo ./install.sh --panel-domain panel.example.org --engines all standalone`.

Both options require inbound TCP/443 to reach Netaro without TLS termination at an intermediary. On other ports the installer uses the internal certificate. Open the `Panel URL` printed by the installer, including the random 10-character path, and enter the password shown once. If issuance is pending, wait for trusted HTTPS. Netaro retries automatically on failure.

#### Domain checks and existing certificates

Before ordering a certificate, Netaro checks every A and AAAA address returned by the system resolver against the public interfaces served by the panel listener. The installer shows mismatched addresses or suggests a record if none exist. Press Enter to retry, 2 to change the domain, 3 to use an available server IP, or 0 to cancel. Option 4 lets you skip the local check after confirmation, even when addresses differ or DNS records are missing. This applies only to the first order. Let’s Encrypt still validates the domain. Retries and renewals check DNS again. Behind NAT or a proxy without a local public address, use [another validation method](docs/operations.md#console-certificate-issuance).

The installer looks for the domain certificate in `/etc/letsencrypt/live/` and `/root/.acme.sh/`. You can also enter absolute paths to a leaf-first PEM chain and unencrypted private key. The panel requires a current, trusted ECDSA P-384 certificate with an ECDSA SHA-384 signature for this domain. Netaro encrypts the imported key and schedules renewal. The original files and external renewal client are left untouched.

For unattended import, set `NETARO_PANEL_CHAIN` and `NETARO_PANEL_KEY` to absolute file paths. If a compatible certificate is found without explicit paths, unattended installation stops before ordering a duplicate. Uninstalling Netaro deletes its internal certificate store.

#### Sign in with the internal certificate

On your workstation, map `netaro.internal` to the master's private IP. Copy the public certificate `/opt/netaro/master/master.pem` over a trusted channel. Set `PANEL_PATH` to the random 10-character path segment saved in `/opt/netaro/master/panel.path`.

```sh
curl --cacert master.pem "https://netaro.internal/${PANEL_PATH}/login"
```

Trust the verified certificate in a browser with WebCrypto Ed25519 and IndexedDB support. Open that login URL and enter the password shown once in the terminal at the end of installation. No username is required. Keep the master's private identity file on the host. For a publicly trusted certificate on your own domain, follow the [console certificate setup](docs/operations.md#console-certificate-issuance).

### Enroll a separate gateway

The single-host installation already enrolls its local gateway.

Install iproute2, nftables and wireguard-tools on the gateway. The installer checks for `ip`, `nft` and `wg` regardless of the protocols you plan to use. Enable IP forwarding for the address families you use and kernel support for WireGuard if you run it. Check the [engine requirements](docs/engines.md) before enabling other protocols.

On the master, create a single-use invitation when the gateway is ready.

```sh
umask 077
sudo -u netaro /opt/netaro/netaro invite /opt/netaro/master > invitation
```

Transfer `invitation` securely to the gateway. From its extracted release directory, enroll within **10 minutes**.

```sh
sudo bash install.sh agent 10.0.0.10:443 < invitation
sudo systemctl status netaro.service
```

The agent runs as root. The installer loads selected images from the release archive and configures the agent. On APT systems it installs missing dependencies, including Docker for container engines.

In `agent` and `local-agent` modes, the gateway initializes its local database before publishing `identity`. If enrollment stops after that, the installer keeps the gateway directory and unit. Only retry `netaro join` if local initialization succeeded and registration is still incomplete. Use the same directory and original invitation. The local-agent installer keeps the invitation in `/opt/netaro/gateway/invitation` until registration succeeds. After a successful join remove that file and enable `netaro-agent.service` (or `netaro.service` on a dedicated agent).

Older versions could write `identity` before the database was ready. If the directory is incomplete or damaged, preserve it for recovery. Do not delete it or reinitialize the database.

### Issue the first profile

Check that the gateway reports its capabilities in the console. Configure a routing policy and start a server supported by the gateway. Under **Users**, select **Add user**. Enter a name, keep **Add a device and issue a profile** checked, and select a server. The device and profile default to the user’s name. For an existing user, select **Profiles** → **Issue profile**. Wait for the agent to confirm the change before downloading the profile. Share it only with the device owner.

### Access the panel over VPN

VPN access to the panel is off by default. Open **Users**, select a user and choose **Admin panel access** from the actions menu. The permission covers all current and future tunnel profiles on every managed gateway across all of that user’s devices. Clear the checkbox to revoke access. Each gateway applies changes on its next successful sync without reissuing profiles. Update the master and agents before enabling access.

If you lock yourself out, use option 6 in `sudo netaro-setup` on the panel host.

The exception applies even under strict routing policies. It grants no administrator privileges. Panel authentication, quotas and profile expiry still apply.

The local gateway matches the panel HTTPS listener. Remote gateways match the TCP endpoint used for agent sync and the public addresses covered by the panel listener on the master host at startup. Other tunnel users cannot reach these endpoints through the gateway even with direct internet access enabled. The client must route the panel address through the tunnel. Separate reverse proxies, other addresses, proxy profiles and direct access outside the VPN are outside this rule.

New AWG 3.1 client exports default to MTU 1280. Update existing client files separately. Explicit client and imported profile MTUs take precedence.

## Run the master with Docker Compose

From the repository root, initialize the named volume once, then start the master. Run agents directly on Linux.

```sh
docker compose -f build/compose.yml --project-directory . build master
docker compose -f build/compose.yml --project-directory . run --rm master init /data/master
docker compose -f build/compose.yml --project-directory . up -d master
```

Compose publishes TCP/443. Set `NETARO_LISTEN` to change the binding, for example `127.0.0.1:443`. A master on a private Docker network uses its internal certificate. Read the login path from `/data/master/panel.path` inside the container.

### Check latency on a standard Docker volume

Run `tests/docker-latency.sh` from the repository root with a local Docker daemon and at least six CPUs available to Docker. The script builds the Linux test binaries first, then uses a disposable local volume. It checks recovery after writer exit, times 5,000 durable commits and runs five minutes of mixed API traffic (16,000 GETs and 2,000 POSTs). A missing counter or any latency of one second or more fails the check. The production database is never mounted.

Compare runs while the host is quiet and while the usual background jobs run. `POST-http-max-us` measures the request itself. `POST-max-us` also includes the wait for earlier revisions. `POST-backlog-max-us` measures the longest wait for an earlier revision. `POST-dispatch-max-us` measures the longest remaining delay before dispatch once both the scheduled time and the previous response have passed. The maxima can occur on different requests. For POSTs still in flight after 250 ms, the script also measures a separate file sync on the same volume (`probe-max-us`). This diagnostic adds I/O only during slow requests. A storage stall can delay multiple revisions because each write waits for a successful commit. If delays coincide with a bulk job, reschedule or rate-limit that job and repeat the check on the same host. Keep `synchronous=FULL` enabled.

### Sharing the Docker disk with a batch writer

Two local volumes in OrbStack can share one Btrfs filesystem. In a stress test with concurrent scattered writes, the master waited for Btrfs metadata reservations and transaction commits while a separate container wrote to its own volume. A second volume alone did not isolate the master.

Check `orbctl config get data.discard`. For stalls during deletion of fragmented files or volumes, OrbStack 2.3.2 supports asynchronous discard. This batches the return of freed space to macOS. Leave spare disk space. SQLite WAL and `synchronous=FULL` are unchanged.

1. With the default `sync` setting, run `make orbstack-discard-async` to configure `async` globally. This target never restarts OrbStack and leaves `off` untouched.
2. Restart OrbStack in a maintenance window. This interrupts **all containers and virtual machines**. Run `tests/docker-latency.sh --require-async-discard` to repeat the workload. It fails before the benchmarks if the live volume lacks `discard=async`.
3. To roll back, run `orbctl config set data.discard sync` and restart during maintenance.

This targets block reclamation only. Stalls also occurred when no discard completed and a native macOS sync was slow. Schedule large writes and volume cleanup away from latency-sensitive periods. CPU and IOPS limits on a competing job did not reliably prevent stalls in repeated tests.

To reproduce on an isolated test host, run `tests/docker-latency.sh`. Once `BenchmarkAPIMixed` starts, run `docker compose -f tests/volume-pressure/compose.yml run --rm writer` in another terminal. The test writes 1.25 GiB across sparse files on a disposable volume. With limited free space, set `NETARO_PRESSURE_MIB=256` for a 256 MiB run. Use the same size for both runs. Repeat with `NETARO_BACKGROUND_CPUS=6` for comparison on a host with at least six cores. The higher limit can stall other users of the Docker disk. Compare the job runtime and the API counters. The probe reports timer lag, file write and sync separately.

### Dedicated disk for the master

With SQLite WAL and `synchronous=FULL`, a write waits for the storage device to sync the journal. If the Docker volume stalls during sync, use a separate persistent local disk with reliable file locking, shared memory and durable sync. Another volume on the same busy device may have the same stalls. Avoid network shares and RAM disks.

For a **new installation**, build the image as above. On the Docker host, create a private directory on the mounted disk, writable by UID/GID 10001. Use both Compose files for every command with this installation.

```sh
export NETARO_DATA_DIR=/mnt/ssd/netaro
docker compose -f build/compose.yml -f build/compose.storage.yml --project-directory . run --rm master init /data/master
docker compose -f build/compose.yml -f build/compose.storage.yml --project-directory . up -d master
```

For an **existing installation**, stop the master first. Back up and copy the entire contents of `/data`, including `master/` and any WAL files, preserving ownership and permissions. Verify the copy and mount before running only the `up` command above. Keep the original volume until recovery is verified. Omitting the override selects the original volume.

To compare disks, run this from the source tree in the same Linux environment as the master. Use an existing writable scratch directory on each mount. Compare `p99-commit-us`, `max-commit-us` and `commits-at-least-1s` under similar load.

```sh
TMPDIR=/mnt/ssd/probe go test -tags nofrontend ./internal/nodestore -run '^TestMasterCommitRecovery$' -bench '^BenchmarkMasterCommit$' -benchtime 5000x -count=1
```

## Build and test

Use the Go version in [go.mod](go.mod) and the Node.js and pnpm versions in [frontend/package.json](frontend/package.json).

```sh
make build
bin/netaro --help
```

`make build` embeds the [React console](frontend/README.md) in the executable. To install a local Linux build on a clean host, run `sudo NETARO_BINARY="$PWD/bin/netaro" bash install.sh --engines wireguard`.

Run `make frontend` before using `go build ./cmd/netaro` or `go test ./...` directly. Go embeds the panel by default. To omit it, run `go build -tags nofrontend ./cmd/netaro`. Both `make test` and `make check` work without Node.js.

- `make check` runs Go vet, race tests, installer checks and Compose validation.
- `make test-ui` builds and tests the console and checks profile downloads.
- `make integration` prepares the images and QEMU guest automatically on an isolated host. See the [test guide](tests/README.md) for prerequisites, browser tests and live checks.

See [architecture](docs/architecture.md) for synchronization and failure handling, [operations](docs/operations.md) for backups and recovery, and [distribution](docs/distribution.md) for release contents.

### Local engine builds

For a full Linux build with Docker, jq and SHA-256, use the target architecture below. The agent embeds the image allowlist at compile time.

```sh
arch=amd64
bash build/engines.sh "$arch"
GOOS=linux GOARCH="$arch" make build
cp bin/netaro "build/release-bin/netaro-linux-$arch"
sudo bash install.sh
```
