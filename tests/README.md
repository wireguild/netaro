# Netaro tests

**English** · [Русский](README.ru.md)

Run these commands from the repository root. `make check` runs without the panel, even when `frontend/dist/` exists. To run Go tests with the panel, run `make frontend` and then `go test ./...`.

- `make check` runs Go vet, all Go tests with the race detector, the clean installer tests, and Compose validation.
- `make test-ui` checks the embedded panel and profile downloads.
- `make docker && bash tests/control.sh netaro:ci` checks registration, backup and role isolation in Docker.
- `make integration` builds the master image, runs the control checks and exercises IPv4 and IPv6, the VPN engines, proxies, Linux networking and guest reboot.

The same run includes three mandatory tests. They require cgroup v2 with swap accounting and an unused `198.18.5.0/24` subnet.

- `TestLiveCatalogGateway` applies lists individually and together. It uses three small built-in lists by default. To exercise the full catalog, set `NETARO_CATALOG_FILES` to the directory of normalized `*.entries` files produced by [TestCatalogFiles](../internal/master/catalog_files_internal_test.go).
- `TestLiveMemoryBudget` exercises 256, 512 and 1024 MiB limits without swap. An OOM event fails the run.
- `TestLivePanel` tests UDP DNS, DoT and DoH both directly and through a WireGuard exit.

Run `make integration` from a clean clone on an isolated host. Use Go and Linux Docker of the same architecture (amd64 or arm64), Compose v2, Bash 4+, curl, tar and sha256sum. The host needs network access to GitHub, container registries and build dependencies. Docker must support IPv6, WireGuard, nftables, NET_ADMIN and /dev/net/tun.

The default run downloads the [v1.0.0-rc.12 installer](https://github.com/wireguild/netaro/releases/tag/v1.0.0-rc.12) to a temporary directory, verifies its SHA-256 before extraction and checks the four archives and the release manifest. It loads missing `netaro-engine:<engine>-<arch>` images and checks their platform and IDs. A conflicting tag stops the run. The verified linker input applies only to the host integration tests.

The runner fetches nginx by digest, builds the XFRM guest image and uses Docker for QEMU if the host lacks the emulator or qemu-img. The installer, manifest and temporary image tags are removed on exit. Docker keeps the engine images and nginx for reuse.

For individual scripts or local builds, see the [operations guide](../docs/operations.md#reproducing-tests).

For trusted local builds of Xray, PKI and egress, run `NETARO_TEST_LOCAL_BUILDS=yes make integration`. This selects the local fixture IDs for this run only. Use plain `make integration` to test against the release pins. For a trusted local AWG build, run `NETARO_TEST_LOCAL_BUILDS=yes NETARO_TEST_AWG_TAG=netaro-local:awg make integration`. The tests verify the image ID against the specified tag.

## Docker volume latency

Run `tests/docker-latency.sh --require-async-discard` on an isolated host. Each run checks recovery and 5,000 durable commits before serving 16,000 GETs and 2,000 POSTs over five minutes. For a competing writer, run this three times in a second terminal during `BenchmarkAPIMixed`. Change only the writer's CPU limit between comparisons.

```sh
NETARO_PRESSURE_MIB=256 NETARO_BACKGROUND_CPUS=0.03 docker compose -f tests/volume-pressure/compose.yml run --rm writer
```

Observed on revision `44e4006`, OrbStack 2.3.2, Linux arm64, local Btrfs volumes, WAL and FULL, with 80–88 GiB free on the host. One run per condition, in this order.

- Writer at 6 CPUs, about 30 s between batches. Maximum HTTP POST 755 ms. Three operations exceeded a second including the queue (maximum 1,178 ms), so the latency check failed.
- No synthetic writer. Maximum HTTP POST 371 ms, 373 ms including the queue.
- Writer at 0.03 CPU, about 6 s between batches. Maximum HTTP POST 57 ms, 59 ms including the queue. Each batch took 13–16 s versus 1–1.5 s at 6 CPUs.

The operator waits for the previous revision. Keep both latency counters when comparing runs. Other host workloads and batch timing varied. These observations cannot establish a minimum free-space requirement or guarantee a latency bound.

## Browser acceptance

Run `bash tests/console.sh netaro:ci` with a built master image, the local `netaro-phase0` gateway fixture, Node.js, OpenSSL and Chrome. Set `CHROME` to override the executable. The test creates a temporary network, database and browser profile, registers a gateway, checks desktop and mobile layouts, creates a user, device, policy, WireGuard server and profile, and verifies that the profile becomes downloadable. It removes its containers and browser profile on exit.

The populated walk exercises the console at 1440 and 390 CSS pixels. It changes access and quotas, rotates and revokes a profile, and deletes resources on the disposable master. The protocol editor matrix substitutes capability reports in Chrome, checks required fields and cancels the dialogs. Actual engine execution is covered separately by the Linux tests. A route visit or canceled dialog does not establish that every operation succeeded.

### Directory loading and quick search

Use a separate Chrome profile with a local debugging port. The test injects a synthetic master response into a new tab. The embedded Go handler serves JS, CSS and fonts on loopback. Set `CHROME` to the browser executable.

```sh
pnpm --dir frontend run build
out=$(mktemp -d)
go build -o "$out/server" tests/testdata/console_perf.go
"$CHROME" --headless --disable-background-networking --no-first-run --no-default-browser-check --user-data-dir="$out/profile" --remote-debugging-port=0 --no-proxy-server about:blank >"$out/chrome.log" 2>&1 &
pid=$!
while [ ! -s "$out/profile/DevToolsActivePort" ]; do kill -0 "$pid" || break; sleep 0.1; done
export NETARO_TEST_BROWSER=$(head -1 "$out/profile/DevToolsActivePort")
node tests/console_perf.mjs "$out/server" 500 > "$out/normal.jsonl"
SLOW=1 node tests/console_perf.mjs "$out/server" 500 > "$out/slow.jsonl"
node tests/console_perf.mjs "$out/server" 500 "$out/profiled" > "$out/diagnostic.jsonl"
kill "$pid"
```

Each run measures the first and repeat visit. `load.ready` measures two frames past the first row appearing. `times` lists search open, filter and close durations in milliseconds. `SLOW=1` applies 4× CPU throttling, 60 ms latency and 5 Mbps download. The third argument enables profiling and memory cycles. Compare timings without profiling, alternating builds with the same directory size.

## Integration checks

- `NETARO_LIVE_RELEASE=yes bash tests/console.sh netaro:ci` requires access to the public GitHub release API from the master. It checks the response and the rendered release link.
- `go test -tags nofrontend,live_dns -count=1 -run '^TestPublicResolvers$' ./internal/agent` sends A queries for example.org to Cloudflare and Google over DoH and DoT with the agent's certificate checks.
- `NETARO_TEST_LOCAL_BUILDS=yes bash tests/dual-stack.sh` selects the local Docker test fixtures. By default, only the Xray, PKI and egress tests replace their image pins after verifying the local tags. Without `NETARO_TEST_AWG_TAG`, AWG requires a permitted image ID under `netaro-local:awg`. Production pins remain unchanged.
- `bash tests/awg-kernel.sh` runs the kernel switch test in a guest. For a trusted local AWG build use `NETARO_TEST_LOCAL_BUILDS=yes NETARO_TEST_AWG_TAG=netaro-local:awg bash tests/awg-kernel.sh`. `bash tests/awg-dkms.sh` checks installation in a separate guest. `bash tests/acme-nginx.sh` checks HTTP-01 publication and cleanup locally.
- Run `make frontend` first. The command `go test -tags live_telegram -v -count=1 -run '^TestTelegramLiveBundle$' ./internal/agent` starts a temporary master and waits up to eight minutes for delivery. Configure a test bot and chat. The test supplies a temporary backup key. From the console send one encrypted test bundle to the authorized chat. The automated test checks the delivery response. Verify receipt in the chat separately.
