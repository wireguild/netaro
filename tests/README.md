# Netaro tests

Run commands from the repository root.

## Integration tests

Run the complete integration suite after `make deps`.

```sh
make integration
```

Use a local Linux Docker engine (amd64 or arm64) with TUN, WireGuard, nftables and support for privileged containers. The suite also needs Bash, curl, shasum, Python 3, OpenSSH, qemu-img and QEMU for the image architecture. On Linux install cloud-image-utils and the QEMU firmware (OVMF on amd64). On macOS the arm64 guest uses the QEMU firmware and hdiutil.

The suite builds temporary images, runs subscription and network tests in disposable containers with no external network, then exercises HTTP/3, Docker restart and VM reboot scenarios. The restart tests use a privileged nested Docker daemon and a disposable Ubuntu guest. Only the guest reboots. Image builds, fixture downloads and guest package installation require internet access. The final loopback load tests include three 130-second runs.

[`tests/integration-data.sh`](integration-data.sh) pins nine feed snapshots and the Ubuntu image by SHA-256. It verifies files in `.cache/integration/` on every run, downloads missing or damaged files and rejects mismatches before publishing them. To refresh a fixture, review its format and source, then update the versioned URL and digest together. After setup, you can rerun just the catalog checks.

```sh
NETARO_FEED_FIXTURES="$PWD/.cache/integration/feeds" go test -count=1 \
  -run '^(TestSubscriptionRealFiles|TestOtherCatalogFeeds|TestCatalogSubscriptionFiles)$' \
  ./internal/router/routelist ./internal/panel
```

You can also run the HTTP/3 and AWG crash recovery tests individually.

```sh
make docker
bash tests/http3_test.sh netaro:ci
bash tests/external_restart_test.sh netaro:ci
```

The reboot and Docker `live-restore` test starts a separate Ubuntu VM. On Linux, it requires QEMU, OVMF and `cloud-localds`.

```sh
make docker docker-awg
bash tests/host_restart_test.sh netaro:ci netaro-awg:ci
```

## Panel performance tests

Run these from the repository root after `make frontend`. The last two commands opt into local load tests.

```sh
go test ./internal/panel -run '^$' -bench '^(BenchmarkFreshViewFrame|BenchmarkAdminRead|BenchmarkRuleTop|BenchmarkSQLiteTrafficView)$' -benchmem -count=8 -benchtime=500ms
go test ./internal/panel -run '^$' -bench '^BenchmarkPanelMapParallel$' -cpu=1,4,12 -benchmem -count=3
NETARO_TEST_SOAK=1 go test -count=1 -v -run '^TestPanelBurst$' ./internal/panel
NETARO_MAP_SOAK=15s go test -count=1 -v -run '^TestMapHTTPSoak$' ./internal/web
```
