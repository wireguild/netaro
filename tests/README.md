# Netaro tests

**English** · [Русский](README.ru.md)

Run these commands from the repository root. `make check` runs without the panel, even when `frontend/dist/` exists. To run Go tests with the panel, run `make frontend` and then `go test ./...`.

- `make check` runs Go vet, all Go tests with the race detector, the clean installer tests, and Compose validation.
- `make test-ui` checks the embedded panel and profile downloads.
- `make docker && bash tests/control.sh netaro:ci` checks registration, backup and role isolation in Docker.
- `make integration` builds the master image, runs the control checks and exercises IPv4 and IPv6, the VPN engines, proxies, Linux networking and guest reboot.

For trusted local builds of Xray, PKI and egress, run `NETARO_TEST_LOCAL_BUILDS=yes make integration`. This selects the local fixture IDs for this run only. Use plain `make integration` to test against the release pins. Both modes enforce the AWG pins.

Prepare the local Docker images and QEMU fixtures described in the [operations guide](../docs/operations.md) before running integration tests. Use an isolated test host with the required network capabilities.

## Browser acceptance

Run `bash tests/console.sh netaro:ci` with a built master image, the local `netaro-phase0` gateway fixture, Node.js, OpenSSL and Chrome. Set `CHROME` to override the executable. The test creates a temporary network, database and browser profile, registers a gateway, checks desktop and mobile layouts, creates a user, device, policy, WireGuard server and profile, and verifies that the profile becomes downloadable. It removes its containers and browser profile on exit.

The populated walk exercises the console at 1440 and 390 CSS pixels. It changes access and quotas, rotates and revokes a profile, and deletes resources on the disposable master. The protocol editor matrix substitutes capability reports in Chrome, checks required fields and cancels the dialogs. Actual engine execution is covered separately by the Linux tests. A route visit or canceled dialog does not establish that every operation succeeded.

## Integration checks

- `NETARO_LIVE_RELEASE=yes bash tests/console.sh netaro:ci` requires access to the public GitHub release API from the master. It checks the response and the rendered release link.
- `go test -tags nofrontend,live_dns -count=1 -run '^TestPublicResolvers$' ./internal/agent` sends A queries for example.org to Cloudflare and Google over DoH and DoT with the agent's certificate checks.
- `NETARO_TEST_LOCAL_BUILDS=yes bash tests/dual-stack.sh` selects the local Docker test fixtures. Only the Xray, PKI and egress tests replace their image pins after verifying the local tags. AWG still requires a permitted image ID under `netaro-local:awg`. Production pins remain unchanged.
- `bash tests/awg-kernel.sh` runs the kernel switch test in a guest. `bash tests/awg-dkms.sh` checks installation in a separate guest. `bash tests/acme-nginx.sh` checks HTTP-01 publication and cleanup locally.
- Run `make frontend` first. The command `go test -tags live_telegram -v -count=1 -run '^TestTelegramLiveBundle$' ./internal/agent` starts a temporary master and waits up to eight minutes for delivery. Configure a test bot and chat. The test supplies a temporary backup key. From the console send one encrypted test bundle to the authorized chat. The automated test checks the delivery response. Verify receipt in the chat separately.
