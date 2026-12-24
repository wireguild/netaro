# Phase 0 test environment

**English** · [Русский](README.ru.md)

Run these commands in order from the repository root. Docker Compose needs Linux, kernel WireGuard, nftables, IPv6 and NET_ADMIN in containers.

```bash
docker build -t netaro-phase0 tests/phase0
docker pull nginx:1.31.4-alpine3.24
bash tests/phase0/run.sh
bash tests/phase0/run.sh meter
bash tests/phase0/run.sh expiry
bash tests/phase0/run.sh bench
```

The fixture in `run.sh` uses `2022-blake3-aes-128-gcm` for Shadowsocks. The Netaro agent uses `2022-blake3-aes-256-gcm`. Use the agent proxy tests to verify exported client profiles.

Each run creates a project and removes it and the temporary TLS volume on exit. Keep 172.29.231.0/24 and fd42:231::/64 free. The bridge is internal and publishes no ports. Separate credentials and sockets in one process simulate two proxy clients. Two SNAT addresses on one interface simulate two exits. The destination echoes the source address and request line. A local DNS response resolves lab.test.

- Without arguments, steps 0.1–0.3 expect replies from .21 and .22, rejection of old keys and uninterrupted traffic for other users.
- `meter` checks inner IP bytes and flow data, then verifies that WG stops at the threshold.
- `expiry` runs three limited and two control TCP flows. The test records the final renewal immediately after the nft transaction and probes roughly every 50 ms. Limited flows must receive their last response 9.5–10.1 seconds after renewal and detect denial by 11.2 seconds. New connections must also fail. Control flows must still receive replies after 11.5 seconds. Expected resets and refusals appear on stderr. Check the exit code.
- `bench` uses ports 9900, 8001 and 8003 for WireGuard, VLESS Reality and Shadowsocks respectively. After warm-up it tests one inbound at a time and then all three. The baseline leaves the allow chain empty while retaining routes, Xray outbound socket selection and SNAT. Policy mode restores the router.sh rules. Quota expiration is tested separately.

Each inbound uses one persistent TCP connection for 3.5 seconds and waits for each 128-byte request to return. Throughput counts request payload bytes. The p95 includes the reply and Bash overhead. This measures short exchanges rather than peak bandwidth.

CPU and memory sum one docker stats sample for gateway, vless and ss per measurement. 100% CPU equals one core. Container totals may omit kernel WireGuard work. Apply and revoke times cover nft execution while allowing and blocking marks 103 and 203 under load on other profiles.

[Measurements and limitations](results.md)
