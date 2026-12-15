#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
image=${1:-netaro:ci}
test_dir=$(mktemp -d)
trap 'rm -rf -- "$test_dir"' EXIT

arch=$(docker image inspect --format '{{.Architecture}}' "$image")
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -o "$test_dir/router.test" ./internal/router
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -o "$test_dir/panel-fixture.test" ./cmd/netaro
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -o "$test_dir/proxy.test" ./internal/router/proxy

docker run --rm --network none \
  --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  --env NETARO_TEST_DNS_NFT=1 \
  --volume "$test_dir:/test:ro" --entrypoint /test/proxy.test "$image" \
  -test.run '^TestDomainSetRefreshInNetworkNamespace$' -test.v -test.timeout=30s

docker run --rm --network none \
  --cap-add NET_ADMIN --cap-add SYS_ADMIN \
  --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  --device /dev/net/tun \
  --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
  --add-host ipinfo.io:2001:db8:30::1 \
  --env NETARO_TEST_HTTP3_VPN=1 \
  --volume "$test_dir:/test:ro" --entrypoint /test/router.test "$image" \
  -test.run '^(TestHTTP3VPNThroughMaster|TestVPNAccessPolicyInNetworkNamespace)$' -test.v -test.timeout=180s
