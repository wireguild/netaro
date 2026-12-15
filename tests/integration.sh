#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."

work=$(mktemp -d)
tag=integration-${work##*.}
manager=netaro:$tag
awg=netaro-awg:$tag
cleanup() {
  docker image rm "$manager" "$awg" >/dev/null 2>&1 || true
  rm -rf -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

docker build -f build/Dockerfile -t "$manager" .
docker build -f build/awg.Dockerfile -t "$awg" .
arch=$(docker image inspect --format '{{.Architecture}}' "$manager")
bash tests/integration-data.sh "$arch"
cache=$PWD/.cache/integration

mkdir "$work/bin"
GOOS=linux GOARCH="$arch" CGO_ENABLED=0 go test -c -o "$work/bin/" \
  ./internal/{cluster,panel,protection,router,router/routelist,router/warp,web}

# Run the selected tests offline. Only the namespace tests need extra privileges.
run_test() {
  local package=$1 name=$2
  shift 2
  printf '\n=== %s/%s ===\n' "$package" "$name"
  docker run --rm --network none --no-healthcheck \
    --volume "$work/bin:/test:ro" --entrypoint "/test/$package.test" \
    "$@" "$manager" -test.v -test.timeout=5m -test.run "^$name$" | tee "$work/output"
  if ! grep -Fq -- "--- PASS: $name (" "$work/output" || grep -q -- '--- SKIP:' "$work/output"; then
    printf 'Missing or skipped integration test: %s\n' "$name" >&2
    exit 1
  fi
}

feeds=(--volume "$cache/feeds:/feeds:ro" --env NETARO_FEED_FIXTURES=/feeds)
run_test routelist TestSubscriptionRealFiles "${feeds[@]}"
run_test routelist TestOtherCatalogFeeds "${feeds[@]}"
run_test panel TestCatalogSubscriptionFiles "${feeds[@]}"
run_test panel TestSubscriptionCommitBoundary

empty_net=(--cap-add NET_ADMIN --env NETARO_TEST_EMPTY_NETNS=1)
run_test protection TestKernelProtection "${empty_net[@]}"
run_test protection TestIngress --cap-add NET_ADMIN --cap-add SYS_ADMIN --env NETARO_TEST_VETH=1
run_test panel TestSecurityJournalPackets "${empty_net[@]}"
run_test panel TestSecurityManagementProof "${empty_net[@]}"
run_test router TestWarpWireGuardHandshake --cap-add NET_ADMIN --env NETARO_TEST_WARP_WG=1
run_test router TestWarpWireGuardHandshake --cap-add NET_ADMIN --device /dev/net/tun \
  --env NETARO_TEST_WARP_WG=1 --env NETARO_TEST_WARP_GO=1

bash tests/http3_test.sh "$manager"
bash tests/external_restart_test.sh "$manager"
NETARO_TEST_VM_IMAGE="$cache/ubuntu-$arch.img" bash tests/host_restart_test.sh "$manager" "$awg"

run_test web TestMapHTTPSoak --env NETARO_MAP_SOAK=3s
run_test cluster TestMasterAdminSessionsAPI --env NETARO_TEST_SOAK=1
for name in TestProofCacheHTTPOverload TestPanelBurst TestPanelSoak TestPanelProofWindow; do
  run_test panel "$name" --env NETARO_TEST_SOAK=1
done
run_test warp TestWarpRelaySoak --env NETARO_TEST_SOAK=1
