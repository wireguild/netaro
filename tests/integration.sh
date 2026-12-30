#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d "${TMPDIR:-/tmp}/netaro.XXXXXXXXXX")
image=netaro:integration-${work##*.}
cleanup() {
  docker image rm "$image" "$image-vm" "$image-qemu" >/dev/null 2>&1 || true
  rm -rf -- "$work"
}
trap cleanup EXIT

# Copy only normalized entries into the directory shared with Docker.
# A clean checkout also exercises the DNS, prefix and split-rule paths.
mkdir "$work/catalog"
if [[ -n ${NETARO_CATALOG_FILES:-} ]]; then
    cp -- "$NETARO_CATALOG_FILES"/*.entries "$work/catalog/"
else
    printf '%s' 'domain:blocked.example' > "$work/catalog/blocked.entries"
    printf '%s' '198.51.100.0/24' > "$work/catalog/blocked-ip.entries"
    printf '%s\n%s' 'example.org' '2001:db8:20::/48' > "$work/catalog/mixed.entries"
fi

# Go exits successfully for skipped tests and empty selections.
require_pass() {
    local test=$1
    shift
    "$@" | tee "$work/live.log"
    if ! grep -q "^--- PASS: $test " "$work/live.log"; then
        echo "Missing successful run of $test" >&2
        return 1
    fi
}

docker build -f build/Dockerfile -t "$image" .
bash tests/control.sh "$image"
export NETARO_ARCH
NETARO_ARCH=$(docker image inspect --format '{{.Architecture}}' "$image")
source tests/integration-images.sh
prepare_integration_images "$NETARO_ARCH" "$work" "$image"
bash tests/dual-stack.sh
export NETARO_TEST_BIN="$work/check"
CGO_ENABLED=0 GOOS=linux GOARCH="$NETARO_ARCH" go test -tags nofrontend -c -o "$NETARO_TEST_BIN" ./internal/agent
# Exercise real nftables counters, policy replacement and NFQUEUE in a disposable namespace.
docker run --rm --network none --cap-add NET_ADMIN \
    -e NETARO_ISOLATED=yes -v "$NETARO_TEST_BIN:/check:ro" "${NETARO_FIXTURE_PHASE:-netaro-phase0}" \
    /check -test.v -test.run '^Test(Live.*|CLive.*|IntegrityLiveSubnet|RepeatReplies|Inspection.*|ParallelInspection.*|SharedRuleLimit)$' \
    -test.skip '^TestLive(CatalogGateway|MemoryBudget|Panel)$'

require_pass TestLiveCatalogGateway docker run --rm --network none --cap-add NET_ADMIN \
    --tmpfs /tmp:size=1024m -e NETARO_ISOLATED=yes -e NETARO_CATALOG_FILES=/fixtures -e NETARO_CATALOG_SPLIT=yes \
    -v "$work/catalog:/fixtures:ro" -v "$NETARO_TEST_BIN:/check:ro" "${NETARO_FIXTURE_PHASE:-netaro-phase0}" \
    /check -test.v -test.timeout=180s -test.run '^TestLiveCatalogGateway$'

for ram in 256m 512m 1024m; do
    echo "Memory budget $ram"
    require_pass TestLiveMemoryBudget docker run --rm --network none --memory "$ram" --memory-swap "$ram" \
        --shm-size "$ram" --tmpfs /tmp:size=64m -e NETARO_ISOLATED=yes -e NETARO_MEMORY_TEST=yes \
        -v "$NETARO_TEST_BIN:/check:ro" "${NETARO_FIXTURE_PHASE:-netaro-phase0}" sh -ec '
            /check -test.v -test.timeout=60s -test.run "^TestLiveMemoryBudget$"
            cat /sys/fs/cgroup/memory.events
            grep -qx "oom 0" /sys/fs/cgroup/memory.events
            grep -qx "oom_kill 0" /sys/fs/cgroup/memory.events
        '
done

for route in direct exit; do
    for dns in "" dot doh; do
        echo "Panel $route DNS=${dns:-udp}"
        require_pass TestLivePanel env NETARO_TEST_DNS="$dns" bash tests/panel.sh "$route"
    done
done

require_pass TestLivePanel env NETARO_TEST_DNS=amnezia bash tests/panel.sh exit

bash tests/xfrm.sh reboot
