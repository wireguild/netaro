#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
image=netaro:integration-${work##*.}
cleanup() {
  docker image rm "$image" >/dev/null 2>&1 || true
  rm -rf -- "$work"
}
trap cleanup EXIT
docker build -f build/Dockerfile -t "$image" .
bash tests/control.sh "$image"
export NETARO_ARCH
NETARO_ARCH=$(docker image inspect --format '{{.Architecture}}' "$image")
bash tests/dual-stack.sh
export NETARO_TEST_BIN="$work/check"
CGO_ENABLED=0 GOOS=linux GOARCH="$NETARO_ARCH" go test -tags nofrontend -c -o "$NETARO_TEST_BIN" ./internal/agent
# Exercise real nftables counters, policy replacement and NFQUEUE in a disposable namespace.
docker run --rm --network none --cap-add NET_ADMIN \
    -e NETARO_ISOLATED=yes -v "$NETARO_TEST_BIN:/check:ro" netaro-phase0 \
    /check -test.v -test.run '^Test(Live.*|CLive.*|IntegrityLiveSubnet|RepeatReplies|Inspection.*|ParallelInspection.*|SharedRuleLimit)$'
bash tests/xfrm.sh reboot
