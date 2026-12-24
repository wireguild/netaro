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
bash tests/xfrm.sh reboot
