#!/usr/bin/env bash
# Run against the local, pinned Docker fixtures. No external peers are used.
set -euo pipefail
cd "$(dirname "$0")/.."

work=$(mktemp -d "${TMPDIR:-/tmp}/netaro.XXXXXXXXXX")
trap 'rm -f "$work/check"; rmdir "$work"' EXIT
NETARO_ARCH="${NETARO_ARCH:-$(go env GOARCH)}"
export NETARO_ARCH
export NETARO_TEST_BIN="$work/check"
CGO_ENABLED=0 GOOS=linux GOARCH="$NETARO_ARCH" go test -tags nofrontend -c -o "$NETARO_TEST_BIN" ./internal/agent
image_id() {
    docker image inspect "$1" --format '{{.Id}}'
}
awg=$(image_id "${NETARO_FIXTURE_AWG:-netaro-local:awg}")
egress=$(image_id "${NETARO_FIXTURE_EGRESS:-netaro-egress}")
pki=$(image_id "${NETARO_FIXTURE_PKI:-netaro-pki}")
source tests/fixture-pins.sh
load_fixture_pins
check_fixture_id NETARO_AWG_IMAGE "$awg"
check_fixture_id NETARO_EXIT_IMAGE "$egress"
check_fixture_id NETARO_PKI_IMAGE "$pki"
go test -tags nofrontend -count=1 -run '^TestDualStack' ./internal/agent
for family in no yes; do
    export NETARO_DUAL_STACK="$family"
    docker run --rm --network none --cap-add NET_ADMIN --tmpfs /tmp \
        -e NETARO_ISOLATED=yes -e NETARO_DUAL_STACK -v "$NETARO_TEST_BIN:/check:ro" \
        "${NETARO_FIXTURE_PHASE:-netaro-phase0}" /check -test.v -test.run '^TestListenerUDP$'
    NETARO_AWG_IMAGE="$awg" NETARO_EXIT_IMAGE="$egress" NETARO_PKI_IMAGE="$pki" \
        fixture_go_test -count=1 -v -run '^Test(Managed|Egress|Certificates)$' ./internal/agent
    bash tests/proxies.sh
done
bash tests/xfrm.sh
