#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export NETARO_PROXY_TEST=proxytest$$
NETARO_XRAY_IMAGE="$(docker image inspect netaro-phase0 --format '{{.Id}}')"
export NETARO_XRAY_IMAGE
compose() {
    sed -e 's/172\.29\.231/198.18.8/g' -e '/^  target:$/a\
    cap_add: [NET_ADMIN]
' tests/phase0/compose.yml |
        docker compose -p "$NETARO_PROXY_TEST" --project-directory tests/phase0 -f - "$@"
}
trap 'compose down -v -t 1' EXIT
compose up -d --pull never gateway client target tls
go test -tags nofrontend -count=1 -v -run TestProxies ./internal/agent
