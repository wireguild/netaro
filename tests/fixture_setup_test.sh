#!/usr/bin/env bash
# Failed prerequisite checks must stop the lab before compilation or browser tests.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
touch "$work/example.entries"
cat >"$work/docker" <<'STUB'
#!/bin/sh
exit 42
STUB
cat >"$work/go" <<'STUB'
#!/bin/sh
if [ "$1" = env ]; then exit 42; fi
exit 43
STUB
cp "$work/docker" "$work/head"
cp "$work/go" "$work/node"
cat >"$work/chrome" <<'STUB'
#!/bin/sh
for arg do
    case "$arg" in --user-data-dir=*) touch "${arg#*=}/DevToolsActivePort";; esac
done
exec sleep 10
STUB
chmod +x "$work"/{go,docker,node,head,chrome}
export PATH="$work:$PATH" NETARO_TEST_IMAGE=missing NETARO_BIN_DIR="" NETARO_ARCH="" CHROME="$work/chrome"
expect_failure() {
    local rc=0
    "$@" || rc=$?
    if [[ $rc != 42 ]]; then
        echo "Expected setup error 42 from $*, got $rc" >&2
        exit 1
    fi
}
expect_failure sh tests/routing-vpn.sh "$work"
expect_failure bash tests/dual-stack.sh
expect_failure bash tests/console_populated.sh "$work"
