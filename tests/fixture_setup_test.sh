#!/usr/bin/env bash
# Failed prerequisite checks must stop the lab before compilation or browser tests.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
touch "$work/example.entries"
(
    source tests/fixture-pins.sh
    cd "$work"
    unset NETARO_TEST_LOCAL_BUILDS NETARO_FIXTURE_DIR
    load_fixture_pins
    [[ -z $fixture_pins ]]
    if NETARO_FIXTURE_DIR=$work load_fixture_pins 2>/dev/null; then
        echo "Missing integration manifest accepted" >&2
        exit 1
    fi
    arch=$(go env GOARCH)
    mkdir -p artifacts/v1.0.0-rc.12
    id=sha256:$(printf '%064d' 1)
    printf 'NETARO_AWG_IMAGE=%s\n' "$id" >"artifacts/v1.0.0-rc.12/pins-$arch"
    if load_fixture_pins 2>"$work/error"; then exit 1; fi
    grep -q 'Invalid .* release manifest' "$work/error"

    fixture_pins="NETARO_AWG_IMAGE=$id"
    check_fixture_id NETARO_AWG_IMAGE "$id"
    if check_fixture_id NETARO_EXIT_IMAGE "$id" 2>/dev/null; then exit 1; fi
    if check_fixture_id NETARO_AWG_IMAGE "${id%?}" 2>/dev/null; then exit 1; fi
    if check_fixture_id NETARO_AWG_IMAGE "sha256:$(printf '%064d' 2)" 2>/dev/null; then exit 1; fi
)
# A failed download or corrupt installer must fail before extraction or Docker.
for result in corrupt unavailable; do
    rc=0
    bash -euo pipefail -c '
        source tests/integration-images.sh
        curl() {
            if [[ $result == unavailable ]]; then return 42; fi
            printf corrupt >"${!#}"
        }
        tar() { touch "$dir/extracted"; exit 43; }
        docker() { touch "$dir/docker-called"; exit 43; }
        result=$1
        prepare_release_images arm64 "$2"
    ' _ "$result" "$work" >"$work/download.log" 2>&1 || rc=$?
    if [[ $result == unavailable ]]; then
        [[ $rc == 42 ]]
    else
        [[ $rc != 0 ]]
        grep -q 'FAILED' "$work/download.log"
    fi
    [[ ! -e $work/extracted && ! -e $work/docker-called ]]
done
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
