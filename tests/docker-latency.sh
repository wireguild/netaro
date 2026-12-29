#!/usr/bin/env bash
# Exercise the standard local Docker volume, never the running master's data.
set -euo pipefail
cd "$(dirname "$0")/.."
require_async=0
case "$#:${1-}" in
    0:) ;;
    1:--require-async-discard) require_async=1 ;;
    *) echo "Usage: $0 [--require-async-discard]" >&2; exit 2 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -m 755 "$work/bin"
arch=$(docker version --format '{{.Server.Arch}}')
export GOOS=linux GOARCH="$arch" CGO_ENABLED=0
for package in master nodestore; do
    go test -tags nofrontend -c -o "$work/bin/$package" "./internal/$package"
done

# Finish the builds before sampling. The image only provides a shell and
# setpriv. Run the tests as the production UID with TMPDIR on the volume.
docker run --rm --network none --read-only --memory 3g --cpus 6 \
    --mount type=volume,dst=/data \
    --mount "type=bind,src=$work/bin,dst=/bench,readonly" \
    -e REQUIRE_ASYNC="$require_async" -e NETARO_TEST_SYNC_PROBE=1 -e TMPDIR=/data golang:1.27.5-bookworm sh -ec '
    fs=$(findmnt -n -o FSTYPE /data)
    opts=$(findmnt -n -o OPTIONS /data)
    echo "$fs $opts"
    # The configured mode can differ from the live mount until a VM restart.
    if [ "$REQUIRE_ASYNC" = 1 ]; then
        case "$fs:,$opts," in
            btrfs:*,discard=async,*) ;;
            *) echo "Expected Btrfs with discard=async on /data" >&2; exit 1 ;;
        esac
    fi
    chown 10001:10001 /data
    cd /data
    run() { setpriv --reuid=10001 --regid=10001 --clear-groups "$@"; }
    run /bench/nodestore -test.run "^TestMasterCommitRecovery$" \
        -test.bench "^BenchmarkMasterCommit$" -test.benchtime 5000x
    run /bench/master -test.run "^$" -test.bench "^BenchmarkAPIMixed$" -test.benchtime 2000x
' | tee "$work/results"

# Both benchmarks also check correctness. Keep the latency gate opt-in:
# a pause in the host or its storage must not make unit tests flaky.
awk '
/^Benchmark(MasterCommit|APIMixed)(-[0-9]+)?[[:space:]]/ {
    for (i=2; i<=NF; i++) {
        if ($i ~ /^(commits|GET|POST|GET-http|POST-http)-at-least-1s$/) {
            if (!seen[$i]++) count++
            if ($(i-1) > 0) {
                print $i, $(i-1) > "/dev/stderr"
                slow=1
            }
        }
    }
}
END {
    if (count != 5) {
        print "missing latency counters" > "/dev/stderr"
        exit 1
    }
    if (slow) exit 1
}' "$work/results"
