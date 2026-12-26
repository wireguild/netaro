#!/bin/sh
# Run from the repository root with normalized TestCatalogFiles fixtures.
set -eu
dir=$(cd "${1:?pass the directory with all .entries files}" && pwd)
image=${NETARO_TEST_IMAGE:?set NETARO_TEST_IMAGE to a local Linux image with nft, wg, ip and /bin/sh}
arch=$(docker image inspect --format '{{.Architecture}}' "$image")
build=$(mktemp -d "${TMPDIR:-/tmp}/netaro.XXXXXXXXXX")
trap 'rm -rf "$build"' EXIT
mkdir "$build/three" "$build/full"
cp "$dir"/*.entries "$build/full/"
for name in ads telemetry russia; do cp "$dir/$name.entries" "$build/three/"; done
export GOOS=linux GOARCH="$arch" CGO_ENABLED=0
go test -c -o "$build/agent.test" ./internal/agent
go build -o "$build/netaro" ./cmd/netaro
for ram in 256m 512m 1024m; do
    docker run --rm --network none --memory "$ram" --memory-swap "$ram" --shm-size "$ram" \
        -e NETARO_ISOLATED=yes -e NETARO_MEMORY_TEST=yes -v "$build:/fixtures:ro" \
        --entrypoint /bin/sh "$image" -ec '
        /fixtures/agent.test -test.run "^TestLiveMemoryBudget$" -test.v
        cat /sys/fs/cgroup/memory.events
        grep -qx "oom 0" /sys/fs/cgroup/memory.events
        grep -qx "oom_kill 0" /sys/fs/cgroup/memory.events
    '

    for group in three full; do
        echo "memory=$ram group=$group"
        docker run --rm --network none --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 \
            --memory "$ram" --memory-swap "$ram" --cpus 2 -e NETARO_MEMORY_TEST=yes \
            -v "$build:/fixtures:ro" -e NETARO_ISOLATED=yes -e NETARO_CATALOG_FILES="/fixtures/$group" \
            -e NETARO_CATALOG_SPLIT=yes -e NETARO_CATALOG_LOAD=yes -e NETARO_CATALOG_EXPORT=/tmp \
            --entrypoint /bin/sh "$image" -ec '
            grep -qx 0 /sys/fs/cgroup/memory.swap.max
            /fixtures/agent.test -test.run "^TestLive(CatalogGateway|PolicyTargets|Elements)$" -test.v
            /fixtures/netaro master /tmp/master 127.0.0.1:8443 &
            m=$!
            sleep 1
            /fixtures/netaro agent /tmp/agent 127.0.0.1:8443 &
            a=$!
            cd /sys/fs/cgroup
            sleep 5
            echo before
            head -1 cpu.stat
            cat memory.current
            sleep 30
            echo after
            head -1 cpu.stat
            cat memory.current memory.peak memory.events
            grep -E "^(anon |file |kernel )" memory.stat
            for p in $m $a; do
                grep VmRSS /proc/$p/status
                cut -d" " -f14-15 /proc/$p/stat
            done
            grep -qx "oom 0" memory.events
            grep -qx "oom_kill 0" memory.events
            nft list tables
            kill "$a" "$m"
        '
    done
done
