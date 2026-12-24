#!/usr/bin/env bash
node gateway nft --version
node gateway wg --version
node gateway bash -eu -c '
    nft -s list table inet netaro >/tmp/policy
    nft flush chain inet netaro allow'
node client bash /lab/volume.sh
for mode in base policy; do
    if [[ $mode == policy ]]; then
        node gateway bash -eu -c '
            { echo "delete table inet netaro"; cat /tmp/policy; } | nft -f -'
    fi
    for workload in 9900 8001 8003 all; do
        echo "$mode $workload"
        node client timeout 15 bash /lab/load.sh "$workload" </dev/null &
        worker=$!
        node client timeout 8 bash -c 'until test -e /tmp/loading; do sleep .02; done'
        docker stats --no-stream --format '{{.CPUPerc}} {{.MemUsage}}' \
            "$project-gateway-1" "$project-vless-1" "$project-ss-1" |
            awk '{cpu+=$1; mem+=$2*($2~/KiB/?1/1024:1)}
                 END {printf "CPU %.2f%% memory %.2f MiB\n",cpu,mem; if(NR!=3) exit 1}'
        node client test -e /tmp/loading
        if [[ $mode == policy ]]; then
            node gateway bash -eu -c '
                t=${EPOCHREALTIME/./}
                nft flush chain inet netaro access
                a=${EPOCHREALTIME/./}
                nft add rule inet netaro access meta mark "{103,203}" drop
                b=${EPOCHREALTIME/./}
                echo "apply $((a-t)) revoke $((b-a)) us"'
        fi
        wait "$worker"
    done
done
