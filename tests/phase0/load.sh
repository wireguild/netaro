#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
load_port() {
    local port=$1 host=127.0.0.1 message reply start t now
    if [[ $port == 9900 ]]; then host=172.29.231.4; fi
    exec 3<>"/dev/tcp/$host/$port"
    printf -v message '%0127d' "$port"
    echo "$message" >&3
    read -r -t 5 reply <&3
    [[ $reply == "172.29.231.21 $message" ]]
    touch "/tmp/$port-hot"
    until [[ -e /tmp/loading ]]; do sleep .01; done
    start=${EPOCHREALTIME/./}
    while true; do
        t=${EPOCHREALTIME/./}
        echo "$message" >&3
        read -r -t 2 reply <&3
        now=${EPOCHREALTIME/./}
        [[ $reply == "172.29.231.21 $message" ]]
        echo "$((now-t))"
        if ((now-start >= 3500000)); then break; fi
    done >"/tmp/$port-times"
    sort -n "/tmp/$port-times" | awk -v elapsed="$((now-start))" -v port="$port" '
        {rtt[NR]=$1}
        END {printf "%s %.3f Mbps p95 %d us n=%d\n",port,NR*128*8/elapsed,rtt[int((NR*95+99)/100)],NR; if(NR<100) exit 1}'
}
ports=("$1")
if [[ $1 == all ]]; then ports=(9900 8001 8003); fi
pids=()
for port in "${ports[@]}"; do
    load_port "$port" &
    pids+=("$!")
done
for port in "${ports[@]}"; do
    until [[ -e /tmp/$port-hot ]]; do sleep .01; done
    rm -f "/tmp/$port-hot"
done
touch /tmp/loading
for pid in "${pids[@]}"; do wait "$pid"; done
rm -f /tmp/loading
