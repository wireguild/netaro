#!/usr/bin/env bash
set -euo pipefail
send() {
    local host=$1 port=$2 message response
    exec 3<>"/dev/tcp/$host/$port"
    printf -v message '%099d' "$port"
    for i in $(seq 1 "$((10+port%10))"); do
        echo "$message" >&3
        read -r -t 12 response <&3
        [[ ${response#* } == "$message" ]]
    done
    echo "$port sent $((i*100)) received $((i*(${#response}+1)))"
}
send 172.29.231.4 9900 &
pids=("$!")
for port in 8001 8002 8003 8004; do
    send 127.0.0.1 "$port" &
    pids+=("$!")
done
for pid in "${pids[@]}"; do wait "$pid"; done
