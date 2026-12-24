#!/usr/bin/env bash
set -euo pipefail
fault=$1
probe() {
    local host=$1 port=$2 exit_id=$3 reply last=0 start=0 now timeout_s=12
    exec 3<>"/dev/tcp/$host/$port"
    while echo probe >&3 && read -r -t "$timeout_s" reply <&3; do
        [[ $reply == "172.29.231.$exit_id probe" ]]
        last=$(date +%s%3N)
        if (( !start )); then
            touch "/tmp/$fault-$port.ready"
            if [[ -s /tmp/$fault-start ]]; then start=$(cat "/tmp/$fault-start"); timeout_s=1; fi
        elif (( last-start > 11500 )); then
            [[ $exit_id == 22 ]]
            echo "$port unlimited PASS"
            return
        fi
        sleep .05
    done
    now=$(date +%s%3N)
    echo "$port last=$((last-start))ms detected=$((now-start))ms"
    [[ $exit_id == 21 ]]
    (( start && last-start >= 9500 && last-start <= 10100 && now-start <= 11200 ))
    if timeout 3 bash -c 'exec 4<>"/dev/tcp/$1/$2" || exit 1; echo new >&4; read -r reply <&4' _ "$host" "$port"; then
        exit 1
    fi
    echo "$port new denied"
}
probe 172.29.231.4 9900 21 &
pids=("$!")
for port in 8001 8002 8003 8004; do
    probe 127.0.0.1 "$port" "$((22-port%2))" &
    pids+=("$!")
done
for pid in "${pids[@]}"; do wait "$pid"; done
