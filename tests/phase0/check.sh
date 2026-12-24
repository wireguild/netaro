#!/usr/bin/env bash
set -euo pipefail
exit_ip() {
    case "$1" in
        8002|8004) echo 172.29.231.22 ;;
        *) echo 172.29.231.21 ;;
    esac
}
probe() {
    local route=$1 host=$2 port=$3 response
    exec 3<>"/dev/tcp/$host/$port"
    echo "ready" >&3
    read -r -t 12 response <&3
    [[ $response == "$(exit_ip "$port") ready" ]]
    touch "/tmp/$route.ready"
    timeout 15 bash -c 'until [[ -f /tmp/wg.ready && -f /tmp/vless.ready ]]; do sleep .05; done'
    for i in {1..5}; do
        echo "$route-$i" >&3
        read -r -t 12 response <&3 || { echo "timeout: $route"; return 1; }
        [[ $response == "$(exit_ip "$port") $route-$i" ]] || return 1
        sleep .1
    done
    echo "$route PASS"
}
datagram() {
    local port=$1 response
    exec 4<>"/dev/udp/127.0.0.1/$port"
    echo "udp-$port" >&4
    response=$(timeout 10 dd bs=1024 count=1 status=none <&4)
    [[ $response == "$(exit_ip "$port") udp-$port" ]]
    echo "udp $port PASS"
}
probe vless_more 127.0.0.1 8001 &
extra_vless=$!
probe ss_more 127.0.0.1 8003 &
extra_ss=$!
probe alice 127.0.0.1 8003 &
alice=$!
probe bob 127.0.0.1 8004 &
bob=$!
datagram 8003 &
udp_a=$!
datagram 8004 &
udp_b=$!
probe wg 172.29.231.4 9900 &
wg_pid=$!
probe vless 127.0.0.1 8001 &
first=$!
probe second 127.0.0.1 8002
wait "$first"
wait "$wg_pid"
wait "$alice"
wait "$bob"
wait "$udp_a"
wait "$udp_b"
wait "$extra_vless"
wait "$extra_ss"
