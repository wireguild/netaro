#!/usr/bin/env bash
set -euo pipefail
dns() {
    exec 4<>"/dev/udp/$1/$2"
    printf '\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03lab\x04test\x00\x00\x01\x00\x01' >&4
    if [[ ${3:-} == denied ]]; then
        local status=0
        timeout 2 dd bs=512 count=1 status=none <&4 >/dev/null || status=$?
        [[ $status == 124 ]]
        return
    fi
    timeout 10 dd bs=512 count=1 status=none <&4 | od -An -tx1 | tr -d ' \n' |
        grep -E '^1234818000010001.*ac1de704$'
}
ipv6() {
    local address=$1 port=$2 response
    exec 3<>"/dev/tcp/$address/$port"
    echo test >&3
    read -r -t 10 response <&3
    echo "$port $response"
    [[ $response == "[fd42:0231:0000:0000:0000:0000:0000:0021] test" ]]
}
if [[ ${1:-} == denied ]]; then
    for port in 53 8201 8203; do
        host=127.0.0.1
        if [[ $port == 53 ]]; then host=172.29.231.4; fi
        dns "$host" "$port" denied
    done
    exit 0
fi
dns 172.29.231.4 53 &
wg=$!
dns 127.0.0.1 8201 &
vless=$!
dns 127.0.0.1 8203 &
ss=$!
if [[ ${1:-} != allowed ]]; then
ipv6 fd42:231::4 9900
ipv6 127.0.0.1 8103
ipv6 127.0.0.1 8101
fi
wait "$wg"
wait "$vless"
wait "$ss"
