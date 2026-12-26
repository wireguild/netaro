#!/usr/bin/env bash
# Keep each original connection open across the change. Probe a new socket as well.
set -euo pipefail
exchange() {
    echo ping >&3 && read -r -t "$1" reply <&3
}
session() {
    local profile=$1 host=$2 old=$3 new=$4 reply
    local active=1
    exec 3<>"/dev/tcp/$host/$old"
    exchange 12
    [[ $reply == "172.29.231.21 ping" ]]
    touch "/tmp/$profile.ready"
    timeout 15 bash -c 'until test -e /tmp/changed; do sleep .05; done'
    if exchange 1; then echo "$profile old connection still open"; exit 1; fi
    if [[ $profile != wg ]]; then
        exec 3<>"/dev/tcp/$host/$old"
        if exchange 2; then exit 1; fi
    fi
    exec 3<>"/dev/tcp/$host/$new"
    exchange 12
    [[ $reply == "172.29.231.21 ping" ]]
    active=2
    # A delayed close for generation 1 must not clear generation 2.
    close_session() {
        if [[ $active == "$1" ]]; then
            exec 3>&-
            active=0
        fi
    }
    close_session 1
    exchange 2
    [[ $reply == "172.29.231.21 ping" ]]
    echo "$profile rotation PASS"
}
session wg 172.29.231.4 9900 9900 &
wg=$!
session vl 127.0.0.1 8001 8005 &
vl=$!
session ss 127.0.0.1 8003 8006
wait "$wg"
wait "$vl"
