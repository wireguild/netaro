#!/usr/bin/env bash
# Sourced by run.sh after the initial key rotation.
live() {
    node client bash /lab/continuous.sh "$@" </dev/null &
    live_pid=$!
    node client timeout 16 bash -c 'until test -e "/tmp/$1-live"; do sleep .05; done' _ "$1"
}
finish() {
    node client touch "/tmp/$1-stop"
    wait "$2"
}
live tunnel "$target" 9900 172.29.231.21
tunnel=$live_pid
live survivor 127.0.0.1 8006 172.29.231.21
survivor=$live_pid

for service in vless ss; do
    if [[ $service == vless ]]; then
        port=10085
        tag=vl
        user=a.g2
        test_port=8005
    else
        port=10086
        tag=ss
        user=c.g2
        test_port=8006
    fi
    if [[ $service == vless ]]; then
        survivor_port=8002
        mark=103
    else
        survivor_port=8004
        mark=203
    fi
    live "$tag" 127.0.0.1 "$survivor_port" 172.29.231.22
    other=$live_pid
    node gateway xray api rmu --server="127.0.0.1:$port" -tag="$tag" "$user" | grep 'Removed 1'
    node gateway nft insert rule inet netaro access meta mark "$mark" drop
    if node client timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/$1; echo denied >&3; read -r reply <&3' _ "$test_port"; then
        echo "revoked profile reached target" >&2
        exit 1
    fi
    finish "$tag" "$other"
    # Retain only the non-revoked profile in the durable test configuration.
    config=$(node "$service" jq '.inbounds[0].settings.clients |= [last]' /tmp/config.json)
    node "$service" bash -c 'kill $(pidof xray); sleep .15; rm -f /tmp/log'
    start "$service" <<<"$config"
    if [[ $service == vless ]]; then
        finish survivor "$survivor"
        live vless_live 127.0.0.1 8002 172.29.231.22
        vless_live=$live_pid
    fi
done
finish tunnel "$tunnel"
live ss_live 127.0.0.1 8004 172.29.231.22
ss_live=$live_pid
node gateway ip link set wg0 down
node gateway ip link set wg0 up
node client ip link set wg0 down
node client ip link set wg0 up
node client ip route replace "$target" dev wg0 src 10.44.0.3
node client ip -6 route replace fd42:231::4/128 dev wg0
node client timeout 10 bash -c 'exec 3<>/dev/tcp/172.29.231.4/9900; echo wg >&3; read -r line <&3; [[ $line == "172.29.231.21 wg" ]]'
finish ss_live "$ss_live"
finish vless_live "$vless_live"
