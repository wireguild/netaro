#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
name=netaro-panel-$$
transport=${NETARO_TEST_DNS:-}
case "$transport" in ""|dot|doh) ;; amnezia) [[ ${1:-} == exit ]] || exit 2 ;; *) exit 2 ;; esac
cleanup() {
    docker stop -t 1 "$name-server" "$name-client" "$name-target" >/dev/null || true
    docker network rm "$name" >/dev/null
}
docker network create --internal --subnet 198.18.5.0/24 "$name" >/dev/null
trap cleanup EXIT
for role in server client target; do
    case $role in
        server) id=2 ;;
        client) id=3 ;;
        target) id=4 ;;
    esac
    docker run -d --rm --name "$name-$role" --network "$name" --ip "198.18.5.$id" \
      --add-host api.telegram.org:198.18.5.4 --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 --tmpfs /tmp \
      -v "${NETARO_TEST_BIN:-$PWD/bin/netaro-test}:/check:ro" "${NETARO_FIXTURE_PHASE:-netaro-phase0}" sleep 100 >/dev/null
done
docker exec "$name-target" ip addr add 198.18.5.7/32 dev eth0
docker exec "$name-target" ip addr add 192.168.9.4/32 dev eth0
docker exec "$name-server" ip route add 192.168.9.4/32 via 198.18.5.4
docker exec "$name-server" ping -c 1 -W 1 192.168.9.4
# Only packets actually redirected to the selected resolver can increment this counter.
docker exec "$name-target" nft 'add table inet dns_test'
docker exec "$name-target" nft 'add chain inet dns_test check { type filter hook input priority 0; }'
docker exec "$name-target" nft 'add rule inet dns_test check meta l4proto { tcp, udp } th dport 53 counter'
if [[ $transport == amnezia ]]; then
    docker exec "$name-target" ip addr add 172.29.172.254/32 dev lo
    docker exec "$name-target" nft 'add rule inet dns_test check ip saddr 10.79.0.2 ip daddr 172.29.172.254 udp dport 53 counter'
elif [[ -n $transport ]]; then
    source=198.18.5.2
    [[ ${1:-} != exit ]] || source=10.79.0.2
    port=853
    [[ $transport != doh ]] || port=443
    docker exec "$name-target" nft "add rule inet dns_test check ip saddr $source tcp dport $port counter"
fi
docker exec -e NETARO_TEST_DNS="$transport" -e NETARO_HTTP_TARGET=yes "$name-target" sh -ec 'echo $$ >/tmp/http.pid; exec /check -test.v -test.run "^TestHTTPDestination$"' &
http_pid=$!
peer=""
if [[ ${1:-} == exit ]]; then
    peer=$(docker exec "$name-target" bash -eu -c '
       ip link add remote type wireguard
       wg genkey | wg set remote private-key /dev/stdin listen-port 52222
       ip addr add 10.79.0.1/24 dev remote
       ip link set remote up
       wg show remote public-key')
fi
docker exec "$name-target" timeout 6 bash -ec 'until test -s /tmp/fixture.pem; do sleep .1; done; cat /tmp/fixture.pem' | docker exec -i "$name-server" bash -ec 'cat >/tmp/fixture.pem'
docker exec -e SSL_CERT_FILE=/tmp/fixture.pem -e NETARO_TEST_DNS="$transport" -e NETARO_PANEL=yes -e EXIT_PEER="$peer" "$name-server" /check -test.v -test.run TestLivePanel &
test_pid=$!
if [[ -n $peer ]]; then
    pub=$(docker exec "$name-server" timeout 16 bash -c 'until test -s /tmp/exitpub; do sleep .1; done; cat /tmp/exitpub')
    docker exec "$name-target" wg set remote peer "$pub" allowed-ips 10.79.0.2/32
    # The first keepalive may have preceded enrollment of the gateway key.
    # Wait for the next handshake before measuring forwarded traffic.
    docker exec "$name-target" timeout 10 bash -ec 'until wg show remote latest-handshakes | grep -Eq "[[:space:]][1-9][0-9]*$"; do sleep .1; done'
    docker exec "$name-server" touch /tmp/peer-ready
fi
for i in 0 1; do
    # Keep the existing tunnel up until the agent has measured the client.
    # A pipeline starts the client shell immediately, before the file arrives.
    docker exec "$name-server" timeout 18 bash -c 'until test -s /tmp/profile$1; do sleep .1; done' _ "$i"
    resolver=198.18.5.6
    # Cover both interception of another resolver and a query to the private DNS itself.
    if [[ $transport == amnezia && $i == 1 ]]; then resolver=172.29.172.254; fi
    docker exec "$name-server" cat "/tmp/profile$i" |
    docker exec -i "$name-client" bash -eu -c '
        if ip link show client0 >/dev/null 2>&1; then ip link del client0; fi
        ip link add client0 type wireguard
        sed "/^Address/d" | wg setconf client0 /dev/stdin
        ip addr add 10.77.0.2/32 dev client0
        ip link set client0 up
        ip route add 198.18.5.4/32 dev client0
        ping -c 1 -W 2 198.18.5.4
        ip route add "$2/32" dev client0
        printf "\\x01\\x02\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x04test\\x07example\\x00\\x00\\x01\\x00\\x01" >/dev/udp/"$2"/53
        ip route add 198.18.5.7/32 dev client0
        if [[ $1 == 0 ]]; then
            if ping -c 1 -W 1 198.18.5.7; then exit 1; fi
        fi
        exec 4<>/dev/udp/"$2"/53
        printf "\x01\x03\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03new\x04live\x07example\x00\x00\x01\x00\x01" >&4
        timeout 5 head -c 1 <&4 >/dev/null
        exec 4>&-
        ping -c 1 -W 2 198.18.5.7
        http_request() {
            exec 3<>/dev/tcp/198.18.5.4/80
            printf "GET / HTTP/1.1\\r\\nHost: %s\\r\\nConnection: close\\r\\n\\r\\n" "$1" >&3
            timeout 2 cat <&3
            exec 3>&-
        }
        http_request test.example | grep -q "received test.example"
        if http_request wrong.example | grep -q "received"; then exit 1; fi
        ip addr add 10.77.0.91/32 dev client0
        if ping -I 10.77.0.91 -c 1 -W 1 198.18.5.4; then exit 1; fi
        ip route add 10.77.0.1/32 dev client0
        ip route add 192.168.9.4/32 dev client0
        if ping -c 1 -W 1 10.77.0.1 || ping -c 1 -W 1 192.168.9.4; then exit 1; fi' _ "$i" "$resolver"
    # Consume all docker output under pipefail, even if a counter matches early.
    expected=$((2*(i+1)))
    if [[ $transport == amnezia ]]; then
        docker exec "$name-target" nft list chain inet dns_test check | grep -E "ip saddr 10.79.0.2 ip daddr 172.29.172.254 udp dport 53 counter packets [1-9]" >/dev/null
    elif [[ -n $transport ]]; then
        expected=0
        docker exec "$name-target" nft list chain inet dns_test check | grep -E "ip saddr $source tcp dport $port counter packets [1-9]" >/dev/null
        docker exec "$name-client" timeout 6 bash -ec '
            exec 5<>/dev/tcp/198.18.5.6/53
            printf "\x00\x22\x01\x04\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03new\x04live\x07example\x00\x00\x01\x00\x01" >&5
            head -c 4 <&5 | tail -c 2 | cmp - <(printf "\x01\x04")'
    fi
    if [[ $transport != amnezia ]]; then
        docker exec "$name-target" nft list chain inet dns_test check | grep "dport 53 counter packets $expected " >/dev/null
    fi
    if [[ -n $peer && $i == 0 ]]; then
        docker exec "$name-target" wg show remote transfer | awk '{ok=$2>0 && $3>0} END {exit !ok}'
        docker exec "$name-target" ip link set remote down
        if docker exec "$name-client" ping -c 1 -W 1 198.18.5.4; then exit 1; fi
        docker exec "$name-target" ip link set remote up
        # Bringing the remote link down discards its session. Re-establish
        # the tunnel independently of the second client's forwarding test.
        docker exec "$name-target" wg set remote peer "$pub" endpoint 198.18.5.2:52223
        docker exec "$name-target" ping -c 1 -W 6 10.79.0.2
        docker exec "$name-client" ping -c 1 -W 2 198.18.5.4
    fi
    # Send the blocked packet after the exit has been restored. Rebuilding
    # the nftables table during a link transition resets anonymous counters.
    if [[ $i == 0 ]]; then
        docker exec "$name-target" bash -ec 'printf test >/dev/udp/198.18.5.2/51111'
    fi
    docker exec "$name-server" touch "/tmp/verified$i"
done
wait "$test_pid"
if docker exec "$name-client" ping -c 1 -W 1 198.18.5.4; then exit 1; fi
docker exec "$name-target" sh -ec 'kill -INT "$(cat /tmp/http.pid)"'
wait "$http_pid"
