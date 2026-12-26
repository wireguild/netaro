#!/bin/sh
# Local, isolated WireGuard integration load test. See tests/README.ru.md.
set -eu
image=${NETARO_TEST_IMAGE:?set a local image containing wg, ip and nft}
fixtures=$(cd "${1:?normalized .entries directory}" && pwd)
ram=${2:-512m}
duration=${3:-30}
case "$duration" in ""|*[!0-9]*) exit 2;; esac
tmp=$(mktemp -d)
lab="netaro-vpn-${tmp##*.}"
cleanup(){
    docker rm -f "$lab-client" "$lab-server" "$lab-node" >/dev/null 2>&1 || :
    docker network rm "$lab" >/dev/null 2>&1 || :
    rm -rf "$tmp"
}
trap cleanup EXIT
mkdir "$tmp/data"
cp "$fixtures"/*.entries "$tmp/data/"
if [ -n "${NETARO_BIN_DIR:-}" ]; then
    cp "$NETARO_BIN_DIR"/agent.test "$NETARO_BIN_DIR"/netaro "$NETARO_BIN_DIR"/traffic "$tmp/"
else
    GOARCH=$(docker image inspect --format '{{.Architecture}}' "$image")
    export GOOS=linux GOARCH CGO_ENABLED=0
    go test -c -o "$tmp/agent.test" ./internal/agent
    go build -o "$tmp/netaro" ./cmd/netaro
    go build -o "$tmp/traffic" ./tests/testdata/vpn
fi
docker network create --internal --subnet 198.18.5.0/24 "$lab" >/dev/null
node(){
    docker exec "$lab-node" sh -ec "$1"
}
client(){
    docker exec "$lab-client" sh -ec "$1"
}
for side in node client server; do
    case $side in
        node) addr=2; set -- --memory "$ram" --memory-swap "$ram" --cpus 2 --sysctl net.ipv4.ip_forward=1 ;;
        client) addr=3; set -- ;;
        server) addr=4; set -- ;;
    esac
    docker run -d --name "$lab-$side" --network "$lab" --ip "198.18.5.$addr" --cap-add NET_ADMIN "$@" -v "$tmp:/fixtures:ro" --entrypoint /bin/sh "$image" -c 'sleep 900' >/dev/null
done
docker exec "$lab-server" sh -ec 'ip addr add 198.18.5.5/32 dev lo'
docker exec -d "$lab-server" /fixtures/traffic serve
node 'ip route add 198.18.5.5/32 via 198.18.5.4
GOMEMLIMIT=160MiB NETARO_CATALOG_FILES=/fixtures/data NETARO_ISOLATED=yes NETARO_CATALOG_SPLIT=yes NETARO_CATALOG_VPN=yes NETARO_CATALOG_EXPORT=/tmp /fixtures/agent.test -test.run "^TestLiveCatalogGateway$" -test.v'
docker exec "$lab-node" cat /tmp/agent/test-wg.conf | docker exec -i "$lab-client" sh -ec 'umask 077; sed "/^Address =/d;/^DNS =/d" >/tmp/wg.conf'
node 'rm /tmp/agent/test-wg.conf'
docker exec -d "$lab-node" sh -c 'echo $$ >/tmp/m; exec /fixtures/netaro master /tmp/master 127.0.0.1:8443 >/tmp/master.log 2>&1'
sleep 1
docker exec -d "$lab-node" sh -c 'echo $$ >/tmp/a; exec /fixtures/netaro agent /tmp/agent 127.0.0.1:8443 >/tmp/agent.log 2>&1'
sleep 4
node 'wg show interfaces; nft list tables'
client 'ip link add vpn type wireguard; wg setconf vpn /tmp/wg.conf; ip addr add 10.77.0.2/32 dev vpn; ip link set vpn mtu 1380 up
for target in 198.18.5.4 198.18.5.5; do ip route replace "$target/32" dev vpn; done
/fixtures/traffic check' || { node 'cat /proc/net/netfilter/nfnetlink_queue; nft -t list ruleset | grep -E "queue|53 |comment .*netaro" | cut -c1-195'; docker exec "$lab-server" cat /proc/net/snmp | grep Udp; exit 1; }
snapshot(){
    node 'cd /sys/fs/cgroup; head -1 /proc/uptime; head -1 cpu.stat; cat memory.current memory.peak memory.events
    for role in m a; do p=$(cat /tmp/$role); grep VmRSS /proc/$p/status; cut -d" " -f14-15 /proc/$p/stat; done
    wg show all transfer | cut -f3-4'
}
echo "before ram=$ram seconds=$duration"
snapshot
docker exec -d "$lab-node" sh -ec 'cd /sys/fs/cgroup; while :; do read -r rss <memory.current; echo "$rss" >>/tmp/samples; sleep 0.25; done'
result=0
docker exec "$lab-client" /fixtures/traffic "${duration}s" || result=$?
echo after
snapshot
node 'sort -nr /tmp/samples | head -1'
exit "$result"
