#!/usr/bin/env bash
set -eu
cd /tmp/six
modprobe tun
modprobe wireguard
for side in apps destination; do
    j=13
    if [[ $side == destination ]]; then j=14; fi
    ip netns add "$side"
    ip link add "$side" type veth peer name eth0 netns "$side"
    ip addr add "198.18.$j.1/24" dev "$side"
    ip link set "$side" up
    ip -n "$side" link set lo up
    ip -n "$side" link set eth0 up
    ip -n "$side" addr add "198.18.$j.2/24" dev eth0
done
app(){ ip netns exec apps "$@"; }
dest(){ ip netns exec destination "$@"; }
sysctl -w net.ipv4.ip_forward=1
dest ip route add default via 198.18.14.1
dest socat TCP4-LISTEN:9900,reuseaddr,fork EXEC:cat &
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=lab.test -addext subjectAltName=DNS:lab.test -keyout key -out cert 2>/dev/null
dest openssl s_server -quiet -accept 443 -cert cert -key key -alpn h2 -www >/tmp/tls.log 2>&1 &
for j in 0 1; do
    dev=$(cat "srv$j.name")
    if [[ $j == 0 ]]; then
        tool=wg
        ip link add "$dev" type wireguard
        app ip link add c0 type wireguard
    else
        tool=awg
        amneziawg-go "$dev" >/tmp/awg-server.log 2>&1
        app amneziawg-go c1 >/tmp/awg-client.log 2>&1
    fi
    "$tool" setconf "$dev" "srv$j.conf"
    ip addr add "10.9$j.0.1/24" dev "$dev"
    ip link set "$dev" up
    # Address and MTU configure the link, not the WireGuard protocol.
    mtu=$(awk -F= '/^MTU[[:space:]]*=/ {gsub(/[[:space:]]/, "", $2); print $2}' "peer$j")
    sed '/^Address/d; /^MTU[[:space:]]*=/d' "peer$j" | app "$tool" setconf "c$j" /dev/stdin
    if [[ -n $mtu ]]; then app ip link set "c$j" mtu "$mtu"; fi
    app ip addr add "10.9$j.0.2/32" dev "c$j"
    app ip link set "c$j" up
    app ip route add "198.18.14.1$j/32" dev "c$j"
done
for j in 0 1 2; do dest ip addr add "198.18.14.1$j/32" dev eth0; done
mkdir /tmp/ccd
cp crl.pem /tmp/crl.pem
echo 'ifconfig-push 10.92.0.2 255.255.255.0' >"/tmp/ccd/$(cat peer2.cn)"
openvpn --config server.ovpn --daemon --log /tmp/server.log
app openvpn --config peer2 --disable-dco --daemon --log /tmp/client.log
timeout 20 bash -c 'until grep -q "Initialization Sequence Completed" /tmp/client.log; do sleep .2; done'
app ip route add 198.18.14.12/32 dev tun0
for j in 3 4; do
    cp "peer$j" "peer$j.json"
    xray run -test -c "peer$j.json" >/dev/null 2>&1
    xray run -c "srv$j.json" >"/tmp/server$j.log" 2>&1 &
    jq --argjson port "800$j" '.inbounds=[{port:$port,listen:"127.0.0.1",protocol:"dokodemo-door",settings:{address:"198.18.14.2",port:9900,network:"tcp"}}]' "peer$j" >"client$j.json"
    app xray run -c "client$j.json" >"/tmp/client$j.log" 2>&1 &
done
sleep 2
dest ip addr add 198.18.14.13/32 dev eth0
ip -n bob route add 198.18.14.13/32 via 10.10.2.1 src 10.80.0.3
cat >/tmp/echo-load <<'LOAD'
set -eu
exec 3<>"/dev/tcp/$1/$2"
printf -v data '%0127d' 1
for i in {1..10}; do echo "$data" >&3; read -t 3 -r line <&3; [[ $data == "$line" ]]; done
start=${EPOCHREALTIME/./}
for i in {1..200}; do
    t=${EPOCHREALTIME/./}
    echo "$data" >&3
    read -t 3 -r line <&3
    now=${EPOCHREALTIME/./}
    [[ $data == "$line" ]]
    echo "$((now-t))"
done >/tmp/times
sort -n /tmp/times | awk -v elapsed="$((now-start))" 'NR==190 {printf "%.3f Mbps p95 %d us\n",204800/elapsed,$1}'
LOAD
measure_cpu(){
    awk '/^cpu /{print $2+$3+$4+$5+$6+$7+$8+$9,$5+$6}' /proc/stat
}
bench(){
    local j ns host port start idle stop rest result
    for j in 0 1 2 3 4 5; do
        ns=apps; host=198.18.14.1$j; port=9900
        if [[ $j == 3 || $j == 4 ]]; then host=127.0.0.1; port=800$j; fi
        if [[ $j == 5 ]]; then ns=bob; host=198.18.14.13; fi
        read -r start idle <<<"$(measure_cpu)"
        result=$(ip netns exec "$ns" timeout 15 bash /tmp/echo-load "$host" "$port")
        read -r stop rest <<<"$(measure_cpu)"
        echo "BENCH $1 $j $result CPU $((100-100*(rest-idle)/(stop-start)))% used $(awk '/MemTotal/{m=$2}/MemAvailable/{print int((m-$2)/1024)}' /proc/meminfo) MiB"
    done
}
nft 'add table ip baseline; add chain ip baseline nat { type nat hook postrouting priority srcnat; }; add rule ip baseline nat oifname "destination" masquerade'
bench base
nft delete table ip baseline
begin=${EPOCHREALTIME/./}
INITIAL=1 XFRM_GUEST=1 /check -test.v -test.run TestGuestPolicy
echo "BENCH apply $((${EPOCHREALTIME/./}-begin)) us"
dest nft 'add table ip reference; add chain ip reference ingress { type filter hook input priority 0; }; add chain ip reference egress { type filter hook output priority 0; }'
for j in 0 1 2 3; do
    dest nft add rule ip reference ingress ip daddr "198.18.14.1$j" counter
    dest nft add rule ip reference egress ip saddr "198.18.14.1$j" counter
done
bench managed
jobs=()
for j in 0 1 2; do
    app ping -c 2 -W 3 "198.18.14.1$j" &
    jobs+=("$!")
done
for port in 8003 8004; do
    app timeout 15 bash -ec 'exec 3<>/dev/tcp/127.0.0.1/$1;echo hello >&3;read -r line <&3;[[ $line == hello ]]' _ "$port" &
    jobs+=("$!")
done
ip netns exec bob ping -c 2 -W 2 198.18.14.13 &
jobs+=("$!")
for pid in "${jobs[@]}"; do wait "$pid" || { ip -s link show "$(cat srv5.name)"; cat /proc/net/xfrm_stat; ip route; ip -s xfrm policy; exit 1; }; done
dest nft -j list chain ip reference ingress | jq -r '.nftables[].rule.expr[]? | .counter.bytes // empty' >/tmp/in
dest nft -j list chain ip reference egress | jq -r '.nftables[].rule.expr[]? | .counter.bytes // empty' >/tmp/out
paste /tmp/in /tmp/out >/tmp/reference
XFRM_GUEST=1 /check -test.v -test.run TestGuestPolicy
LEASE=1 XFRM_GUEST=1 /check -test.v -test.run TestGuestPolicy &
meter=$!
timeout 6 bash -ec 'until test -s /tmp/leased; do sleep .05; done'
app ping -c 1 -W 1 198.18.14.10
kill -KILL "$meter"
wait "$meter" || [[ $? == 137 ]]
start=${EPOCHREALTIME/./}
app ping -i .2 -c 55 -W 1 198.18.14.10 >/tmp/lease-probe
echo "LEASE $(awk '/packets transmitted/ {print $4}' /tmp/lease-probe) replies in $((${EPOCHREALTIME/./}-start)) us"
for j in 0 1 2; do
    if app ping -c 1 -W 1 "198.18.14.1$j"; then exit 1; fi
done
for port in 8003 8004; do
    if app timeout 3 bash -ec 'exec 3<>/dev/tcp/127.0.0.1/$1;echo denied >&3;read -r line <&3;[[ $line == denied ]]' _ "$port"; then exit 1; fi
done
ip netns exec bob ping -c 1 -W 1 198.18.14.13
XFRM_GUEST=1 /check -test.v -test.run TestGuestPolicy
app timeout 12 bash -ec 'exec 3<>/dev/tcp/127.0.0.1/8003; echo before >&3;read -r line <&3;[[ $line == before ]];touch /tmp/connected;until test -f /tmp/strict;do sleep .1;done;echo after >&3;if read -t 2 -r line <&3;then exit 1;fi;exit 0' &
flow=$!
timeout 6 bash -ec 'until test -f /tmp/connected;do sleep .1;done'
begin=${EPOCHREALTIME/./}
STRICT=1 XFRM_GUEST=1 /check -test.v -test.run TestGuestPolicy
echo "BENCH tighten $((${EPOCHREALTIME/./}-begin)) us"
touch /tmp/strict
wait "$flow"
app ping -c 1 -W 2 198.18.14.10
if app ping -c 1 -W 1 198.18.14.11; then exit 1; fi
app ping -i 0.05 -s 512 -c 60 -W 1 198.18.14.10 >/tmp/rate
received=$(awk '/packets transmitted/ {print $4}' /tmp/rate)
echo "RATE $received of 60"
(( received > 0 && received < 50 ))
# Keep the patterns in the disposable guest. Never print a matching line.
umask 077
awk '$1 == "PrivateKey" {print $3}' peer0 peer1 srv0.conf srv1.conf >patterns
[[ $(wc -l <patterns) == 4 ]]
jq -er '.. | objects | (.privateKey, .id, .password) | strings | select(length >= 16)' srv3.json srv4.json >>patterns
for source in server.ovpn peer2 /tmp/{server,alice,bob}/private/key.pem; do
    awk '/BEGIN .*PRIVATE KEY/ {key=1; next} /END .*PRIVATE KEY/ {key=0}
         key && length >= 32 {print; found=1} END {exit !found}' "$source" >>patterns
done
if grep -F -f patterns /tmp/{server,alice,bob}/log /tmp/{awg-client,awg-server,server,client,server3,client3,server4,client4}.log >/dev/null; then
    echo 'Credential found in engine diagnostics' >&2
    exit 1
else
    [[ $? == 1 ]]
fi
echo 'DIAGNOSTICS PASS'
echo 'SIX PASS'
