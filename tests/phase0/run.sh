#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
project=netaro-stage0-$$
gateway=172.29.231.2
target=172.29.231.4

compose() { docker compose -p "$project" "$@"; }
node() {
    local service=$1
    shift
    docker exec -i "$project-$service-1" "$@"
}
cleanup() {
    if [[ $? != 0 ]]; then
        for service in client vless ss; do
            node "$service" tail -12 /tmp/log </dev/null || true
        done
        node ss grep -i udp /tmp/log </dev/null | tail -10 || true
        node gateway nft list chain inet netaro allow </dev/null || true
        compose logs --tail 5 target || true
    fi
    compose down -v -t 1
}
trap cleanup EXIT
compose up -d --pull never
node gateway uname -rm
node gateway xray version

setup_wg() {
    node "$1" bash -eu -c '
        umask 077
        wg genkey >/tmp/private
        ip link add wg0 type wireguard
        wg set wg0 private-key /tmp/private
        ip link set wg0 up
        ip addr add "$1/24" dev wg0
        wg show wg0 public-key
    ' _ "$2"
}
server_key=$(setup_wg gateway 10.44.0.1)
client_key=$(setup_wg client 10.44.0.2)
node gateway wg set wg0 listen-port 51111 peer "$client_key" allowed-ips 10.44.0.2/32,fd44::2/128
node client wg set wg0 peer "$server_key" endpoint "$gateway:51111" allowed-ips "$target/32,fd42:231::4/128"
node client ip route add "$target" dev wg0
node gateway ip -6 addr add fd44::1/64 dev wg0 nodad
node client ip -6 addr add fd44::2/64 dev wg0 nodad
node client ip -6 route add fd42:231::4/128 dev wg0
node client nft -f - <<'NFT'
table inet no_bypass {
    chain output {
        type filter hook output priority filter;
        ip daddr 172.29.231.4 oifname != "wg0" reject
        ip6 daddr fd42:231::4 oifname != "wg0" reject
    }
}
NFT
node client ip route get "$target" | grep 'dev wg0'
node gateway bash /lab/router.sh

start() {
    local service=$1
    node "$service" bash -c 'umask 077; cat >/tmp/config.json'
    docker exec -d -e SSL_CERT_FILE=/tmp/cert "$project-$service-1" bash -c 'exec xray run -c /tmp/config.json >/tmp/log 2>&1'
    node "$service" bash -c '
        for i in {1..50}; do
            if grep -q "Xray .* started" /tmp/log 2>/dev/null; then exit 0; fi
            sleep .1
        done
        exit 1' </dev/null
}
pair=$(node gateway xray x25519)
private=$(awk 'NR==1 {print $2}' <<<"$pair")
public=$(awk 'NR==2 {print $NF}' <<<"$pair")
id=$(node gateway xray uuid)
id2=$(node gateway xray uuid)
next_id=$(node gateway xray uuid)

node target timeout 10 bash -c 'until [[ -s /tls/cert ]]; do sleep .1; done; cat /tls/cert' | node vless tee /tmp/cert >/dev/null
node gateway timeout 10 bash -c 'until echo >/dev/tcp/172.29.231.4/443 2>/dev/null; do sleep .1; done'
direct() {
    cat <<JSON
{"protocol":"freedom","tag":"$1","streamSettings":{"sockopt":{"mark":$2}},
 "settings":{"finalRules":[{"action":"allow","network":"tcp,udp","ip":["$target","fd42:231::4"]}]}}
JSON
}
start vless <<JSON
{
 "log":{"loglevel":"debug"},
 "api":{"tag":"api","listen":"127.0.0.1:10085","services":["HandlerService","StatsService"]},
 "stats":{},"policy":{"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true}}},
 "inbounds":[{"tag":"vl","port":9443,"protocol":"vless",
   "settings":{"clients":[{"id":"$id","email":"a.g1"},{"id":"$next_id","email":"a.g2"},{"id":"$id2","email":"b.g1"}],"decryption":"none"},
   "streamSettings":{"security":"reality","realitySettings":{
    "target":"$target:443","serverNames":["lab.test"],"privateKey":"$private","shortIds":["12345678"]}}}],
 "routing":{"rules":[
   {"user":["a.g2"],"outboundTag":"a.g2"},{"user":["a.g1"],"outboundTag":"a.g1"},
   {"user":["b.g1"],"outboundTag":"b.g1"}]},
 "outbounds":[{"protocol":"blackhole"},$(direct a.g2 103),$(direct a.g1 101),$(direct b.g1 102)]
}
JSON
forward() {
    cat <<JSON
{"tag":"$1","listen":"127.0.0.1","port":$1,"protocol":"dokodemo-door",
 "settings":{"address":"${2:-$target}","port":${3:-9900},"network":"tcp,udp"}}
JSON
}
remote() {
    cat <<JSON
{"tag":"$1","protocol":"vless","settings":{"vnext":[{"address":"$gateway","port":9443,
   "users":[{"id":"$2","encryption":"none"}]}]},
   "streamSettings":{"security":"reality","realitySettings":{
    "serverName":"lab.test","fingerprint":"chrome","password":"$public","shortId":"12345678"}}}
JSON
}
method=2022-blake3-aes-128-gcm
shared=$(node ss openssl rand -base64 16)
alice=$(node ss openssl rand -base64 16)
next_ss=$(node ss openssl rand -base64 16)
bob=$(node ss openssl rand -base64 16)
start ss <<JSON
{
 "log":{"loglevel":"debug"},
 "api":{"tag":"api","listen":"127.0.0.1:10086","services":["HandlerService","StatsService"]},
 "stats":{},"policy":{"levels":{"0":{"statsUserUplink":true,"statsUserDownlink":true}}},
 "inbounds":[{"tag":"ss","port":9555,"protocol":"shadowsocks","settings":{
   "network":"tcp,udp","method":"$method","password":"$shared","clients":[
     {"email":"c.g1","password":"$alice"},{"email":"c.g2","password":"$next_ss"},{"email":"d.g1","password":"$bob"}]}}],
 "routing":{"rules":[
   {"user":["c.g2"],"outboundTag":"c.g2"},{"user":["c.g1"],"outboundTag":"c.g1"},
   {"user":["d.g1"],"outboundTag":"d.g1"}]},
 "outbounds":[{"protocol":"blackhole"},$(direct c.g2 203),$(direct c.g1 201),$(direct d.g1 202)]
}
JSON
shadowsocks() {
    cat <<JSON
{"tag":"$1","protocol":"shadowsocks","settings":{"servers":[
 {"address":"$gateway","port":9555,"method":"$method","password":"$shared:$2"}]}}
JSON
}
start client <<JSON
{
 "log":{"loglevel":"debug"},
 "inbounds":[$(forward 8001),$(forward 8002),$(forward 8003),$(forward 8004),$(forward 8005),$(forward 8006),
 $(forward 8101 fd42:231::4),$(forward 8103 fd42:231::4),$(forward 8201 "$target" 53),$(forward 8203 "$target" 53)],
 "routing":{"rules":[{"inboundTag":["8005"],"outboundTag":"next-a"},{"inboundTag":["8006"],"outboundTag":"next-c"},
 {"inboundTag":["8003","8103","8203"],"outboundTag":"c"},{"inboundTag":["8004"],"outboundTag":"d"},
 {"inboundTag":["8001","8101","8201"],"outboundTag":"a"},{"inboundTag":["8002"],"outboundTag":"b"}]},
 "outbounds":[$(remote a "$id"),$(remote b "$id2"),$(shadowsocks c "$alice"),$(shadowsocks d "$bob"),
 $(remote next-a "$next_id"),$(shadowsocks next-c "$next_ss")]
}
JSON
case ${1:-} in
    meter|expiry|bench) source "./$1.sh"; exit 0 ;;
    "") ;;
    *) exit 2 ;;
esac
node client bash /lab/check.sh
node gateway wg show wg0 transfer | awk '{print "WireGuard RX/TX", $2, $3; ok=$2>0 && $3>0} END {exit !ok}'
for mark in 101 102; do
    node gateway nft list chain inet netaro allow | grep -E "mark $(printf '0x%08x' "$mark") counter packets [1-9]"
done
for user in a.g1 b.g1; do
    node vless grep -F "email: $user" /tmp/log | head -1
done
for mark in 201 202; do
    for proto in tcp udp; do
        node gateway nft list chain inet netaro allow | grep -E "$proto dport 9900 meta mark $(printf '0x%08x' "$mark") counter packets [1-9]"
    done
done
check_sessions() {
    local service=$1 user=$2
    node "$service" awk -v user="$user" '
        /accepted tcp:/ && $NF == user {print "session", user, $4; seen[$4]=1}
        END {exit (length(seen)<2)}' /tmp/log
}
check_sessions vless a.g1
check_sessions ss c.g1
node client bash /lab/routes.sh
node gateway nft -f - <<'NFT'
add chain inet netaro faults
insert rule inet netaro allow jump faults
NFT
# Exercise the real sockets with the binding missing and with exit 22 unavailable.
node gateway nft -f - <<'NFT'
insert rule inet netaro faults meta mark { 102,202 } counter drop
insert rule inet netaro faults meta mark 201 counter meta mark set 0
NFT
node client bash -eu -c '
    for port in 8003 8004; do
        exec 3<>/dev/tcp/127.0.0.1/$port
        echo denied >&3
        if read -t 1 -r reply <&3; then exit 1; fi
    done'
node gateway nft list table inet netaro | grep -Ec 'counter packets [1-9][0-9]* bytes [0-9]+ drop' | grep -x 2
echo "unbound and unavailable exit PASS"
node gateway nft flush chain inet netaro faults
source ./rotate.sh
source ./restart.sh
