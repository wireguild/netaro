#!/usr/bin/env bash
# Sourced by run.sh. The second generation is staged but initially blocked.
node client rm -f /tmp/wg.ready
node client bash /lab/sessions.sh </dev/null &
session_pid=$!
node client timeout 16 bash -c 'until [[ -e /tmp/wg.ready && -e /tmp/vl.ready && -e /tmp/ss.ready ]]; do sleep .1; done'

# Count bytes at the gateway before and after the key change.
usage() {
    node gateway nft list table inet netaro | awk '
        /ip saddr 10.44.0.2 counter/ {wg+=$NF}
        /mark 0x00000065 counter/ {vl+=$(NF-1)}
        /mark 0x000000c9 counter/ {ss+=$(NF-1)}
        END {print wg,vl,ss}'
}
before=$(usage)
node gateway nft insert rule inet netaro access meta mark '{ 101, 201 }' reject with tcp reset
node gateway xray api rmu --server=127.0.0.1:10085 -tag=vl a.g1
node gateway xray api rmu --server=127.0.0.1:10086 -tag=ss c.g1
node gateway wg set wg0 peer "$client_key" remove
if node client timeout 1 bash -c 'echo probe >/dev/tcp/172.29.231.4/9900'; then
    echo "Old WireGuard key remained usable" >&2
    exit 1
fi
new_key=$(node client bash -eu -c '
    ip addr del 10.44.0.2/24 dev wg0
    ip addr add 10.44.0.3/24 dev wg0
    ip route replace 172.29.231.4/32 dev wg0 src 10.44.0.3
    wg genkey >/tmp/private
    wg set wg0 private-key /tmp/private
    wg show wg0 public-key')
node gateway wg set wg0 peer "$new_key" allowed-ips 10.44.0.3/32
node gateway nft -f - <<'NFT'
flush chain inet netaro access
add rule inet netaro access meta mark {101,201} drop
NFT
node client ip route get "$target" | grep 'dev wg0.*src 10.44.0.3'
node client touch /tmp/changed
wait "$session_pid"
after=$(usage)
echo "Retained generation 1 bytes: $before -> $after"
awk -v old="$before" 'BEGIN {split(old,a)} {for(i=1;i<=3;i++) if(!a[i] || $i<a[i]) exit 1}' <<<"$after"
