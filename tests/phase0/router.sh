#!/usr/bin/env bash
set -euo pipefail
# Two egress identities in one isolated bridge, observable at the receiver.
for exit_id in 21 22; do
    ip addr add "172.29.231.$exit_id/32" dev eth0
    ip -6 addr add "fd42:231::$exit_id/128" dev eth0 nodad
done
nft -f - <<'NFT'
table inet netaro {
    chain forward {
        type filter hook forward priority filter;
        iifname "wg0" ip saddr 10.44.0.2 counter
        iifname "wg0" meta mark set 301 jump allow
    }
    chain output {
        type filter hook output priority filter;
        meta l4proto { tcp, udp } th dport { 53, 9900 } jump allow
    }
    chain access {
        meta mark {103,203} drop
    }
    chain allow {
        jump access
        meta mark {103,203} counter accept
        tcp dport 9900 meta mark 101 counter accept
        tcp dport 9900 meta mark 102 counter accept
        tcp dport 9900 meta mark 201 counter accept
        tcp dport 9900 meta mark 202 counter accept
        udp dport 9900 meta mark 201 counter accept
        udp dport 9900 meta mark 202 counter accept
        meta mark { 101,102,201,202,301 } counter accept
        counter drop
    }
    chain exits {
        type nat hook postrouting priority srcnat;
        meta mark {101,103,201,203,301} snat ip to 172.29.231.21
        meta mark {102,202} snat ip to 172.29.231.22
        meta mark {101,103,201,203,301} snat ip6 to fd42:231::21
        meta mark {102,202} snat ip6 to fd42:231::22
    }
}
NFT
