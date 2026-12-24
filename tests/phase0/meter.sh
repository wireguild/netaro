#!/usr/bin/env bash
# Measure WG inner IP bytes separately from Xray's application-level counters.
node gateway nft -f - <<'NFT'
table inet accounting {
    chain count {
        type filter hook forward priority -10;
        iifname "wg0" counter
        oifname "wg0" counter
    }
}
NFT
node client nft -f - <<'NFT'
table inet reference {
    chain outbound {
        type filter hook output priority -10;
        oifname "wg0" counter
    }
    chain inbound {
        type filter hook input priority -10;
        iifname "wg0" counter
    }
}
NFT
node client bash -eu -c '
    exec 3<>/dev/tcp/172.29.231.4/9900
    echo ping >&3
    read -r reply <&3'
sleep .3
wg_sample() {
    node gateway bash -eu -c '
        nft list chain inet accounting count | awk "/counter/ {print \$NF}"
    '
    node client nft list table inet reference | awk '/counter/ {print $NF}'
}
proxy_sample() {
    for port in 10085 10086; do
        node gateway xray api statsquery --server="127.0.0.1:$port" -pattern "user>>>" "$@"
    done
}
proxy_sample -reset >/dev/null
before=$(wg_sample)
node client bash /lab/volume.sh
sleep .5
after=$(wg_sample)
paste <(echo "$before") <(echo "$after") | awk '
    {d[NR]=$2-$1}
    END {
        print "WG IP bytes",d[1],d[2],"client",d[3],d[4]
        if (NR!=4 || d[1]<1000 || d[2]<1000 || d[1]!=d[3] || d[2]!=d[4]) exit 1
    }'
verify_counts() {
    node gateway jq -se --argjson reset "$1" '
        [.[].stat[]] | map({key:.name,value:(.value // 0)}) | from_entries as $counts |
        [range(1;5) as $i | ("user>>>"+(["","a","b","c","d"][$i])+".g1>>>traffic>>>") as $key |
            ($counts[$key+"uplink"] == (10+$i)*100*$reset),
            ($counts[$key+"downlink"] == (10+$i)*114*$reset)] | all'
}
proxy_sample -reset | verify_counts 1
proxy_sample | verify_counts 0

node client timeout 6 bash /lab/continuous.sh cap "$target" 9900 172.29.231.21 </dev/null &
flow=$!
node gateway bash -eu -c '
    bytes() { nft list chain inet accounting count | awk "/counter/ && !/reject|drop/ {s+=\$NF} END {print s}"; }
    base=$(bytes)
    for i in {1..20}; do
        sleep .2
        if (( $(bytes)-base >= 1000 )); then
            nft insert rule inet accounting count iifname wg0 tcp dport 9900 counter reject with tcp reset
            nft insert rule inet accounting count oifname wg0 counter drop
            total=$(bytes)
            echo "WG cap=1000 overshoot=$((total-base-1000))"
            exit 0
        fi
    done
    exit 1'
if wait "$flow"; then exit 1; fi
node gateway nft list chain inet accounting count | grep -E 'counter packets [1-9].*reject'
