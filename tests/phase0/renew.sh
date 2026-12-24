#!/usr/bin/env bash
set -euo pipefail
echo $$ >/tmp/renewer
sample() {
    [[ ! -e /tmp/$1-stop ]] || return 1
    for port in 10085 10086; do
        xray api statsquery --server="127.0.0.1:$port" | jq -e 'type=="object"' >/dev/null || return 1
    done
    nft list chain inet netaro forward >/dev/null
}

while true; do
    if ! sample "$1"; then
        touch /tmp/skipped
        sleep .5
        continue
    fi
    nft -f - <<'NFT'
flush set inet netaro_ttl leases
add element inet netaro_ttl leases {101,201,301}
NFT
    date +%s%3N >/tmp/renewed
    mv /tmp/renewed "/tmp/$1-renew"
    sleep .5
done
