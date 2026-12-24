#!/usr/bin/env bash
node gateway nft -f - <<'NFT'
table inet netaro_ttl {
    set leases {
        type mark
        flags timeout
        timeout 10s
    }
    chain check_access {
        ct mark @leases return
        meta l4proto tcp counter reject with tcp reset
        counter drop
    }
    chain outbound {
        type filter hook output priority 5;
        meta mark {101,201} ct mark set meta mark jump check_access
    }
    chain inbound {
        type filter hook input priority 5;
        ct mark {101,201} jump check_access
    }
    chain wg_forward {
        type filter hook forward priority 5;
        iifname "wg0" ct mark set 301
        ct mark 301 jump check_access
    }
}
NFT
for fault in missing killed; do
    docker exec -d "$project-gateway-1" bash /lab/renew.sh "$fault"
    node gateway timeout 5 bash -c 'until test -s /tmp/$1-renew; do sleep .05; done' _ "$fault"
    node client timeout 35 bash /lab/probes.sh "$fault" </dev/null &
    probes=$!
    node client timeout 15 bash -c 'until [[ $(ls /tmp/$1-*.ready 2>/dev/null | wc -l) == 5 ]]; do sleep .05; done' _ "$fault"
    node client bash /lab/routes.sh allowed
    node gateway bash -eu -c '
        if [[ $1 == missing ]]; then
            touch /tmp/missing-stop
            timeout 3 bash -c "until test -e /tmp/skipped; do sleep .01; done"
        else
            kill -KILL "$(cat /tmp/renewer)"
        fi' _ "$fault"
    renewed=$(node gateway cat "/tmp/$fault-renew")
    echo "$fault last renewal $renewed"
    node client bash -c 'echo "$2" >/tmp/$1-start' _ "$fault" "$renewed"
    wait "$probes"
    node client bash /lab/routes.sh denied
    node gateway nft list chain inet netaro_ttl check_access | grep -E 'counter packets [1-9].*drop'
    if [[ $fault == missing ]]; then
        node gateway bash -eu -c 'kill "$(cat /tmp/renewer)"'
    fi
done
