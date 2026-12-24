# Input is one serial log from tests/xfrm.sh.
BEGIN {
    split("WG AWG OpenVPN VLESS Shadowsocks IKEv2", names)
}
$1 == "BENCH" && ($2 == "base" || $2 == "managed") {
    if (NF != 13 || $3 !~ /^[0-5]$/ || $4 !~ /^[0-9]+[.][0-9]+$/ || $4 <= 0 ||
        $7 !~ /^[0-9]+$/ || $7 <= 0 || $10 !~ /^[0-9]+%$/ || $10+0 > 95 ||
        $12 !~ /^[0-9]+$/ || $12 <= 0 || $12 > 1200) bad = 1
    count[$2,$3]++
    rate[$2,$3] = $4
    latency[$2,$3] = $7
}
$1 == "BENCH" && ($2 == "apply" || $2 == "tighten") {
    timing[$2]++
    if ($3 !~ /^[0-9]+$/ || $3 <= 0 || $3 > 2000000) bad = 1
}
/^XFRM PASS/ { passed++ }
END {
    if (bad) exit 1
    for (i=0; i<6; i++) {
        if (count["base",i] != 1 || count["managed",i] != 1 || rate["base",i] <= 0 || latency["base",i] <= 0) {
            bad = 1
            continue
        }
        speed = rate["managed",i] / rate["base",i]
        delay = latency["managed",i] / latency["base",i]
        printf "%s throughput %.1f%% p95 %.2fx\n", names[i+1], 100*speed, delay
        if (speed < 0.7 || delay > 2) bad = 1
    }
    if (passed != 1 || timing["apply"] != 1 || timing["tighten"] != 1 || bad) exit 1
    print "BUDGET PASS"
}
