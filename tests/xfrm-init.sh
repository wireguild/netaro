#!/usr/bin/env bash
set -eu
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
mkdir -p /proc /sys /dev /run /tmp
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
exec </dev/console >/dev/console 2>&1
ln -s /proc/self/fd/0 /dev/stdin
trap 'poweroff -f' EXIT
ip link set lo up
for m in xfrm_interface xfrm_user esp4 esp6 ipv6 veth nf_tables nft_nat nft_masq nft_limit; do modprobe "$m" || true; done
if grep -q 'netaro-restart=' /proc/cmdline; then
    if [[ $(uname -m) == x86_64 ]]; then modprobe virtio_pci; else modprobe virtio_mmio || true; fi
    modprobe virtio_blk
    ls /sys/block
    modprobe wireguard
    timeout 4 bash -c 'until test -b /dev/vda; do sleep .1; done'
    [[ $(cat /sys/block/vda/serial) == netaro-disposable ]]
    phase=$(sed -n 's/.*netaro-restart=\([^ ]*\).*/\1/p' /proc/cmdline)
    if [[ $phase == reboot ]] && tar -tf /dev/vda 2>/dev/null | grep -q '^restart/boot-id$'; then
        phase=after
    fi
    if [[ $phase != after ]]; then
        NETARO_RESTART=before /check -test.v -test.run TestGuestRestart
        cp /proc/sys/kernel/random/boot_id /tmp/restart/boot-id
        tar -C /tmp -cf /dev/vda restart
        if [[ $phase == reboot ]]; then
            sync
            echo 'REBOOT REQUESTED'
            reboot -f
            exit 1
        fi
    else
        tar -C /tmp -xf /dev/vda
        previous=$(cat /tmp/restart/boot-id)
        [[ -n $previous && $previous != "$(cat /proc/sys/kernel/random/boot_id)" ]]
        NETARO_RESTART=after /check -test.v -test.run TestGuestRestart
    fi
    sync
    echo 'RESTART PASS'
    exit
fi
if grep -q 'netaro-faults=1' /proc/cmdline; then
    NETARO_FAULT_GUEST=yes NETARO_ISOLATED=yes /check -test.v -test.run '^Test(GuestFailures|EngineDiagnostics|CContainerOOM|CyclePreviousOOM|UnavailableHost|LivePort|COpenVPN|Lockout)$'
    echo 'FAULTS PASS'
    exit
fi
XFRM_GUEST=1 /check -test.v -test.run "TestGuestIKE|TestFormats"
lab=$(cat /tmp/six/srv5.name)
ip link add "$lab" type xfrm if_id "$(cat /tmp/ifid)"
ip link set "$lab" up
ip -d link show "$lab"
ip addr add 10.80.0.1/24 dev "$lab"
ip -6 addr add fd80::1/64 dev "$lab" nodad
ip netns add nat
ip link add wan type veth peer name edge netns nat
ip addr add 198.18.11.1/24 dev wan
ip link set wan up
ip -n nat link set lo up
ip -n nat addr add 198.18.11.2/24 dev edge
ip -n nat link set edge up
ip netns exec nat sysctl -w net.ipv4.ip_forward=1
ip netns exec nat nft -f - <<'NFT'
table ip testnat {
 chain nat_out {
  type nat hook postrouting priority srcnat;
  oifname "edge" masquerade
 }
}
NFT
launch() {
    local id=$1
    local -a ns=()
    if [[ $id != server ]]; then ns=(ip netns exec "$id"); fi
    cat >"/tmp/$id/daemon.conf" <<EOF
include /etc/strongswan.conf
charon {
  install_routes = no
  prefer_best_path = yes
  plugins {
    bypass-lan {
      load = no
    }
    vici {
      socket = unix:///tmp/$id/control
    }
  }
}
EOF
    "${ns[@]}" unshare -m bash -ec 'mount --make-rprivate /; mount -t tmpfs tmpfs /run; export STRONGSWAN_CONF=/tmp/$1/daemon.conf; exec /usr/lib/strongswan/charon' _ "$id" >"/tmp/$id/log" 2>&1 &
    timeout 10 bash -c 'until test -S /tmp/$1/control; do sleep .1; done' _ "$id"
    ctl "$id" --load-all --file "/tmp/$id/swanctl.conf"
}
ctl() {
    local id=$1
    shift
    timeout 20 swanctl "$@" --uri "unix:///tmp/$id/control"
}
# Separate network namespaces exercise IPv6 IKE and ESP without an IPv4 underlay.
for id in server6 client6; do
    ip netns add "$id"
    ip -n "$id" link set lo up
done
ip -n server6 link add uplink type veth peer name clientwan netns client6
ip -n server6 -6 addr add 2001:db8:11::1/64 dev uplink nodad
ip -n client6 -6 addr add 2001:db8:11::2/64 dev clientwan nodad
ip -n server6 link set uplink up
ip -n client6 link set clientwan up
ip -n server6 link add protected type xfrm if_id "$(cat /tmp/ifid6)"
ip -n server6 link set protected up
ip -n server6 addr add 10.80.0.1/24 dev protected
ip -n server6 -6 addr add fd80::1/64 dev protected nodad
launch server6
launch client6
ctl client6 --initiate --child "$(cat /tmp/alice/child)" --timeout 12
ip -n client6 -6 route add fd80::1/128 via 2001:db8:11::1 src fd80::2
ip netns exec client6 ping -6 -c 1 -W 3 fd80::1
echo 'IKE IPv6 PASS'
launch server
j=0
for id in alice bob; do
    j=$((j+1))
    ip netns add "$id"
    ip -n "$id" link set lo up
    ip -n nat link add "$id" type veth peer name uplink netns "$id"
    ip -n nat addr add "10.10.$j.1/24" dev "$id"
    ip -n nat link set "$id" up
    ip -n "$id" addr add "10.10.$j.2/24" dev uplink
    ip -n "$id" link set uplink up
    ip -n "$id" route add default via "10.10.$j.1"
    ip -n nat -6 addr add "fd10:$j::1/64" dev "$id" nodad
    ip -n "$id" -6 addr add "fd10:$j::2/64" dev uplink nodad
    launch "$id"
    ctl "$id" --initiate --child "$(cat "/tmp/$id/child")" --timeout 12
    ip -n "$id" route add 10.80.0.1/32 via "10.10.$j.1" src "10.80.0.$((j+1))"
    ip netns exec "$id" ping -c 1 -W 2 10.80.0.1
    ip -n "$id" -6 route add fd80::1/128 via "fd10:$j::1" src "fd80::$((j+1))"
    ip netns exec "$id" ping -6 -c 1 -W 3 fd80::1
done
state=$(ctl server --list-sas)
[[ $(grep -c 'TUNNEL-in-UDP' <<<"$state") == 2 ]]
[[ $(grep -c "remote 'CN=.*198.18.11.2" <<<"$state") == 2 ]]
ctl alice --rekey --child "$(cat /tmp/alice/child)"
sleep 1
ip netns exec alice ping -c 1 -W 2 10.80.0.1
ip link add alternate type veth peer name mobile netns alice
ip addr add 198.18.12.1/24 dev alternate
ip link set alternate up
ip -n alice addr add 198.18.12.2/24 dev mobile
ip -n alice link set mobile up
ip -n alice route replace default via 198.18.12.1 dev mobile
ip -n alice route replace 10.80.0.1/32 via 198.18.12.1 src 10.80.0.2
ip -n alice addr del 10.10.1.2/24 dev uplink
ip -n alice link set uplink down
alice_identity=$(cat /tmp/alice/identity)
for _ in {1..20}; do
    state=$(ctl server --list-sas)
    if grep -Fq "remote 'CN=$alice_identity' @ 198.18.12.2" <<<"$state"; then break; fi
    sleep .25
done
grep -Fq "remote 'CN=$alice_identity' @ 198.18.12.2" <<<"$state"
ip netns exec alice ping -c 1 -W 2 10.80.0.1
ip netns exec bob ping -c 1 -W 2 10.80.0.1
# Withdraw only Bob's connection and retry with his original credentials.
bob=$(cat /tmp/bob/child)
ctl server --load-conns --file /tmp/paused/swanctl.conf
ctl server --terminate --ike "$bob" --timeout 12
# Wait for the client to process DELETE before testing a fresh connection.
for _ in {1..40}; do
    state=$(ctl bob --list-sas)
    if [[ -z $state ]]; then break; fi
    sleep .1
done
[[ -z $state ]]
if ctl bob --initiate --child "$bob" --timeout 8; then
    echo 'Suspended IKE client was admitted'
    exit 1
fi
ip netns exec alice ping -c 1 -W 2 10.80.0.1
ctl server --load-conns --file /tmp/server/swanctl.conf
ctl bob --initiate --child "$bob" --timeout 12
echo 'IKE suspend and resume PASS'
bash /six.sh
echo 'XFRM PASS'
