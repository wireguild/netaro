#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
# runc cannot pivot_root from the kernel's initial rootfs.
if [[ ${1:-} != ready ]]; then
    mkdir /guest-root
    mount -t tmpfs -o size=1850m none /guest-root
    cp -a bin etc lib opt root run sbin tmp usr var init check awg.tar /guest-root/
    exec switch_root /guest-root /init ready
fi
mkdir -p /proc /sys /dev /run /tmp
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
exec </dev/console >/dev/console 2>&1
trap 'rc=$?; if [[ $rc != 0 ]]; then echo "GUEST FAILURE $LINENO"; tail -10 /tmp/docker.log || true; fi; poweroff -f' EXIT
ln -s /proc/self/fd/0 /dev/stdin
mkdir -p /dev/pts /sys/fs/cgroup
mount -t devpts devpts /dev/pts
mount -t cgroup2 none /sys/fs/cgroup
mount -t tmpfs none /run
ip link set lo up
for m in tun wireguard amneziawg veth nf_tables nft_nat nft_masq; do modprobe "$m"; done
uname -r
grep '^amneziawg ' /proc/modules
cat /sys/module/amneziawg/version
awg --version
dockerd --bridge=none --iptables=false --ip6tables=false --storage-driver=vfs >/tmp/docker.log 2>&1 &
timeout 50 bash -ec 'until docker info >/dev/null 2>&1; do sleep .3; done'
docker load -q -i /awg.tar
NETARO_AWG_IMAGE=$(docker image inspect netaro-local:awg --format '{{.Id}}')
export NETARO_AWG_IMAGE
echo "$NETARO_AWG_IMAGE"
sysctl -w net.ipv4.ip_forward=1
for side in client target; do
    j=1
    if [[ $side == target ]]; then j=2; fi
    ip netns add "$side"
    ip link add "$side" type veth peer name eth0 netns "$side"
    ip addr add "198.18.$j.1/24" dev "$side"
    ip link set "$side" up
    ip -n "$side" link set lo up
    ip -n "$side" link set eth0 up
    ip -n "$side" addr add "198.18.$j.2/24" dev eth0
done
if grep -qw netaro-local-awg=yes /proc/cmdline; then
    export NETARO_TEST_LOCAL_BUILDS=yes NETARO_TEST_AWG_TAG=netaro-local:awg
fi
if grep -qw netaro-soak=yes /proc/cmdline; then export NETARO_AWG_SOAK=yes; fi
NETARO_AWG_GUEST=yes /check -test.v -test.run '^TestGuestAWGSwitch$' -test.timeout 12m
echo 'AWG KERNEL PASS'
# Let the serial console drain before the EXIT trap powers off the guest.
sleep 1
