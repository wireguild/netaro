#!/bin/bash
set -euo pipefail
[[ $$ == 1 && $(uname -m) == x86_64 ]] || exit 2
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
if [[ ${1:-} != real ]]; then
    mkdir /newroot
    mount -t tmpfs -o size=3300m tmpfs /newroot
    cp -a /{bin,etc,lib,opt,root,run,sbin,tmp,usr,var,init,lab,check,*.tar} /newroot/
    exec switch_root /newroot /init real
fi
mkdir -p /proc /sys /dev /run /tmp
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
exec </dev/console >/dev/console 2>&1
trap 'poweroff -f' EXIT
ln -s /proc/self/fd /dev/fd
ln -s /proc/self/fd/0 /dev/stdin
mount -t cgroup2 none /sys/fs/cgroup
mount -t tmpfs none /run
mkdir -p /dev/pts /dev/shm
mount -t devpts none /dev/pts
mount -t tmpfs none /dev/shm
ip link set lo up
sysctl -w net.ipv4.ip_forward=1
for m in overlay veth tun wireguard bridge br_netfilter nf_tables nft_nat nft_masq xfrm_interface xfrm_user esp4 xt_MASQUERADE; do modprobe "$m" || true; done
echo 'starting Docker'
start(){
 dockerd --storage-driver=vfs --feature containerd-snapshotter=false --bridge=none --iptables=false >/tmp/daemon 2>&1 &
 pid=$!
 for i in {1..100}; do test -S /var/run/docker.sock && docker info >/dev/null 2>&1 && return; sleep .2; done
 tail -15 /tmp/daemon; exit 1
}
start
docker version --format '{{.Server.Version}} {{.Server.Arch}}'
docker load -q -i /amd64.tar
docker tag netaro-check:phase-amd64 netaro-phase0
docker tag netaro-check:egress-amd64 netaro-egress
for ref in netaro-check:{phase,pki,awg,egress}-amd64; do
    [[ $(docker inspect --type image -f '{{.Os}}/{{.Architecture}}' "$ref") == linux/amd64 ]]
done
export NETARO_TEST_BIN=/check
export NETARO_AWG_IMAGE NETARO_EXIT_IMAGE NETARO_PKI_IMAGE NETARO_XRAY_IMAGE
NETARO_AWG_IMAGE=$(docker inspect -f '{{.Id}}' netaro-check:awg-amd64)
NETARO_EXIT_IMAGE=$(docker inspect -f '{{.Id}}' netaro-egress)
NETARO_PKI_IMAGE=$(docker inspect -f '{{.Id}}' netaro-check:pki-amd64)
NETARO_XRAY_IMAGE=$(docker inspect -f '{{.Id}}' netaro-phase0)
for phase in before after; do
 if [[ $phase == after ]]; then
  kill -TERM "$pid"; wait "$pid" || true; start
 fi
 docker run -d --rm --name gw --network host --cap-add NET_ADMIN netaro-phase0 sleep 600
 NETARO_NESTED="$phase" /check -test.v -test.run '^TestNested$'
done
docker rm -f gw
# Both tests use the guest network and the same subnet. Check teardown immediately.
NETARO_DOCKER_GUEST=yes /check -test.v -test.run '^TestDockerIKE$'
/check -test.v -test.run '^Test(Managed|Certificates|Egress)$'
docker load -q -i /nginx.tar
docker network create --internal --subnet 198.18.8.0/24 lab
mkdir /tls
for i in 2 3 4; do
 case "$i" in
  2) role=gateway; cmd=(sleep infinity);;
  3) role=client; cmd=(sleep infinity);;
  4) role=target; cmd=(bash /lab/target.sh);;
 esac
 docker run -d --name "px-$role-1" --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 --network lab --ip "198.18.8.$i" -v /lab:/lab:ro -v /tls:/tls netaro-phase0 "${cmd[@]}"
done
docker run -d --network container:px-target-1 -v /tls:/tls:ro -v /lab/tls.conf:/etc/nginx/conf.d/default.conf:ro --entrypoint sh nginx:1.31.4-alpine3.24 -c 'until test -s /tls/cert; do sleep .1; done; exec nginx -g "daemon off;"'
# Docker starts nginx asynchronously while the target generates its key.
# Wait for the TLS endpoint from the gateway before starting Reality.
docker exec px-gateway-1 timeout 30 bash -ec '
  until openssl s_client -connect 198.18.8.4:443 -servername lab.test -CAfile /tls/cert -verify_return_error </dev/null >/dev/null 2>&1; do
    sleep .2
  done'
NETARO_PROXY_TEST=px /check -test.v -test.run '^TestProxies$'
echo 'DOCKER AMD64 PASS'
