#!/usr/bin/env bash
# All Docker management under test happens in a disposable guest with no NIC.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/guest/lab"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -tags nofrontend -c -o "$work/guest/check" ./internal/agent
cp tests/phase0/{dns.sh,echo.sh,target.sh,tls.conf} "$work/guest/lab/"
cp tests/docker-guest.sh "$work/guest/init"
chmod 755 "$work/guest/init"
docker build --platform linux/amd64 -t netaro-check:docker-vm - <<'BUILD'
FROM netaro-check:vm-amd64
RUN apk add --no-cache docker docker-cli-compose iptables ip6tables e2fsprogs
BUILD
docker save -o "$work/guest/amd64.tar" netaro-check:{phase,pki,awg,egress}-amd64
docker save --platform linux/amd64 -o "$work/guest/nginx.tar" nginx:1.31.4-alpine3.24
vm=(docker run --rm --platform linux/amd64 --network none netaro-check:docker-vm)
"${vm[@]}" cat /boot/vmlinuz-virt >"$work/kernel"
"${vm[@]}" bash -o pipefail -c 'cd /; find bin etc lib opt root run sbin tmp usr var | cpio --quiet -o -H newc | gzip -1' >"$work/root.gz"
(cd "$work/guest"; find . | cpio -o -H newc | gzip -1) >>"$work/root.gz"
qemu-system-x86_64 -machine q35 -cpu max -accel tcg -smp 4 -m 4096 -nographic -no-reboot -nic none \
    -kernel "$work/kernel" -initrd "$work/root.gz" -append 'console=ttyS0 rdinit=/init quiet panic=1' </dev/null | tee "$work/log"
if grep -qE -- '--- (FAIL|SKIP):' "$work/log"; then exit 1; fi
for test in Managed Certificates Egress DockerIKE Proxies; do
    grep -q -- "--- PASS: Test$test " "$work/log"
done
[[ $(grep -c -- '--- PASS: TestNested ' "$work/log") == 2 ]]
grep -q 'DOCKER AMD64 PASS' "$work/log"
