#!/usr/bin/env bash
# Build the pinned module in Docker. Only the networkless guest loads it.
set -euo pipefail
cd "$(dirname "$0")/.."
commit=63ed35de3d3f135b17e8eae0b84949e7700303be
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
git clone -q --depth 1 --branch v3.1.20261113-02 https://github.com/amnezia-vpn/amneziawg-linux-kernel-module.git "$work/module"
test "$(git -C "$work/module" rev-parse HEAD)" = "$commit"
docker build --platform linux/arm64 -f tests/awg-kernel.Dockerfile -t netaro-awg-kernel-vm "$work/module"
vm=netaro-awg-kernel-vm
docker run --network none --rm "$vm" cat /boot/vmlinuz-virt >"$work/kernel"
docker save netaro-local:awg >"$work/awg.tar"
docker run --network none --rm --entrypoint cat netaro-local:awg /usr/bin/awg >"$work/awg"
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go test -tags nofrontend -c -o "$work/check" ./internal/agent
docker run --network none --rm -v "$work/check:/lab/check:ro" -v "$work/awg.tar:/lab/awg.tar:ro" -v "$work/awg:/lab/awg:ro" -v "$PWD/tests/awg-kernel-init.sh:/guest:ro" "$vm" bash -euo pipefail -c '
 cd /
 install -m755 /guest init
 install -m755 /lab/awg usr/bin/awg
 cp /lab/awg.tar /lab/check .
 find bin etc lib opt root run sbin tmp usr var init check awg.tar | cpio --quiet -o -H newc | gzip -1' >"$work/root.gz"
cpu=max
accel=tcg
if [[ $(uname -sm) == "Darwin arm64" ]]; then cpu=host; accel=hvf; fi
local_awg=no
if [[ ${NETARO_TEST_LOCAL_BUILDS:-} == yes && ${NETARO_TEST_AWG_TAG:-} == netaro-local:awg ]]; then
    local_awg=yes
fi
soak=no
if [[ ${1:-} == soak ]]; then soak=yes; fi
qemu-system-aarch64 -machine virt -cpu "$cpu" -accel "$accel" -smp 3 -m 2560 -nographic -nic none -no-reboot \
 -kernel "$work/kernel" -initrd "$work/root.gz" -append "console=ttyAMA0 rdinit=/init quiet panic=1 netaro-soak=$soak netaro-local-awg=$local_awg" </dev/null | tee "$work/log"
grep -q -- '--- PASS: TestGuestAWGSwitch' "$work/log"
grep -q 'AWG KERNEL PASS' "$work/log"
if [[ $soak == yes ]]; then
    [[ $(grep -c 'kernel load duration=.*loss=0' "$work/log") == 3 ]]
fi
