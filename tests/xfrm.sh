#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
case ${NETARO_ARCH:-arm64} in
    arm64)
        vm=netaro-xfrm-vm
        awg=netaro-local:awg
        egress=netaro-egress
        qemu=(qemu-system-aarch64 -machine virt)
        console=ttyAMA0
        device=virtio-blk-device ;;
    amd64)
        vm=netaro-check:vm-amd64
        awg=netaro-check:awg-amd64
        egress=netaro-check:egress-amd64
        qemu=(qemu-system-x86_64 -machine q35)
        console=ttyS0
        device=virtio-blk-pci ;;
    *) echo "Unsupported NETARO_ARCH" >&2; exit 2 ;;
esac
vm=${NETARO_FIXTURE_VM:-$vm}
awg=${NETARO_FIXTURE_AWG:-$awg}
egress=${NETARO_FIXTURE_EGRESS:-$egress}
runner=()
boot=(-no-reboot)
run_guest(){
    ${runner[@]+"${runner[@]}"} "${qemu[@]}" -cpu max -accel tcg -smp 2 -m 1536 -nographic "${boot[@]}" -nic none \
        -kernel "$work/kernel" -initrd "$work/root.gz" "$@" </dev/null | tee "$work/log"
}
work=$(mktemp -d "${TMPDIR:-/tmp}/netaro.XXXXXXXXXX")
trap 'rm -f "$work/state.raw" "$work/kernel" "$work/root.gz" "$work/log" "$work/awg.tar" "$work/sing-box"; rmdir "$work"' EXIT
docker run --platform "linux/${NETARO_ARCH:-arm64}" --network none --rm "$vm" cat /boot/vmlinuz-virt >"$work/kernel"
docker run --platform "linux/${NETARO_ARCH:-arm64}" --network none --rm --entrypoint tar "$awg" -cf - usr/bin/awg usr/bin/amneziawg-go >"$work/awg.tar"
extra=()
if [[ ${1:-} == faults ]]; then
    docker run --platform "linux/${NETARO_ARCH:-arm64}" --network none --rm --entrypoint cat "$egress" /usr/bin/sing-box >"$work/sing-box"
    extra=(-v "$work/sing-box:/lab-box:ro")
fi
docker run --platform "linux/${NETARO_ARCH:-arm64}" --network none --rm ${extra[@]+"${extra[@]}"} -v "$work/awg.tar:/awg.tar:ro" -v "$PWD/tests/six.sh:/six.sh:ro" -v "$PWD/tests/xfrm-init.sh:/lab-init:ro" -v "${NETARO_TEST_BIN:-$PWD/bin/netaro-test}:/check:ro" "$vm" bash -o pipefail -c '
    cd /
    tar -xf awg.tar
    if [[ -f /lab-box ]]; then install -m755 /lab-box /usr/bin/sing-box; fi
    cp lab-init init
    chmod 755 init
    find bin etc lib opt root run sbin tmp usr var init check six.sh | cpio --quiet -o -H newc | gzip -1' >"$work/root.gz"
if [[ -n ${NETARO_QEMU_IMAGE:-} ]]; then
    runner=(docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges
        --memory 3g --pids-limit 128 -v "$work:$work" "$NETARO_QEMU_IMAGE" timeout 600)
fi
if [[ ${1:-} == faults ]]; then
    run_guest -append "console=$console rdinit=/init quiet panic=1 netaro-faults=1"
    grep -q 'FAULTS PASS' "$work/log"
    grep -q -- '--- PASS: TestGuestFailures ' "$work/log"
    exit
fi
if [[ ${1:-} == restart || ${1:-} == reboot ]]; then
    ${runner[@]+"${runner[@]}"} qemu-img create -f raw "$work/state.raw" 32M
    if [[ $1 == reboot ]]; then
        boot=(-action reboot=reset)
        run_guest -drive "file=$work/state.raw,if=none,id=state,format=raw" -device "$device,drive=state,serial=netaro-disposable" \
            -append "console=$console rdinit=/init quiet panic=1 netaro-restart=reboot"
        grep -q 'REBOOT REQUESTED' "$work/log"
        grep -q 'RESTART PASS' "$work/log"
        [[ $(grep -c -- '--- PASS: TestGuestRestart' "$work/log") == 2 ]]
        exit
    fi
    for phase in before after; do
        run_guest -drive "file=$work/state.raw,if=none,id=state,format=raw" -device "$device,drive=state,serial=netaro-disposable" \
            -append "console=$console rdinit=/init quiet panic=1 netaro-restart=$phase"
        grep -q 'RESTART PASS' "$work/log"
    done
    exit
fi
run_guest -append "console=$console rdinit=/init quiet panic=1"
grep -q 'XFRM PASS' "$work/log"
