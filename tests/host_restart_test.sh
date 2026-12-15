#!/usr/bin/env bash

set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
image=${1:-netaro:ci}
vpn_image=${2:-netaro-awg:ci}
test_dir=$(mktemp -d)
vm_pid=
cli=
cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    if declare -p guest >/dev/null 2>&1 &&
       "${guest[@]}" sudo journalctl -b -u docker.service -u netaro-awg-gate.service -n 35 --no-pager >&2; then
      :
    elif [ -f "$test_dir/serial.log" ]; then
      tail -n 60 "$test_dir/serial.log" >&2
    fi
  fi
  if [ -n "$vm_pid" ]; then
    kill "$vm_pid" 2>/dev/null || true
    wait "$vm_pid" 2>/dev/null || true
  fi
  if [ -n "$cli" ]; then docker rm "$cli" >/dev/null 2>&1 || true; fi
  rm -rf -- "$test_dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

arch=$(docker image inspect --format '{{.Architecture}}' "$image")
case "$arch" in
  amd64) machine=q35; qemu="qemu-system-x86_64" ;;
  arm64) machine=virt; qemu="qemu-system-aarch64" ;;
  *) printf 'Unsupported guest architecture %s\n' "$arch" >&2; exit 2 ;;
esac
if [ -n "${NETARO_QEMU_FIRMWARE:-}" ]; then
  firmware=(-bios "$NETARO_QEMU_FIRMWARE")
elif [ "$arch" = amd64 ]; then
  cp /usr/share/OVMF/OVMF_VARS_4M.fd "$test_dir/ovmf-vars.fd"
  firmware=(-drive "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd"
            -drive "if=pflash,format=raw,file=$test_dir/ovmf-vars.fd")
else
  firmware=(-bios "$(dirname "$(command -v "$qemu")")/../share/qemu/edk2-aarch64-code.fd")
fi
accel=(-accel tcg -cpu max)
if [ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = "$arch" ]; then
  accel=(-accel hvf -cpu host)
elif [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
  accel=(-accel kvm -cpu host)
fi

CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -o "$test_dir/awg.test" ./internal/awg
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -o "$test_dir/panel.test" ./internal/panel
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -o "$test_dir/netaro" ./cmd/netaro
cli=$(docker create docker:29.4.0-dind)
docker cp "$cli:/usr/local/bin/docker" "$test_dir/docker"
docker cp "$cli:/usr/local/libexec/docker/cli-plugins/docker-compose" "$test_dir/docker-compose"
cp installer/cluster.sh "$test_dir/installer-cluster.sh"
cp tests/host_restart_guest.sh tests/managed_vpn_guest.sh build/compose.yml netaro.conf.example "$test_dir/"

if [ -n "${NETARO_TEST_VM_IMAGE:-}" ]; then
  qemu-img convert -O qcow2 "$NETARO_TEST_VM_IMAGE" "$test_dir/guest.img"
else
  base=https://cloud-images.ubuntu.com/minimal/releases/noble/release
  filename="ubuntu-24.04-minimal-cloudimg-$arch.img"
  curl -fsSL --retry 3 --connect-timeout 15 --max-time 240 "$base/$filename" -o "$test_dir/$filename"
  curl -fsSL --retry 3 --connect-timeout 15 --max-time 30 "$base/SHA256SUMS" -o "$test_dir/SHA256SUMS"
  ( cd "$test_dir"; awk -v file="*$filename" '$2 == file' SHA256SUMS | shasum -a 256 -c )
  mv "$test_dir/$filename" "$test_dir/guest.img"
fi
qemu-img resize "$test_dir/guest.img" 8G

ssh-keygen -q -t ed25519 -N '' -f "$test_dir/ssh-key"
mkdir "$test_dir/seed"
cat >"$test_dir/seed/user-data" <<EOF
#cloud-config
users:
  - name: netaro-ci
    shell: /bin/bash
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    ssh_authorized_keys:
      - $(cat "$test_dir/ssh-key.pub")
write_files:
  - path: /etc/netaro-ci-guest
    content: "Netaro reboot test VM"
EOF
printf 'instance-id: netaro-ci\nlocal-hostname: netaro-ci\n' >"$test_dir/seed/meta-data"
if [ "$(uname -s)" = Darwin ]; then
  hdiutil makehybrid -iso -default-volume-name cidata -o "$test_dir/seed.iso" "$test_dir/seed"
else
  cloud-localds "$test_dir/seed.iso" "$test_dir/seed/user-data" "$test_dir/seed/meta-data"
fi

port=$(python3 - <<'PY'
import socket

with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    print(sock.getsockname()[1])
PY
)
"$qemu" -machine "$machine" "${accel[@]}" -smp 2 -m 2560 "${firmware[@]}" \
  -drive "file=$test_dir/guest.img,if=virtio,format=qcow2" \
  -drive "file=$test_dir/seed.iso,if=virtio,format=raw,readonly=on" \
  -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$port-:22" \
  -display none -vga none -monitor none -serial "file:$test_dir/serial.log" &
vm_pid=$!
guest=(ssh -p "$port" -i "$test_dir/ssh-key" -o IdentitiesOnly=yes -o BatchMode=yes
       -o StrictHostKeyChecking=accept-new -o "UserKnownHostsFile=$test_dir/known_hosts"
       -o ConnectTimeout=3 -o ServerAliveInterval=5 -o ServerAliveCountMax=6 netaro-ci@127.0.0.1)
wait_boot() {
  local prior=${1:-} boot attempt
  for ((attempt=0; attempt<120; attempt++)); do
    kill -0 "$vm_pid" 2>/dev/null || return 1
    if boot=$("${guest[@]}" cat /proc/sys/kernel/random/boot_id 2>/dev/null) && [ "$boot" != "$prior" ]; then
      printf 'Guest kernel boot ID %s\n' "$boot"
      return 0
    fi
    sleep 2
  done
  printf 'The test guest did not reach SSH with a new boot ID\n' >&2
  return 1
}
run_guest_test() {
  local command
  printf -v command '%q ' sudo bash /e2e/host_restart_guest.sh "$1" "$image" "${2:-}"
  "${guest[@]}" "$command"
}

wait_boot
"${guest[@]}" cloud-init status --wait
COPYFILE_DISABLE=1 tar --no-xattrs -C "$test_dir" -cf - awg.test panel.test netaro docker docker-compose installer-cluster.sh \
  host_restart_guest.sh managed_vpn_guest.sh compose.yml netaro.conf.example |
  "${guest[@]}" 'sudo install -d /e2e && sudo tar -xf - -C /e2e'
run_guest_test install "${NETARO_TEST_APT_PROXY:-DIRECT}"
docker save "$image" "$vpn_image" | "${guest[@]}" sudo docker load

printf '\n=== Host reboot ===\n'
run_guest_test prepare
prior=$("${guest[@]}" cat /proc/sys/kernel/random/boot_id)
"${guest[@]}" sudo systemctl --no-block reboot
wait_boot "$prior"
run_guest_test rebooted

printf '\n=== Docker live-restore ===\n'
run_guest_test live-restore

printf '\n=== Managed VPN boots with its master offline ===\n'
run_guest_test managed-prepare "$vpn_image"
prior=$("${guest[@]}" cat /proc/sys/kernel/random/boot_id)
"${guest[@]}" sudo systemctl --no-block reboot
wait_boot "$prior"
run_guest_test managed-rebooted "$vpn_image"

printf '\n=== Invalid SQLite rules prevent VPN startup ===\n'
run_guest_test managed-bad-rules "$vpn_image"
prior=$("${guest[@]}" cat /proc/sys/kernel/random/boot_id)
"${guest[@]}" sudo systemctl --no-block reboot
wait_boot "$prior"
run_guest_test managed-refused "$vpn_image"
