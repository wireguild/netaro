#!/usr/bin/env bash
# Build against the Debian guest kernel. Never load modules on the Docker host.
set -euo pipefail
cd "$(dirname "$0")/.."
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
docker build --platform linux/arm64 -t netaro-dkms:base - <<'DOCKER'
FROM debian:bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends linux-headers-arm64 linux-image-arm64 dkms kmod build-essential libelf-dev libssl-dev bc flex bison busybox-static cpio zstd
DOCKER
url=https://codeload.github.com/amnezia-vpn
for name in awg tools; do
    path=$(sed -n 's|.*"$url/\([^"]*\)" -o "$tmp/'"$name"'\.tar\.gz".*|\1|p' scripts/awg-install.sh)
    test -n "$path"
    curl -fsS --max-time 90 "$url/$path" -o "$d/$name.tar.gz"
done
cat > "$d/init" <<'GUEST'
#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
exec </dev/console >/dev/console 2>&1
trap 'sleep 1; poweroff -f' EXIT
set -e
uname -r
GUEST
cat > "$d/check" <<'GUEST'
grep '^amneziawg ' /proc/modules
ip link add awg0 type amneziawg
awg show awg0
echo 'DKMS PASS'
GUEST
sed -n '/^tools_current() {/,/^}/p; /^install_tools() {/,/^}/p; /^install_sources() {/,/^}/p' scripts/awg-install.sh >"$d/install"
docker run --platform linux/arm64 --network none --rm -v "$d:/lab" netaro-dkms:base bash -euo pipefail -c '
source /lab/install
k=$(ls /lib/modules)
mkdir /work
cp /lab/*.tar.gz /work/
printf "#!/bin/sh\necho amneziawg-tools v2.0.20250101\n" >/usr/local/bin/awg
chmod +x /usr/local/bin/awg
install_sources "$k" /work
tools_current awg
dkms status
awg --version
mkdir -p /rootfs/{bin,dev,sys,proc}
cp /usr/bin/busybox /rootfs/bin/
cp /usr/local/bin/awg /rootfs/bin/
cp --parents $(ldd /usr/local/bin/awg | grep -oE "/[^ ]+") /rootfs
cp /boot/vmlinuz-$k /lab/kernel
cd /rootfs
cp /lab/init .
chmod +x init
for m in $(modprobe --set-version "$k" --show-depends amneziawg | awk "{print \$2}");do cp "$m" .; echo "/bin/busybox insmod /$(basename "$m")" >>init; done
cat /lab/check >>init
find . | cpio -o -H newc | gzip > /lab/root.gz
'
cpu=max
accel=tcg
if [[ $(uname -sm) == "Darwin arm64" ]]; then cpu=host; accel=hvf; fi
qemu-system-aarch64 -machine virt -cpu "$cpu" -accel "$accel" -smp 2 -m 768 -nographic -nic none -no-reboot -kernel "$d/kernel" -initrd "$d/root.gz" -append "console=ttyAMA0 rdinit=/init quiet panic=1" </dev/null >"$d/test.log" 2>&1
tail -10 "$d/test.log"
grep -q '^DKMS PASS' "$d/test.log"
