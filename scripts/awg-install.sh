#!/usr/bin/env bash
set -euo pipefail
umask 077
export DEBIAN_FRONTEND=noninteractive
# Match the pinned amneziawg-tools release, not the kernel module version.
tools_current() {
  local output version minimum=3.1.20260812
  output=$("$1" --version 2>/dev/null) || return 1
  [[ $output =~ ^amneziawg-tools[[:space:]]+v?([0-9]+\.[0-9]+\.[0-9]+)([[:space:]-]|$) ]] || return 1
  version=${BASH_REMATCH[1]}
  [[ $(printf '%s\n' "$minimum" "$version" | LC_ALL=C sort -V | head -n1) == "$minimum" ]]
}

install_tools() {
  local staged
  tools_current awg && return 0
  echo '22438f231d39ea27e4bdc69707ec3103357f3cecc9ad3eecba18a61e5b39c9b9  tools.tar.gz' | sha256sum --check
  mkdir tools
  tar -xzf tools.tar.gz --strip-components=1 -C tools
  make -C tools/src -j2
  # Validate the staged executable before atomically replacing the local CLI.
  staged=$(mktemp /usr/local/bin/.awg.XXXXXXXX)
  if ! install -m 0755 tools/src/wg "$staged" || ! tools_current "$staged" ||
     ! mv -fT "$staged" /usr/local/bin/awg; then
    rm -f -- "$staged"
    return 1
  fi
  hash -r
  tools_current awg
}

# Check the on-disk module as well as the running kernel.
if [[ ${1:-} == --ensure ]]; then
  if modinfo -F filename amneziawg >/dev/null 2>&1 &&
    modprobe amneziawg && tools_current awg && awg show interfaces >/dev/null 2>&1; then
    exit 0
  fi
  systemctl start netaro-awg.service
  modinfo -F filename amneziawg >/dev/null
  modprobe amneziawg
  hash -r
  tools_current awg
  awg show interfaces >/dev/null
  exit 0
fi
log=/opt/netaro/awg-status
record() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$1" >> "$log"; }
: > "$log"
tmp=
finish() {
  local result=$?
  if (( result )); then record failed; fi
  if [[ -n $tmp ]]; then rm -rf -- "$tmp"; fi
}
trap finish EXIT
install_sources() {
  local kernel=$1 archives=$2 version=3.1.20261113.02 src
  src=/usr/src/amneziawg-$version
  cd "$archives"
  sha256sum --check <<'HASHES'
e5c598f9dcfc8815a2fcce2a3557ae46456df2bcfd894287e0871f1220fbbd89  awg.tar.gz
HASHES
  mkdir module
  tar -xzf awg.tar.gz --strip-components=1 -C module
  if [[ ! -e $src ]]; then
    cat > module/src/dkms.conf <<'CONF'
PACKAGE_NAME="amneziawg"
PACKAGE_VERSION="3.1.20261113.02"
BUILT_MODULE_NAME[0]="amneziawg"
DEST_MODULE_LOCATION[0]="/kernel/net"
MAKE[0]="make KERNELRELEASE=$kernelver KERNELDIR=$kernel_source_dir"
AUTOINSTALL="yes"
CONF
    make -s -C module/src DKMSDIR="$archives/source" dkms-install
    mv source "$src"
  fi
  if [[ -z $(dkms status -m amneziawg -v "$version") ]]; then
    dkms add -m amneziawg -v "$version"
  fi
  if [[ $(dkms status -m amneziawg -v "$version" -k "$kernel") != *": installed"* ]]; then
    dkms install -m amneziawg -v "$version" -k "$kernel" -j 2
  elif ! modinfo -k "$kernel" -F filename amneziawg >/dev/null 2>&1; then
    dkms install --force -m amneziawg -v "$version" -k "$kernel" -j 2
  fi
  install_tools
}
umask 022
record amneziawg-dkms
packages=no
if apt-cache show amneziawg-dkms >/dev/null 2>&1 && apt-cache show amneziawg-tools >/dev/null 2>&1; then
  record packages
  /usr/bin/apt-get -y --no-remove --no-install-recommends install amneziawg-dkms amneziawg-tools
  packages=yes
  hash -r
fi
if [[ $packages == no ]] || ! tools_current awg; then
  record dependencies
  deps=(build-essential curl ca-certificates)
  if [[ $packages == no ]]; then
    kernel=$(uname -r)
    deps+=("linux-headers-$kernel" dkms kmod libelf-dev libssl-dev bc flex bison)
  fi
  /usr/bin/apt-get -y --no-remove --no-install-recommends install "${deps[@]}"
  tmp=$(mktemp -d)
  record download
  url=https://codeload.github.com/amnezia-vpn
  if [[ $packages == no ]]; then
    curl -fsS --max-time 90 "$url/amneziawg-linux-kernel-module/tar.gz/63ed35de3d3f135b17e8eae0b84949e7700303be" -o "$tmp/awg.tar.gz"
  fi
  curl -fsS --max-time 90 "$url/amneziawg-tools/tar.gz/ee0f0a9aa34ff0a0da4b3433b9512781cfe02843" -o "$tmp/tools.tar.gz"
  record build
  if [[ $packages == no ]]; then
    install_sources "$kernel" "$tmp"
  else
    cd "$tmp"
    install_tools
  fi
fi
record modprobe
modprobe amneziawg
record verify
modinfo -F filename amneziawg
awg --version
awg show interfaces >/dev/null
loaded=$(cat /sys/module/amneziawg/version 2>/dev/null || true)
installed=$(modinfo -F version amneziawg 2>/dev/null || true)
if [[ -n $loaded && -n $installed && $installed != "$loaded" ]]; then
  record reboot
else
  record ready
fi
