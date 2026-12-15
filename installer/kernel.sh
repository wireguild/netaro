#!/usr/bin/env bash

set -uo pipefail

DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)" || exit 1
[ "$(id -u)" = 0 ] || { printf '%s\n' 'Run the kernel installer as root.' >&2; exit 1; }

is_decimal() { [[ -n "$1" && "$1" != *[!0-9]* ]]; }
step() { printf '\n%s\n' "$1"; }
ok() { printf '%s\n' "$1"; }
warn() { printf '%s\n' "$1" >&2; }
die() { warn "$1"; exit 1; }
confirm_kernel_install() {
  local answer="${AWGR_YES:-}"
  if [ -z "$answer" ]; then
    printf 'Install the Netaro AmneziaWG module for Linux %s? [y/N]: ' "$1"
    read -r answer </dev/tty || die 'Set AWGR_YES=y for unattended installation.'
  fi
  [[ "$answer" = [Yy]* ]] || die 'Cancelled: the current module is still in place.'
}

AWG_SYS="${AWGR_SYS:-/sys}"; OS_RELEASE="${AWGR_OS_RELEASE:-/etc/os-release}"
MODLOAD="${AWGR_MODLOAD:-/etc/modules-load.d/amneziawg.conf}"
# The panel writes this setting after falling back to amneziawg-go. It prevents
# the next `ip link add … type amneziawg` from loading the module again.
MODBLOCK="${AWGR_MODBLOCK:-/etc/modprobe.d/netaro-amneziawg.conf}"
PANIC_CONF="${AWGR_PANIC_CONF:-/etc/sysctl.d/90-netaro-panic.conf}"
# Load the module at boot, before Docker starts the AWG container. If awg-quick
# requests the module after the container starts, AWG can fall back to amneziawg-go.
module_autoload() { mkdir -p "$(dirname "$MODLOAD")" && echo amneziawg > "$MODLOAD"; }
KERNEL_MIN=3
KERNEL_SOURCE_VERSION=3.1.20261113-02-netaro.1
module_version() { # loaded module: /sys, or modinfo for builds without a version file
  [ -d "$AWG_SYS/module/amneziawg" ] || return 0
  cat "$AWG_SYS/module/amneziawg/version" 2>/dev/null || modinfo -F version amneziawg 2>/dev/null || true
}
module_new_enough() { local m="${1%%.*}"; is_decimal "$m" && [ "$m" -ge "$KERNEL_MIN" ]; }
module_offload_ready() {
  [ "$(cat "$AWG_SYS/module/amneziawg/version" 2>/dev/null)" = "$KERNEL_SOURCE_VERSION" ] || return 1
  local flag
  for flag in udp_gso udp_gro rx_gro_batch rx_tx_gso; do
    [ "$(cat "$AWG_SYS/module/amneziawg/parameters/$flag" 2>/dev/null)" = Y ] || return 1
  done
}

# Return zero if this server can build and load the module. On failure, KERNEL_WHY
# records the reason.
kernel_fit() {
  local virt id ver
  KERNEL_WHY=""
  virt=$(systemd-detect-virt -c 2>/dev/null || true)
  if [ -n "$virt" ] && [ "$virt" != none ]; then
    KERNEL_WHY="This server is a container ($virt): it can't load kernel modules."; return 1
  fi
  case "$(uname -m)" in
    x86_64|aarch64) ;;
    *) KERNEL_WHY="Only x86_64 and aarch64 are supported (this is $(uname -m))."; return 1 ;;
  esac
  id=$(. "$OS_RELEASE" 2>/dev/null && echo "${ID:-}"); ver=$(. "$OS_RELEASE" 2>/dev/null && echo "${VERSION_ID:-0}")
  case "$id" in
    ubuntu) [ "${ver%%.*}" -ge 22 ] 2>/dev/null || { KERNEL_WHY="Ubuntu 22.04 or newer is needed (this is $ver)."; return 1; } ;;
    debian) [ "${ver%%.*}" -ge 12 ] 2>/dev/null || { KERNEL_WHY="Debian 12 or newer is needed (this is $ver)."; return 1; } ;;
    *) KERNEL_WHY="Only Ubuntu and Debian are supported (this is ${id:-unknown}). To build the module by hand: https://github.com/amnezia-vpn/amneziawg-linux-kernel-module"; return 1 ;;
  esac
}

# Reboot automatically after a kernel panic so a module crash does not require
# a manual reset at the provider. Leave a nonzero kernel.panic setting in place.
kernel_panic_reboot() {
  [ "$(sysctl -n kernel.panic 2>/dev/null || echo 1)" = 0 ] || return 0
  mkdir -p "$(dirname "$PANIC_CONF")" && echo "kernel.panic = 10" > "$PANIC_CONF"
  sysctl -q -w kernel.panic=10 2>/dev/null || true
}

# Install host tools and the configured kernel build tree before calling DKMS.
kernel_build_dependencies() {
  local kernel="$1" build="/lib/modules/$1/build" compiler
  local apt_opts=(-y -qq --no-install-recommends -o DPkg::Lock::Timeout=300)
  local packages=(dkms kmod build-essential bc bison flex pkg-config libelf-dev libssl-dev patch curl ca-certificates zstd util-linux)
  if [ ! -r "$build/Makefile" ] || [ ! -r "$build/include/config/auto.conf" ]; then
    packages+=("linux-headers-$kernel")
  fi
  export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
  apt-get update -qq -o DPkg::Lock::Timeout=300 &&
    apt-get install "${apt_opts[@]}" "${packages[@]}" || return 1
  if [ ! -r "$build/Makefile" ] || [ ! -r "$build/include/config/auto.conf" ]; then
    warn "Kernel build files are missing for $kernel."
    return 1
  fi
  if grep -qx 'CONFIG_MODVERSIONS=y' "$build/include/config/auto.conf" && [ ! -s "$build/Module.symvers" ]; then
    warn "Kernel build files for $kernel are missing Module.symvers."
    return 1
  fi
  # The distribution can ship a kernel built with an older compiler than its default.
  compiler=$(sed -n 's/^CONFIG_CC_VERSION_TEXT="*\([^" ]*\).*/\1/p' "$build/include/config/auto.conf")
  compiler=${compiler##*/}
  if [[ "$compiler" =~ (^|-)gcc-([0-9]+)$ ]] && ! command -v "$compiler" >/dev/null; then
    apt-get install "${apt_opts[@]}" "gcc-${BASH_REMATCH[2]}"
  elif [[ "$compiler" =~ ^clang-([0-9]+)$ ]]; then
    local llvm_version="${BASH_REMATCH[1]}"
    apt-get install "${apt_opts[@]}" "clang-$llvm_version" "llvm-$llvm_version" "lld-$llvm_version"
  fi
}

install_kernel_source() (
  local kernel="$1" version="$KERNEL_SOURCE_VERSION"
  local ref=63ed35de3d3f135b17e8eae0b84949e7700303be
  local hash=e5c598f9dcfc8815a2fcce2a3557ae46456df2bcfd894287e0871f1220fbbd89
  local tmp src status owned=0 registered=0 file
  local sources="$DIR/kernel/amneziawg"
  local patches=("$sources/01-udp-gso-gro-linux6.patch" "$sources/02-direct-tx-gso-linux6.patch")
  tmp=$(mktemp -d) || exit 1
  src="/usr/src/amneziawg-$version"
  trap 'rm -rf -- "$tmp"' EXIT
  echo "  Building patched AmneziaWG $version for Linux $kernel (DKMS, one build job) …"
  if [ ! -f "$src/dkms.conf" ]; then
    [ ! -e "$src" ] || exit 1
    for file in "${patches[@]}"; do
      if [ ! -r "$file" ]; then warn "Missing AmneziaWG patch: $file"; exit 1; fi
    done
    curl -fsS --max-time 60 --retry 2 \
      "https://codeload.github.com/amnezia-vpn/amneziawg-linux-kernel-module/tar.gz/$ref" -o "$tmp/module.tar.gz" &&
      printf '%s  %s\n' "$hash" "$tmp/module.tar.gz" | sha256sum -c --status &&
      tar -xzf "$tmp/module.tar.gz" -C "$tmp" --strip-components=1 || exit 1
    for file in "${patches[@]}"; do
      patch --batch --forward --fuzz=0 -p1 -d "$tmp" <"$file" || exit 1
    done
    cat >"$tmp/src/dkms.conf" <<EOF || exit 1
PACKAGE_NAME="amneziawg"
PACKAGE_VERSION="$version"
BUILT_MODULE_NAME[0]="amneziawg"
DEST_MODULE_LOCATION[0]="/kernel/net"
MAKE[0]="bash ./netaro-kbuild.sh \${kernelver} \${kernel_source_dir} \${PACKAGE_VERSION}"
AUTOINSTALL="yes"
EOF
    make -s -C "$tmp/src" DKMSDIR="$tmp/dkms" dkms-install >"$tmp/install.log" 2>&1 ||
      { cat "$tmp/install.log"; exit 1; }
    install -m 0755 "$sources/kbuild.sh" "$tmp/dkms/netaro-kbuild.sh" &&
      mv "$tmp/dkms" "$src" || exit 1
    owned=1
  fi
  status=$(dkms status -m amneziawg -v "$version") || status=""
  if [ -z "$status" ]; then
    if dkms add -m amneziawg -v "$version"; then
      registered=1
    else
      [ "$owned" = 0 ] || rm -rf -- "$src"
      exit 1
    fi
  fi
  if dkms build -m amneziawg -v "$version" -k "$kernel" -j 1 &&
     dkms install -m amneziawg -v "$version" -k "$kernel" -j 1 --force &&
     [ "$(modinfo -k "$kernel" -F version amneziawg 2>/dev/null)" = "$version" ]; then
    exit 0
  fi
  [ "$registered" = 0 ] || dkms remove -m amneziawg -v "$version" --all || exit 1
  [ "$owned" = 0 ] || rm -rf -- "$src"
  exit 1
)

install_kernel() (
  step "AmneziaWG kernel module"
  local kernel loaded installed staged=0 reboot=0
  kernel=$(uname -r) || return 1
  exec 9>/run/lock/netaro-install-kernel.lock || return 1
  flock -n 9 || { die "An AmneziaWG module installation is already running."; return 1; }
  loaded=$(module_version)
  installed=$(modinfo -k "$kernel" -F version amneziawg 2>/dev/null || true)
  if [ "$installed" != "$KERNEL_SOURCE_VERSION" ]; then
    kernel_fit || { die "$KERNEL_WHY"; return 1; }
    confirm_kernel_install "$kernel"
    kernel_build_dependencies "$kernel" ||
      { die "Could not install the compiler, DKMS or kernel build dependencies for $kernel."; return 1; }
    install_kernel_source "$kernel" ||
      { die "Could not build and install the Netaro AmneziaWG module for $kernel."; return 1; }
    staged=1
  fi

  if [ -d "$AWG_SYS/module/amneziawg" ]; then
    [ "$loaded" = "$KERNEL_SOURCE_VERSION" ] || reboot=1
  elif ! modprobe --ignore-install amneziawg || ! module_offload_ready; then
    if [ "$staged" = 1 ]; then
      rmmod amneziawg 2>/dev/null || true
      dkms uninstall -m amneziawg -v "$KERNEL_SOURCE_VERSION" -k "$kernel" || true
    fi
    die "The Netaro AmneziaWG module could not load with offloads enabled. Check the kernel log and module signing."
    return 1
  fi
  if [ "$reboot" = 0 ] && ! module_offload_ready; then
    die "The Netaro module is loaded with offloads disabled. Check the AmneziaWG modprobe options."
    return 1
  fi
  module_autoload && rm -f -- "$MODBLOCK" ||
    { die "Could not configure AmneziaWG to load at boot."; return 1; }
  kernel_panic_reboot
  if [ "$reboot" = 1 ]; then
    ok "Installed $KERNEL_SOURCE_VERSION for Linux $kernel. Reboot the host to activate it."
    printf 'netaro_kernel_reboot=%s\n' "$(cat /proc/sys/kernel/random/boot_id)"
    return 0
  fi
  ok "Netaro AmneziaWG $KERNEL_SOURCE_VERSION is loaded with GSO/GRO and direct TX GSO enabled."
  kernel_next
)

kernel_next() {
  echo "  To activate the module, choose the kernel module under Server → AmneziaWG engine in the panel."
  echo "  Changing the engine restarts the server and briefly disconnects clients."
  echo "  To go back to amneziawg-go, choose it under Server → AmneziaWG engine in the panel."
}

install_kernel
