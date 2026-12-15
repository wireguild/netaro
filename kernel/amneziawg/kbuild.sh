#!/bin/bash
set -euo pipefail

kernel="$1" headers="$2" version="$3"
swap_dir=
swap_active=0
cleanup() {
  [ -n "$swap_dir" ] || return 0
  if [ "$swap_active" = 1 ] && ! swapoff "$swap_dir/swap"; then
    printf 'Could not release the temporary DKMS swap at %s/swap.\n' "$swap_dir" >&2
    return 0
  fi
  rm -f -- "$swap_dir/swap"
  rmdir -- "$swap_dir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Keep the same single-job build safe when DKMS runs from a kernel upgrade hook.
read -r memory swap_free < <(awk '
  /^MemTotal:/ { memory = $2 }
  /^SwapFree:/ { swap = $2 }
  END { print memory + 0, swap + 0 }
' /proc/meminfo)
if ((memory + swap_free < 768 * 1024)); then
  available=$(df -Pk /var/tmp | awk 'END { print $4 }')
  if ((available >= 640 * 1024)) && swap_dir=$(mktemp -d /var/tmp/netaro-dkms.XXXXXXXX); then
    swap_file="$swap_dir/swap"
    if install -m 0600 /dev/null "$swap_file" &&
       { [ "$(stat -f -c %T "$swap_dir")" != btrfs ] || chattr +C "$swap_file"; } &&
       dd if=/dev/zero of="$swap_file" bs=1M count=512 status=none &&
       mkswap "$swap_file" >/dev/null &&
       swapon "$swap_file"; then
      swap_active=1
      echo "Using 512 MiB of temporary swap for the Netaro DKMS build."
    fi
  fi
  if [ "$swap_active" = 0 ]; then
    echo "Temporary swap was unavailable. Trying the single-job build with existing memory." >&2
  fi
fi

# Debug information is optional for loading the module and increases compiler RSS.
command=(make -j1 "KERNELRELEASE=$kernel" "KERNELDIR=$headers" "WIREGUARD_VERSION=$version"
  KCFLAGS=-g0 CONFIG_DEBUG_INFO_BTF_MODULES=)
printf 'Build command:'
printf ' %q' "${command[@]}"
printf '\n'
"${command[@]}"
