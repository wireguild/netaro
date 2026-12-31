#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
base=/opt/netaro
binary=$base/netaro
cli=/usr/local/bin/netaro
units=/etc/systemd/system
cyan='' red='' plain=''
if [[ -t 2 && ${TERM:-} != dumb && -z ${NO_COLOR:-} ]]; then
  cyan=$'\033[1;36m' red=$'\033[1;31m' plain=$'\033[0m'
fi
header() { printf '\n%s  NETARO  //  %s%s\n  --------------------------------------------------------\n' "$cyan" "$*" "$plain" >&2; }
step() { printf '  %s[%s]%s  %s\n' "$cyan" "$1" "$plain" "$2" >&2; }
fail() { printf '  %s[ERROR]%s  %s\n' "$red" "$plain" "$*" >&2; exit 1; }
success='' reset=''
if [[ -t 1 && ${TERM:-} != dumb && -z ${NO_COLOR:-} ]]; then
  success=$'\033[1;32m' reset=$'\033[0m'
fi

case ${1:-} in -h|--help) echo 'Usage: netaro uninstall [--yes]'; exit 0 ;; esac
[[ $EUID == 0 && -d /run/systemd/system ]] || fail 'Run as root on a systemd host.'
[[ -d $base && ! -L $base && -x $base/netaro && ! -L $base/netaro && -f $base/promote ]] ||
  fail 'Expected a Netaro systemd installation under /opt/netaro.'
[[ $# == 0 || ( $# == 1 && $1 == --yes ) ]] || fail 'Usage: netaro uninstall [--yes]'
header "Uninstall"
if (( $# == 0 )); then
  printf 'This permanently deletes all local Netaro services, settings and data in /opt/netaro.\n'
  printf 'Type DELETE to confirm: '
  read -r answer && [[ $answer == DELETE ]] || fail 'Uninstall cancelled.'
fi

exec 9<"$base"
flock -n 9 || fail 'Another uninstall is running.'
installed=()
for name in netaro-awg.service netaro-agent.service netaro.service; do
  file=$units/$name
  [[ -e $file || -L $file ]] || continue
  [[ -f $file && ! -L $file ]] && grep -q '^ExecStart=/opt/netaro/' "$file" ||
    fail "Unexpected service file: $file"
  installed+=("$name")
done
remove_user=0
if [[ -d $base/master ]] && account=$(getent passwd netaro); then
  IFS=: read -r _ _ uid _ _ directory _ <<< "$account"
  [[ $uid != 0 && $directory == "$base/master" ]] || fail 'Unexpected netaro account.'
  remove_user=1
fi

step 1/2 "Stopping services and cleaning up gateway resources"
for name in "${installed[@]}"; do
  systemctl stop "$name"
done
for dir in "$base/gateway/agent" "$base/agent"; do
  if [[ -f $dir/gateway.sqlite ]]; then
    "$binary" cleanup-agent "$dir"
  fi
done
# Previous installations can leave kernel tables after their database is lost.
# Only consume root-owned records, never infer ownership from a table prefix.
owners=/run/netaro-nft
if [[ -e $owners || -L $owners ]]; then
  [[ -d $owners && ! -L $owners && $(stat -c '%u:%a' "$owners") == 0:700 ]] ||
    fail 'Invalid Netaro nftables ownership directory.'
  shopt -s nullglob
  records=("$owners"/*)
  tables=()
  for record in "${records[@]}"; do
    [[ -d $record && ! -L $record ]] || fail 'Unexpected nftables ownership record.'
    name=${record##*/}
    if [[ $name =~ ^nt[0-9a-f]{12}$ ]]; then
      tables+=("$name" "${name}hold" "${name}acct")
    elif [[ $name == netaro_host ]]; then
      tables+=("$name")
    else
      fail 'Unknown nftables ownership record.'
    fi
  done
  if (( ${#tables[@]} )); then
    for table in "${tables[@]}"; do
      printf 'add table inet %s\ndelete table inet %s\n' "$table" "$table"
    done | nft -f -
    rmdir -- "${records[@]}"
  fi
  rmdir -- "$owners"
fi
for manifest in "$base/engine-previous" "$base/gateway/engine-images" "$base/engine-images"; do
  [[ -f $manifest ]] || continue
  docker info >/dev/null
  while read -r tag digest; do
    [[ $tag =~ ^netaro-(engine|previous):(awg|xray|pki|egress)-(amd64|arm64)$ ]] || fail 'Invalid engine tag.'
    if [[ $(docker image inspect --format '{{.Id}}' "$tag" 2>/dev/null || true) == "$digest" ]]; then
      docker image rm "$tag"
    fi
  done < "$manifest"
done
step 2/2 "Removing services and local data"
if (( remove_user )); then userdel netaro; fi
for name in "${installed[@]}"; do
  if [[ $name != netaro-awg.service ]]; then systemctl disable "$name"; fi
  rm -rf -- "$units/$name.d"
  rm -f -- "$units/$name"
done
systemctl daemon-reload
if [[ -L $cli && $(readlink "$cli") == "$base/netaro" ]]; then rm -- "$cli"; fi
setup=$cli-setup
if [[ -L $setup && $(readlink "$setup") == "$base/install.sh" ]]; then rm -- "$setup"; fi
rm -rf --one-file-system -- "$base"
printf '\n%s[OK] Netaro removed.%s\n' "$success" "$reset"
