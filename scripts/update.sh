#!/usr/bin/env bash
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
base=/opt/netaro
cyan='' red='' plain=''
if [[ -t 2 && ${TERM:-} != dumb && -z ${NO_COLOR:-} ]]; then
  cyan=$'\033[1;36m' red=$'\033[1;31m' plain=$'\033[0m'
fi
header() { printf '\n%s  NETARO  //  %s%s\n  --------------------------------------------------------\n' "$cyan" "$*" "$plain" >&2; }
step() { printf '  %s[%s]%s  %s\n' "$cyan" "$1" "$plain" "$2" >&2; }
fail() { printf '  %s[ERROR]%s  %s\n' "$red" "$plain" "$*" >&2; exit 1; }
usage='Usage: netaro update [stable|unstable [BRANCH]|ARCHIVE.tar.gz|channel [stable|unstable [BRANCH]]]'
case ${1:-} in -h|--help) echo "$usage"; exit 0 ;; esac
(( $# <= 3 )) || fail "$usage"
[[ $EUID == 0 && -d /run/systemd/system ]] || fail 'Run as root on a systemd host.'
[[ -d $base && ! -L $base && -f $base/promote ]] || fail 'Missing Netaro installation.'
exec 9<"$base"
flock -n 9 || fail 'Another Netaro maintenance command is running.'
work=$(mktemp -d "$base/.update.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' INT TERM

selection() {
  local choice=stable
  if (( $# )); then
    [[ $1 == stable || $1 == unstable ]] || fail "$usage"
    choice=$1
    if [[ $# == 2 ]]; then
      [[ $1 == unstable ]] || fail "$usage"
      choice="$1:$2"
    fi
    validate "$choice"
  fi
  if [[ -f $base/master/master.sqlite ]]; then
    runuser -u netaro -- "$base/netaro" panel-update-source "$@"
    return
  fi
  # Standalone agents lack a schema version. Reserve the old bare value for
  # master builds and migrate it on first read under the maintenance lock.
  local stored
  if (( $# )); then
    stored=$choice
    if [[ $choice == unstable ]]; then stored=unstable-releases; fi
  elif [[ -f $base/update-channel ]]; then
    read -r choice <"$base/update-channel"
    case $choice in
      unstable) choice=unstable:master; stored=$choice ;;
      unstable-releases) choice=unstable ;;
    esac
  fi
  if [[ -n ${stored:-} ]]; then
    printf '%s\n' "$stored" >"$work/channel"
    mv "$work/channel" "$base/update-channel"
  fi
  echo "$choice"
}
validate() {
  local ref=${1#unstable:}
  case $1 in
    stable|unstable) return ;;
    unstable:*) ;;
    *) fail "$usage" ;;
  esac
  [[ ${#ref} -le 160 && $ref =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*(/[a-zA-Z0-9_][a-zA-Z0-9_.-]*)*$ &&
    $ref != *..* && ! $ref =~ (\.|\.lock)(/|$) ]] || fail 'Invalid Git branch.'
}
case ${1:-} in
  channel) shift; (( $# <= 2 )) || fail "$usage"; selection "$@"; exit ;;
  '') source=$(selection) ;;
  stable) (( $# == 1 )) || fail "$usage"; source=stable ;;
  unstable) (( $# <= 2 )) || fail "$usage"; source=unstable${2+:$2} ;;
  *) (( $# == 1 )) || fail "$usage"; source=archive ;;
esac
if [[ $source != archive ]]; then validate "$source"; fi

release_tag=
header "Update  /  $source"
# Fetch exactly once. The target version owns asset selection and rollback.
if [[ $source == unstable:* ]]; then
  branch=${source#*:}
  step 1/4 "Resolving branch $branch"
  sha=$(git ls-remote --exit-code https://github.com/wireguild/netaro.git "refs/heads/$branch" | cut -f1)
  [[ $sha =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]] || fail 'Branch not found.'
  step 2/4 "Building $branch at $sha"
  curl -q --proto '=https' -fsSL --retry 2 -o "$work/source.tar.gz" "https://codeload.github.com/wireguild/netaro/tar.gz/$sha"
  mkdir "$work/src"
  tar -xzf "$work/source.tar.gz" --strip-components=1 -C "$work/src"
  [[ ! -L $work/src/scripts ]] || fail 'Invalid scripts directory.'
  apply=$work/src/scripts/apply-update.sh
else
  if [[ $source == archive ]]; then
    step 1/4 "Reading local archive"
    cp -- "$1" "$work/release"
    cp -- "$1.sha256" "$work/checksum"
  else
    command -v curl >/dev/null || fail "Install curl or provide a local release archive."
    step 1/4 "Checking $source releases"
    installed=()
    if [[ -d $base/gateway ]]; then
      gateway_version=$("$base/gateway/netaro" version)
      installed+=("$gateway_version")
    fi
    release_tag=$("$base/netaro" update-release "$source" "${installed[@]}")
    if [[ -z $release_tag ]]; then echo 'No newer compatible release.'; exit 0; fi
    url=https://github.com/wireguild/netaro/releases/download/$release_tag/netaro.tar.gz
    # Older archive installers interpret every unstable source as a Git build.
    source=archive
    for file in checksum release; do
      suffix=
      if [[ $file == checksum ]]; then suffix=.sha256; fi
      curl -q --proto '=https' -fsSL --retry 2 -o "$work/$file" "$url$suffix"
    done
  fi
  step 2/4 "Verifying release checksum"
  read -r digest _ <"$work/checksum"
  [[ $digest =~ ^[0-9a-f]{64}$ ]] || fail 'Invalid release checksum.'
  echo "$digest  $work/release" | sha256sum -c - >/dev/null
  tar -tzf "$work/release" | awk '/^(netaro\/)?scripts\/apply-update[.]sh$/ { print }' >"$work/entry"
  [[ $(wc -l <"$work/entry") -eq 1 ]] || fail 'Expected one update installer in the release.'
  apply=$work/apply-update.sh
  tar -xOzf "$work/release" "$(cat "$work/entry")" >"$apply"
fi
[[ -f $apply && -s $apply && ! -L $apply ]] || fail 'Missing update installer.'
/bin/bash -np "$apply"
update_applied=0
# shellcheck disable=SC1090
source "$apply" "$base" "$work" "$source" "${sha:-}"
(( update_applied )) || fail 'Update installer did not complete.'
