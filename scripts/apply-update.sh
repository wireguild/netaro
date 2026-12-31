#!/usr/bin/env bash
# Sourced only by the locked updater, from the selected release or Git commit.
[[ ${BASH_SOURCE[0]} != "$0" ]] || exit 1
base=${1:?}
work=${2:?}
source=${3:?}
sha=$4
case $(uname -m) in
  x86_64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) fail 'Unsupported architecture.' ;;
esac

homes=("$base")
units=(netaro.service)
gateway=
if [[ -d $base/gateway ]]; then
  [[ -f $base/master/identity && ! -L $base/gateway ]] || fail 'Invalid standalone installation.'
  gateway=$base/gateway
  homes+=("$gateway")
  units+=(netaro-agent.service)
elif [[ -d $base/agent ]]; then
  gateway=$base
else
  [[ -f $base/master/identity ]] || fail 'Missing master identity.'
fi
if [[ -n $gateway ]]; then
  [[ -f $gateway/agent/identity ]] || fail 'Missing gateway identity.'
fi
for home in "${homes[@]}"; do
  [[ -x $home/netaro && ! -L $home/netaro && -f $home/promote && ! -L $home/promote ]] || fail "Invalid installation: $home"
  [[ ! -e $home/stage/sha256 && ! -e $home/stage/netaro && ! -e $home/stage/request && ! -e $home/stage/trial ]] || fail "Pending staged release in $home."
done

files=()
tags=()
oldids=()
restart=0
created_scripts=0
finish() {
  local status=$? i failed=0
  trap - EXIT
  trap '' INT TERM
  if (( status != 0 && (${#files[@]} || ${#tags[@]} || created_scripts || restart) )); then
    echo 'Update failed. Restoring previous files and image tags.' >&2
    for i in "${!files[@]}"; do
      if [[ -f $work/old-$i ]]; then mv -f "$work/old-$i" "${files[i]}" || failed=1
      else rm -f -- "${files[i]}" || failed=1; fi
    done
    if (( created_scripts )); then rmdir "$base/scripts" || failed=1; fi
    for i in "${!tags[@]}"; do
      docker tag "${oldids[i]}" "${tags[i]}" || failed=1
    done
    if (( restart )); then
      for unit in "${units[@]}"; do systemctl restart "$unit" || failed=1; done
    fi
    if (( failed )); then echo "Rollback incomplete. Retained $work" >&2; exit 1; fi
  fi
  rm -rf -- "$work"
  exit "$status"
}
trap finish EXIT
trap 'exit 1' INT TERM

build_branch() {
  local line pins='' tag
  local -a current=() names=()
  # Only reuse images accepted by the currently installed gateway.
  if [[ -n $gateway && -f $gateway/environment ]]; then
    while IFS= read -r line || [[ -n $line ]]; do
      [[ $line =~ ^NETARO_(AWG|XRAY|PKI|EXIT)_IMAGE=sha256:[0-9a-f]{64}$ ]] || continue
      current+=("$line")
      names+=("${line%%=*}")
      pins="${pins:+$pins,}$line"
    done <"$gateway/environment"
    env -i PATH="$PATH" "${current[@]}" "$gateway/netaro" check-engines "${names[@]}"
  fi
  mkdir "$assets"
  docker buildx build --platform "linux/$arch" --target binary --build-arg "VERSION=git-$sha" \
    --build-arg "ENGINE_PINS=$pins" --output "type=local,dest=$assets" -f "$work/src/build/Dockerfile" "$work/src"
  mv "$assets/netaro" "$assets/netaro-linux-$arch"
  for line in "${current[@]}"; do
    tag=${line#NETARO_}
    tag=${tag%%_IMAGE=*}
    if [[ $tag == EXIT ]]; then tag=EGRESS; fi
    printf '%s %s %s\n' "$arch" "${line%%=*}" "${line#*=}" >"$assets/${tag,,}-$arch.ids"
  done
}
if [[ $source == unstable* ]]; then
  assets=$work/assets
  build_branch
  scripts=$work/src/scripts
else
  # Official releases have a netaro/ prefix. Local installer bundles start at build/.
  tar -tzf "$work/release" | awk -v arch="$arch" '
    $0 ~ /^(netaro\/)?install[.]sh$/ {print}
    $0 ~ /^(netaro\/)?scripts\/(update|engines|uninstall|awg-install|promote)[.]sh$/ {print}
    $0 ~ "^(netaro/)?build/release-bin/(netaro-linux-" arch "|(awg|xray|pki|egress)-" arch "[.](ids|tar[.]gz))$" {print}
  ' >"$work/members"
  [[ -s $work/members ]] || fail 'No matching release assets.'
  tar -xzf "$work/release" --no-same-owner -C "$work" -T "$work/members"
  assets=$work/netaro/build/release-bin
  if [[ ! -d $assets ]]; then assets=$work/build/release-bin; fi
  scripts=${assets%/build/release-bin}/scripts
fi
candidate=$assets/netaro-linux-$arch
[[ -f $candidate && ! -L $candidate ]] || fail 'Missing release binary.'
chmod 755 "$candidate"
version=$("$candidate" version)
[[ -n $version ]] || fail 'Missing version.'
[[ -z ${release_tag:-} || $version == "$release_tag" ]] || fail 'Release tag mismatch.'

# Earlier installed updaters provide fail but no formatting helpers.
if ! declare -F step >/dev/null; then
  step() { printf '  [%s]  %s\n' "$1" "$2" >&2; }
fi
step 3/4 "Checking Netaro $version for linux/$arch"
maintenance=(update.sh engines.sh uninstall.sh)
[[ -d $scripts && ! -L $scripts ]] || fail 'Missing maintenance scripts in update.'
if [[ -e $base/scripts || -L $base/scripts ]]; then
  [[ -d $base/scripts && ! -L $base/scripts ]] || fail 'Unsafe installed scripts directory.'
fi
paths=(install.sh "${maintenance[@]/#/scripts/}")
for path in "${paths[@]}"; do
  name=${path##*/}
  file=${scripts%/scripts}/$path
  dest=$base/$path
  [[ -f $file && -s $file && ! -L $file ]] || fail "Missing or invalid maintenance script: $name"
  [[ ! -L $dest && ( ! -e $dest || -f $dest ) ]] || fail "Unsafe maintenance script: $dest"
  install -m 0755 "$file" "$work/new-$name"
  /bin/bash -np "$work/new-$name" || fail "Invalid Bash syntax: $name"
done

replace() {
  local src=$1 dest=$2 index=${#files[@]}
  if [[ -f $dest ]]; then ln "$dest" "$work/old-$index"; fi
  files+=("$dest")
  mv -f "$src" "$dest"
}

settings=()
keys=()
if [[ -n $gateway ]]; then
  envfile=$gateway/environment
  manifest=$gateway/engine-images
  : >"$work/environment"
  : >"$work/images"
  if [[ -f $manifest ]]; then cp "$manifest" "$work/images"; fi
  [[ ! -s $manifest || -s $envfile ]] || fail "Missing gateway engine settings."
  if [[ -f $envfile ]]; then
    while IFS= read -r line || [[ -n $line ]]; do
      case $line in
        NETARO_AWG_IMAGE=*) engine=awg ;;
        NETARO_XRAY_IMAGE=*) engine=xray ;;
        NETARO_PKI_IMAGE=*) engine=pki ;;
        NETARO_EXIT_IMAGE=*) engine=egress ;;
        *NETARO_*_IMAGE*) fail 'Unsupported engine setting.' ;;
        *) printf '%s\n' "$line" >>"$work/environment"; continue ;;
      esac
      key=${line%%=*}
      old=${line#*=}
      name=$engine-$arch
      tag=netaro-engine:$name
      [[ $old =~ ^sha256:[0-9a-f]{64}$ ]] || fail "Invalid image ID for $engine."
      id=$(docker image inspect --format '{{.Id}}' "$tag")
      [[ $id == "$old" ]] || fail "Unexpected image tag: $tag"
      if ! grep -Fxq "$key=$id" "$base/engine-pins" 2>/dev/null && ! grep -Fxq "$arch $key $id" "$assets/$name.ids"; then
        grep -Fxq "$tag $old" "$work/images" || fail "Cannot overwrite an unmanaged image: $tag"
        tags+=("$tag")
        oldids+=("$old")
        docker load -q -i "$assets/$name.tar.gz" </dev/null
        id=$(docker image inspect --format '{{.Id}}' "$tag")
        if [[ ! $id =~ ^sha256:[0-9a-f]{64}$ ]] || ! grep -Fxq "$arch $key $id" "$assets/$name.ids"; then
          fail "Unexpected release image: $tag"
        fi
        awk -v tag="$tag" '$1 != tag' "$work/images" >"$work/next"
        printf '%s %s\n' "$tag" "$id" >>"$work/next"
        mv "$work/next" "$work/images"
      fi
      keys+=("$key")
      settings+=("$key=$id")
      printf '%s=%s\n' "$key" "$id" >>"$work/environment"
    done <"$envfile"
  fi
  while read -r tag _; do
    case $tag in
      netaro-engine:awg-*) expected=NETARO_AWG_IMAGE ;;
      netaro-engine:xray-*) expected=NETARO_XRAY_IMAGE ;;
      netaro-engine:pki-*) expected=NETARO_PKI_IMAGE ;;
      netaro-engine:egress-*) expected=NETARO_EXIT_IMAGE ;;
      *) fail "Unknown managed tag: $tag" ;;
    esac
    grep -q "^$expected=" "$work/environment" || fail "Missing setting for $tag"
  done <"$work/images"
  env -i PATH="$PATH" "${settings[@]}" "$candidate" check-engines "${keys[@]}"
fi

for i in "${!homes[@]}"; do
  install -m 755 "$candidate" "$work/new-$i"
done
# Replace by rename so Bash can finish reading the running updater.
if [[ ! -d $base/scripts ]]; then
  mkdir -m 0755 "$base/scripts"
  created_scripts=1
fi
for path in "${paths[@]}"; do
  replace "$work/new-${path##*/}" "$base/$path"
done
# Check the actual command dispatch against the newly installed scripts.
# A syntactically valid but empty or mismatched script must not strand the CLI.
for name in "${maintenance[@]}"; do
  command_name=${name%.sh}
  help=$("$candidate" "$command_name" --help) || fail "Incompatible maintenance command: $command_name"
  [[ $help == *"netaro $command_name"* ]] || fail "Unexpected maintenance command: $command_name"
done
if [[ -n $gateway && ( -e $base/awg-install || -L $base/awg-install || -f /etc/systemd/system/netaro-awg.service ) ]]; then
  [[ ! -L $base/awg-install && ( ! -e $base/awg-install || -f $base/awg-install ) ]] || fail 'Unsafe installed AmneziaWG helper.'
  file=$scripts/awg-install.sh
  [[ -f $file && -s $file && ! -L $file ]] || fail 'Missing AmneziaWG installer.'
  /bin/bash -np "$file"
  install -m 0755 "$file" "$work/awg-install"
  replace "$work/awg-install" "$base/awg-install"
  if [[ " ${keys[*]} " == *" NETARO_AWG_IMAGE "* ]] && ! "$base/awg-install" --ensure; then
    echo 'AmneziaWG kernel repair failed. Using AmneziaWG Go. See journalctl -u netaro-awg.' >&2
  fi
fi
if (( ${#keys[@]} )); then
  replace "$work/environment" "$envfile"
  replace "$work/images" "$manifest"
fi
if [[ -n $gateway ]]; then
  file=$scripts/promote.sh
  [[ -f $file && -s $file && ! -L $file ]] || fail 'Missing systemd update hook.'
  /bin/bash -np "$file" || fail 'Invalid systemd update hook.'
  install -m 0755 "$file" "$work/promote"
  replace "$work/promote" "$gateway/promote"
fi
for i in "${!homes[@]}"; do
  replace "$work/new-$i" "${homes[i]}/netaro"
  # A previous staged installation left a digest used in gateway reports.
  marker=${homes[i]}/stage/installed
  if [[ -f $marker ]]; then
    sum=$(sha256sum "$candidate")
    printf '%s\n' "${sum%% *}" >"$work/installed-$i"
    chmod 0644 "$work/installed-$i"
    replace "$work/installed-$i" "$marker"
  fi
done
step 4/4 "Restarting and verifying services"
restart=1
for unit in "${units[@]}"; do systemctl restart "$unit"; done
sleep 3
for unit in "${units[@]}"; do
  systemctl is-active --quiet "$unit"
  pid=$(systemctl show -p MainPID --value "$unit")
  cmp -s "$candidate" "/proc/$pid/exe" || fail "$unit did not start the expected binary."
done
setup=/usr/local/bin/netaro-setup
if [[ ! -e $setup && ! -L $setup ]]; then
  ln -s "$base/install.sh" "$setup" || echo "Could not create $setup. Run sudo $base/install.sh for maintenance." >&2
elif [[ ! -L $setup || $(readlink "$setup") != "$base/install.sh" ]]; then
  echo "Keeping existing $setup. Run sudo $base/install.sh for maintenance." >&2
fi
success='' reset=''
if [[ -t 1 && ${TERM:-} != dumb && -z ${NO_COLOR:-} ]]; then
  success=$'\033[1;32m' reset=$'\033[0m'
fi

printf '\n%s[OK] Netaro %s installed%s\n     Services: %s\n' "$success" "$version" "$reset" "${units[*]}"
# Read by scripts/update.sh after this file returns.
# shellcheck disable=SC2034
update_applied=1
