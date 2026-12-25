#!/usr/bin/env bash
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
base=/opt/netaro
usage='Usage: netaro engines list|check|update|rollback [all|awg|xray|pki|egress]'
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

op=${1:-list}
group=${2:-all}
case $op in -h|--help) echo "$usage"; exit 0 ;; list|check|update|rollback) ;; *) fail "$usage" ;; esac
case $group in all|awg|xray|pki|egress) ;; *) fail "$usage" ;; esac
(( $# <= 2 )) || fail "$usage"
[[ $EUID == 0 && -d /run/systemd/system ]] || fail 'Run as root on a systemd gateway.'
gateway=$base
unit=netaro.service
if [[ -d $base/gateway ]]; then gateway=$base/gateway; unit=netaro-agent.service; fi
[[ -f $gateway/agent/identity && ! -L $gateway ]] || fail 'Missing gateway.'
exec 9<"$base"
flock -n 9 || fail 'Netaro maintenance in progress.'
case $(uname -m) in
  x86_64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) fail 'Unsupported architecture.' ;;
esac
work=$(mktemp -d "$base/.engines.XXXXXXXX")
envfile=$gateway/environment
manifest=$gateway/engine-images
pins=$base/engine-pins
files=("$envfile" "$manifest" "$pins" "$base/engine-previous")
restart=0
changed=()
status() {
  printf '%s %s %s %s\n' "$(date -u +%FT%TZ)" "$op" "$group" "$*" >"$work/status"
  mv "$work/status" "$base/engine-status"
}
image() { docker image inspect --format '{{.Id}}' "$1"; }
healthy() {
  local tag name ready expected
  sleep 3
  systemctl is-active --quiet "$unit" || return 1
  for tag in "${changed[@]}"; do
    if [[ $1 == restore ]]; then expected=$(cut -d' ' -f1 "$work/$tag.old")
    else expected=$(cat "$work/$tag.id"); fi
    while read -r name; do
      ready=0
      for _ in {1..30}; do
        if [[ $(docker inspect --format '{{.Image}} {{.State.Running}}' "$name" 2>/dev/null) == "$expected true" ]]; then ready=1; break; fi
        sleep 2
      done
      if (( !ready )); then echo "Container did not recover: $name" >&2; return 1; fi
    done <"$work/$tag.live"
  done
  systemctl is-active --quiet "$unit" || return 1
}
finish() {
  local rc=$? i tag before last failed=0
  trap - EXIT
  trap '' INT TERM
  if (( rc )); then
    for tag in "${changed[@]}"; do
      read -r before last <"$work/$tag.old"
      docker tag "$before" "netaro-engine:$tag" || failed=1
      if [[ $last != - ]]; then docker tag "$last" "netaro-previous:$tag" || failed=1
      elif image "netaro-previous:$tag" >/dev/null 2>&1; then docker image rm "netaro-previous:$tag" || failed=1; fi
    done
    if [[ -f $work/switch ]]; then
      for i in "${!files[@]}"; do
        if [[ -f $work/orig$i ]]; then cp "$work/orig$i" "$work/back" && mv "$work/back" "${files[i]}" || failed=1
        else rm -f -- "${files[i]}" || failed=1; fi
      done
    fi
    if (( restart )); then
      if ! systemctl restart "$unit" || ! healthy restore; then failed=1; fi
    fi
    if (( failed )); then status "rollback failed"; fail "Rollback incomplete: $work"; fi
    status "failed, previous settings retained"
  fi
  rm -rf -- "$work"
  exit "$rc"
}
trap finish EXIT
trap 'exit 1' INT TERM
status running
for i in "${!files[@]}"; do
  : >"$work/new$i"
  if [[ -f ${files[i]} ]]; then
    cp "${files[i]}" "$work/orig$i"
    cp "${files[i]}" "$work/new$i"
  fi
done
resolve() {
  local data raw
  case $engine in
    awg)
      data=$("$gateway/netaro" engine-source awg "$arch")
      read -r daemon go_sha tools tools_sha <<<"$data"
      [[ $go_sha =~ ^[a-f0-9]{40}$ && $tools_sha =~ ^[a-f0-9]{40}$ ]] || fail 'Invalid AmneziaWG commits.'
      version="$daemon / tools $tools"
      revision="$go_sha-$tools_sha"
      ;;
    pki)
      raw=$(timeout 90 docker run --rm --pull=never --cap-drop ALL --security-opt no-new-privileges --entrypoint sh "$old" -ec 'apk update >/dev/null && apk list -a openvpn strongswan')
      vpn=$(awk '/^openvpn-[0-9]/ {print substr($1,9)}' <<<"$raw" | sort -V | tail -1)
      ike=$(awk '/^strongswan-[0-9]/ {print substr($1,12)}' <<<"$raw" | sort -V | tail -1)
      [[ $vpn =~ ^[0-9.]+-r[0-9]+$ && $ike =~ ^[0-9.]+-r[0-9]+$ ]] || fail 'Missing Alpine packages.'
      version="OpenVPN $vpn / strongSwan $ike"
      revision="$vpn-$ike"
      ;;
    *)
      data=$("$gateway/netaro" engine-source "$engine" "$arch")
      read -r version revision url <<<"$data"
      [[ $revision =~ ^[0-9a-f]{64}$ && $url == https://github.com/* ]] || fail 'Invalid upstream metadata.'
      ;;
  esac
  echo "$engine available=$version"
  printf '%s\n' "$version" >"$work/available"
  mv "$work/available" "$base/available-$engine"
}
build_candidate() {
  local dir=$work/$engine
  local -a options=()
  mkdir "$dir"
  cat >"$dir/Dockerfile" <<'BASE'
FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache bash socat iproute2 wireguard-tools nftables openssl jq coreutils
BASE
  if [[ $engine == awg ]]; then
    "$gateway/netaro" engine-source recipe "$arch" >"$dir/Dockerfile"
    options+=(--build-arg "AWG_GO_SHA=$go_sha" --build-arg "AWG_TOOLS_SHA=$tools_sha")
  elif [[ $engine == pki ]]; then
    printf 'RUN apk add --no-cache openvpn=%s strongswan=%s\n' "$vpn" "$ike" >>"$dir/Dockerfile"
  else
    curl -q --proto '=https' -fsSL --retry 2 --max-time 300 -o "$dir/archive" "$url"
    echo "$revision  $dir/archive" | sha256sum -c -
    if [[ $engine == xray ]]; then
      cat >>"$dir/Dockerfile" <<'XRAY'
COPY archive /tmp/archive
RUN unzip -p /tmp/archive xray >/usr/local/bin/xray && chmod 755 /usr/local/bin/xray && rm /tmp/archive
XRAY
    else
      cat >>"$dir/Dockerfile" <<'BOX'
RUN apk add --no-cache dnsmasq bind-tools
COPY archive /tmp/archive
RUN tar -xzOf /tmp/archive "$(tar -tzf /tmp/archive | grep -E '^[^/]+/sing-box$')" >/usr/local/bin/sing-box && chmod 755 /usr/local/bin/sing-box && rm /tmp/archive
BOX
    fi
  fi
  docker build --platform "linux/$arch" --label "netaro.source=$revision" --label "netaro.version=$version" \
    --iidfile "$work/id-$engine" "${options[@]}" "$dir"
  id=$(cat "$work/id-$engine")
  [[ $id =~ ^sha256:[a-f0-9]{64}$ ]] || fail 'Invalid built image ID.'
}
replace_line() {
  awk -v prefix="$2" 'index($0,prefix)!=1' "$1" >"$work/edit"
  printf '%s%s\n' "$2" "$3" >>"$work/edit"
  mv "$work/edit" "$1"
}
probe() {
  local cmd
  case $1 in
    awg) cmd='awg --version && command -v amneziawg-go' ;;
    xray) cmd='xray version' ;;
    pki) cmd='openvpn --version && command -v swanctl' ;;
    egress) cmd='sing-box version && dnsmasq --version' ;;
  esac
  [[ $(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$2") == "linux/$arch" ]] || fail 'Wrong architecture.'
  timeout 30 docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --entrypoint /bin/sh "$2" -ec "$cmd" >/dev/null
}
header "Engines  /  $op  /  $group"
found=0
failed_checks=()
for engine in awg xray pki egress; do
  [[ $group == all || $engine == "$group" ]] || continue
  tag=$engine-$arch
  key=NETARO_${engine^^}_IMAGE
  if [[ $engine == egress ]]; then key=NETARO_EXIT_IMAGE; fi
  old=$(awk -F= -v key="$key" '$1==key {print $2}' "$work/new0")
  [[ -n $old ]] || continue
  found=1
  [[ $old =~ ^sha256:[0-9a-f]{64}$ && $(image "netaro-engine:$tag") == "$old" ]] || fail "Image mismatch: $engine"
  if ! last=$(image "netaro-previous:$tag" 2>/dev/null); then last=-; fi
  if [[ $last != - ]]; then grep -Fxq "netaro-previous:$tag $last" "$work/new3" || fail 'Unmanaged rollback tag.'; fi
  echo "$engine current=$old previous=$last"
  if [[ $op == list ]]; then continue; fi
  if [[ $op == check ]]; then
    ( set -e; resolve ) &
    if ! wait "$!"; then failed_checks+=("$engine"); fi
    continue
  fi
  if [[ $op == rollback ]]; then
    if [[ $last == - && $group == all ]]; then continue; fi
    [[ $last != - ]] || fail 'No previous version.'
    id=$last
  else
    resolve
    installed=$(docker image inspect --format '{{index .Config.Labels "netaro.source"}}' "$old")
    if [[ $installed == "$revision" ]]; then continue; fi
    build_candidate
  fi
  grep -Fxq "netaro-engine:$tag $old" "$work/new1" || fail 'Not a managed image.'
  docker ps --filter label=netaro.owner --format '{{.Names}}' >"$work/running"
  : >"$work/$tag.live"
  while read -r name; do
    if [[ $(docker inspect --format '{{.Image}}' "$name") == "$old" ]]; then echo "$name" >>"$work/$tag.live"; fi
  done <"$work/running"
  env -i PATH="$PATH" "$key=$old" "$gateway/netaro" check-engines "$key"
  echo "$old $last" >"$work/$tag.old"
  changed+=("$tag")
  probe "$engine" "$id"
  docker tag "$id" "netaro-engine:$tag"
  docker tag "$old" "netaro-previous:$tag"
  echo "$id" >"$work/$tag.id"
  replace_line "$work/new0" "$key=" "$id"
  replace_line "$work/new1" "netaro-engine:$tag " "$id"
  replace_line "$work/new2" "$key=" "$id"
  replace_line "$work/new3" "netaro-previous:$tag " "$old"
done
if (( ${#failed_checks[@]} )); then
  status "check failed: ${failed_checks[*]}"
  echo "Unavailable sources: ${failed_checks[*]}" >&2
  trap - EXIT
  rm -rf -- "$work"
  exit 1
fi
(( found )) || fail 'No selected container engines installed.'
if (( ${#changed[@]} )); then
  touch "$work/switch"
  mv "$work/new2" "$pins"
  settings=()
  keys=()
  while IFS= read -r line; do
    if [[ $line =~ ^NETARO_(AWG|XRAY|PKI|EXIT)_IMAGE=sha256:[0-9a-f]{64}$ ]]; then
      settings+=("$line")
      keys+=("${line%%=*}")
    fi
  done <"$work/new0"
  env -i PATH="$PATH" "${settings[@]}" "$gateway/netaro" check-engines "${keys[@]}"
  for i in 0 1 3; do mv "$work/new$i" "${files[i]}"; done
  restart=1
  step ... "Restarting $unit and checking containers"
  systemctl restart "$unit"
  healthy activate
elif [[ $op == rollback ]]; then fail 'No rollback available.'; fi
status OK
if [[ -t 1 ]]; then
  printf '\n%s[OK] Engines  /  %s  /  %s%s\n' "$success" "$op" "$group" "$reset"
else
  cat "$base/engine-status"
fi
