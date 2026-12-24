#!/usr/bin/env bash
# Linux installation. The local-agent mode enrolls beside an existing master.
set -euo pipefail
umask 077
fail() { printf '%s\n' "$*" >&2; exit 1; }
usage() {
  printf '%s\n' 'Usage: install.sh [standalone [LISTEN_IP:PORT]]' \
    '       install.sh master [LISTEN_IP:PORT]' \
    '       install.sh agent MASTER_HOST:PORT < invitation' \
    '       install.sh local-agent [LOOPBACK_IP:PORT]' \
    '       install.sh engines [all|awg,xray,pki,egress]' \
    'Prefix any gateway mode with --engines all|wireguard|awg,xray,pki,egress' \
    'Standalone installs the panel and a local VPN gateway.' \
    '       install.sh --source [--tag TAG | --master] [OPTIONS]' \
    'Source builds default to the latest release. APT installs missing build dependencies.' \
    'When piped to bash -s -- [--tag TAG] [OPTIONS], download the latest or specified release.' \
    'Run from the extracted release or source tree with scripts/. NETARO_BINARY selects a trusted local build.'
}
detect_arch() {
  case $(uname -m) in
    x86_64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) fail 'Unsupported architecture.' ;;
  esac
}

# Keep engine packaging independent of the selected revision's host tools.
package_engines() (
  arch=${1:?expected amd64 or arm64}
  [[ $arch == amd64 || $arch == arm64 ]]
  out=${OUTPUT:-build/release-bin}
  mkdir -p "$out"
  if [[ ${2:-} != --pins-only ]]; then
    local -a built=()
    local recipe
    cleanup_build_images() {
      local entry image id
      for entry in "${built[@]}"; do
        image=${entry%%=*}
        id=${entry#*=}
        if [[ $(docker image inspect --format '{{.Id}}' "$image" 2>/dev/null) == "$id" ]]; then
          docker image rm "$image" >/dev/null || echo "Could not remove $image" >&2
        fi
      done
    }
    if [[ ${2:-} == --temporary ]]; then trap cleanup_build_images EXIT; fi
    build_engine() {
      local image=netaro-engine:$1-$arch id
      shift
      docker build --platform "linux/$arch" --provenance=false -t "$image" "$@"
      id=$(docker image inspect --format '{{.Id}}' "$image")
      built+=("$image=$id")
    }
    build_engine awg -f build/awg.Dockerfile .
    build_engine xray - < tests/phase0/Dockerfile
    for n in pki egress; do
      recipe=$(sed "s/^FROM netaro-phase0$/FROM netaro-engine:xray-$arch/" "tests/$n.Dockerfile")
      build_engine "$n" - <<<"$recipe"
    done
  fi
  for n in awg xray pki egress; do
    tag=$n-$arch
    if [[ ${2:-} != --pins-only ]]; then
      docker save "netaro-engine:$tag" | gzip -n > "$out/$tag.tar.gz"
      (cd "$out"; sha256sum "$tag.tar.gz" > "$tag.sha256")
    fi
    archive=$out/$tag.tar.gz
    config=$(tar -xOzf "$archive" manifest.json | jq -er '
      if length == 1 then .[0].Config | strings else error("expected one image") end')
    [[ $config =~ ^(blobs/sha256/)?([0-9a-f]{64})(\.json)?$ ]] || exit 1
    digest=sha256:${BASH_REMATCH[2]}
    tar -xOzf "$archive" "$config" |
      jq -e --arg arch "$arch" '.os == "linux" and .architecture == $arch' >/dev/null
    key=${n^^}
    if [[ $n == egress ]]; then key=EXIT; fi
    members=$(tar -tzf "$archive")
    {
      echo "$arch NETARO_${key}_IMAGE $digest"
      if grep -Fxq index.json <<<"$members"; then
        tar -xOzf "$archive" index.json | jq -er --arg prefix "$arch NETARO_${key}_IMAGE " '
          .manifests[].digest |
          if test("^sha256:[0-9a-f]{64}$") then $prefix + . else error("invalid digest") end'
      fi
    } >"$out/$tag.ids"
  done
  awk -v arch="$arch" '$1 != arch {exit 1} {print $2 "=" $3}' \
    "$out"/{awg,xray,pki,egress}-"$arch".ids | paste -sd, - > "$out/pins-$arch"
)

if [[ ${BASH_SOURCE[0]:-} && ${BASH_SOURCE[0]} != "$0" ]]; then return; fi

apt_candidate() {
  local policy
  policy=$(LC_ALL=C apt-cache policy "$1") || return 1
  [[ $policy =~ Candidate:[[:space:]]+[0-9] ]]
}

ensure_build_dependencies() {
  local dependency need_docker=0 need_buildx=0
  local -a packages=()
  for dependency in curl:curl tar:tar gzip:gzip sha256sum:coreutils awk:mawk sed:sed jq:jq; do
    command -v "${dependency%%:*}" >/dev/null || packages+=("${dependency#*:}")
  done
  command -v docker >/dev/null || need_docker=1
  docker buildx version >/dev/null 2>&1 || need_buildx=1
  if [[ -x /usr/bin/apt-get ]]; then
    [[ -s /etc/ssl/certs/ca-certificates.crt ]] || packages+=(ca-certificates)
    if grep -qs '^Y' /sys/module/apparmor/parameters/enabled && ! command -v apparmor_parser >/dev/null; then
      packages+=(apparmor)
    fi
  fi
  if (( ${#packages[@]} || need_docker || need_buildx )); then
    [[ -x /usr/bin/apt-get ]] || fail "Source builds need Docker with Buildx, jq and standard Linux tools. Missing packages: ${packages[*]}. Automatic installation requires APT."
    /usr/bin/apt-get update </dev/null
    if (( need_docker )); then
      if apt_candidate docker-ce; then
        packages+=(docker-ce docker-ce-cli containerd.io)
      else
        packages+=(docker.io)
      fi
    fi
    if (( need_buildx )); then
      if apt_candidate docker-buildx-plugin; then
        packages+=(docker-buildx-plugin)
      elif apt_candidate docker-buildx; then
        packages+=(docker-buildx)
      else
        fail 'No Docker Buildx package in configured APT repositories. Install Docker with Buildx and retry.'
      fi
    fi
    DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get -y --no-remove --no-install-recommends install "${packages[@]}" </dev/null
  fi
  command -v jq >/dev/null || fail 'Missing jq.'
  docker buildx version >/dev/null || fail 'Source builds require Docker Buildx.'
  if ! docker info >/dev/null 2>&1; then
    systemctl start docker.service || fail 'Cannot start Docker.'
    docker info >/dev/null || fail 'Docker is unavailable after starting docker.service.'
  fi
}

build_source() {
  local ref version pins='' name
  local api=https://api.github.com/repos/wireguild/netaro
  if [[ $branch == master ]]; then
    ref=$(curl -q --proto '=https' -fsSL --retry 2 "$api/commits/master" |
      jq -er '.sha | strings')
    [[ $ref =~ ^[0-9a-f]{40}$ ]] || fail 'Invalid master commit.'
    version=git-$ref
  else
    if [[ -z $tag ]]; then
      tag=$(curl -q --proto '=https' -fsSL --retry 2 "$api/releases/latest" |
        jq -er '.tag_name | strings')
    fi
    valid_tag "$tag"
    version=$tag
    ref=refs/tags/$tag
  fi
  echo "Building Netaro $version for linux/$arch..." >&2
  curl -q --proto '=https' -fsSL --retry 2 -o source.tar.gz "https://codeload.github.com/wireguild/netaro/tar.gz/$ref"
  mkdir netaro
  tar -xzf source.tar.gz --strip-components=1 -C netaro
  cd netaro
  [[ -f build/Dockerfile && -f install.sh ]] || fail 'Unsupported Netaro source layout.'
  local assets=$PWD/build/release-bin
  mkdir -p "$assets"
  if [[ $mode != master && $selection != wireguard ]]; then
    for name in awg xray pki egress; do
      if docker image inspect "netaro-engine:$name-$arch" >/dev/null 2>&1; then
        fail "Refusing to overwrite existing image netaro-engine:$name-$arch."
      fi
    done
    OUTPUT="$assets" package_engines "$arch" --temporary
    pins=$(<"$assets/pins-$arch")
    [[ -n $pins ]] || fail 'Missing engine image IDs.'
  fi
  docker buildx build --platform "linux/$arch" --target binary --build-arg "VERSION=$version" \
    --build-arg "ENGINE_PINS=$pins" --output "type=local,dest=$assets" -f build/Dockerfile .
  mv "$assets/netaro" "$assets/netaro-linux-$arch"
}

valid_tag() {
  [[ $1 =~ ^[a-zA-Z0-9][a-zA-Z0-9._+-]*$ ]] || fail 'Missing or invalid release tag.'
}

download_release() (
  local url=https://github.com/wireguild/netaro/releases/latest/download
  local tag='' work digest tool file mode arch archive
  local source=0 branch='' selection=${NETARO_ENGINES:-}
  if [[ ${1:-} == --source ]]; then
    source=1
    shift
    if [[ ${1:-} == --master ]]; then branch=master; shift; fi
  fi
  if [[ ${1:-} == --tag ]]; then
    tag=${2:-}
    [[ -z $branch ]] || fail 'Choose either --master or --tag.'
    valid_tag "$tag"
    url=https://github.com/wireguild/netaro/releases/download/$tag
    shift 2
  fi
  mode=${1:-}
  if [[ $mode == --engines ]]; then selection=${2:-}; mode=${3:-}; fi
  case $mode in ''|standalone|master|agent|local-agent|engines) ;; *) usage >&2; exit 1 ;; esac
  [[ $mode != agent || -n ${BASH_SOURCE[0]:-} ]] || fail 'Run agent from an extracted release with an invitation on stdin.'
  [[ $(uname -s) == Linux && $(id -u) == 0 ]] || fail 'Run as root on Linux.'
  detect_arch
  if (( source )); then ensure_build_dependencies; fi
  archive=netaro-install-linux-$arch.tar.gz
  for tool in curl sha256sum tar; do command -v "$tool" >/dev/null || fail "Missing $tool"; done
  work=$(mktemp -d /tmp/netaro-install.XXXXXXXX)
  trap 'rm -rf -- "$work"' EXIT
  trap 'exit 1' INT TERM
  cd "$work"
  if (( source )); then
    build_source </dev/null
  else
    echo "Downloading Netaro ${tag:-latest}..." >&2
    for file in "$archive.sha256" "$archive"; do
      curl -q --proto '=https' -fsSL --retry 2 -o "$file" "$url/$file"
    done
    read -r digest _ <"$archive.sha256"
    [[ $digest =~ ^[[:xdigit:]]{64}$ ]] || fail 'Invalid release checksum.'
    printf '%s  %s\n' "$digest" "$archive" | sha256sum -c -
    tar -xzf "$archive"
    cd netaro
    if [[ -n $tag && $(<build/VERSION) != "$tag" ]]; then fail 'Release tag mismatch.'; fi
  fi
  unset NETARO_BINARY
  bash install.sh "$@"
)

if [[ -z ${BASH_SOURCE[0]:-} ]]; then
  # Drain the remaining script before handing off to avoid closing curl's pipe early.
  cat >/dev/null
  case ${1:-} in -h|--help) usage; exit 0 ;; esac
  download_release "$@" </dev/null
  exit
elif [[ ${1:-} == --source ]]; then
  download_release "$@"
  exit
fi

selection=${NETARO_ENGINES:-}
if [[ ${1:-} == --engines ]]; then
  [[ -n ${2:-} ]] || fail 'Missing engine list.'
  selection=$2
  shift 2
fi
mode=${1:-standalone}
case $mode in
  -h|--help) usage; exit 0 ;;
  engines)
    (( $# <= 2 )) || fail 'Expected one comma-separated engine list.'
    [[ $# == 1 || -n $2 ]] || fail 'Empty engine list.'
    selection=${2-$selection}
    set -- engines
    ;;
  standalone|master|local-agent) (( $# <= 2 )) || fail 'Expected at most one address.' ;;
  agent) (( $# == 2 )) || fail 'Provide the master address.' ;;
  *) usage >&2; exit 1 ;;
esac
endpoint=${2-[::]:443}
if [[ $mode == local-agent ]]; then endpoint=${2-127.0.0.1:443}; fi
[[ $endpoint =~ ^([a-zA-Z0-9._-]+|\[[0-9a-fA-F:]+\]):([0-9]{1,5})$ ]] || fail 'Expected HOST:PORT or [IPv6]:PORT.'
host=${BASH_REMATCH[1]}
port=${BASH_REMATCH[2]}
(( 10#$port >= 1 && 10#$port <= 65535 )) || fail 'Invalid port.'
[[ $(uname -s) == Linux && $(id -u) == 0 ]] || fail 'Run as root on Linux.'
detect_arch
base=/opt/netaro
unit_dir=/etc/systemd/system
cli=/usr/local/bin/netaro
if [[ -e $cli || -L $cli ]]; then
  [[ -L $cli && $(readlink "$cli") == "$base/netaro" ]] || fail "Existing command: $cli"
fi
command -v systemctl >/dev/null && [[ -d /run/systemd/system ]] || fail 'A running systemd is required.'
engines=
if [[ $mode != master ]]; then
  if [[ -z $selection && -t 0 && $mode != agent ]]; then
    printf '%s\n' 'WireGuard included. Choose additional engines (comma-separated):' \
      '  awg     AmneziaWG' '  xray    VLESS Reality, Shadowsocks' \
      '  pki     OpenVPN UDP/TCP, IKEv2' '  egress  SOCKS5, WARP' \
      '  all     All engines (default)' '  wireguard  No additional engines' >&2
    read -r -p 'Engines [all]: ' selection || fail 'Cancelled.'
  fi
  case ${selection:-all} in
    all) engines='awg xray pki egress' ;;
    wireguard) ;;
    *)
      [[ $selection =~ ^(awg|xray|pki|egress)(,(awg|xray|pki|egress))*$ ]] || fail 'Invalid engine list.'
      engines=${selection//,/ }
      ;;
  esac
fi
if [[ $mode == engines ]]; then
  agent_home=$base
  agent_unit=netaro.service
  if [[ -d $base/gateway ]]; then agent_home=$base/gateway; agent_unit=netaro-agent.service; fi
  [[ -f $agent_home/agent/identity && ! -L $agent_home && -x $agent_home/netaro ]] ||
    fail 'No installed gateway.'
  [[ -n $engines ]] || exit 0
  exec 9<"$base"
  flock -n 9 || fail 'Another installer or uninstall is running.'
else
  install_root=$base
  install_master_role=0
  case $mode in
    standalone|master) install_master_role=1 ;;
    local-agent)
      case $host in
        127.0.0.1|'[::1]') ;;
        *) fail 'Use the existing master loopback address.' ;;
      esac
      [[ -d $base && ! -L $base && -d $base/master && ! -L $base/master ]] || fail 'An installed master is required.'
      [[ $(systemctl show -p User --value netaro.service) == netaro ]] &&
        systemctl is-active --quiet netaro.service || fail 'Start the installed Netaro master first.'
      install_root=$base/gateway
      ;;
  esac
  [[ ! -e $install_root && ! -L $install_root ]] || fail "Existing installation path: $install_root."
  if [[ $mode == local-agent ]]; then
    [[ ! -e $base/agent && ! -L $base/agent ]] || fail 'An agent is already installed.'
    command -v runuser >/dev/null || fail 'Missing runuser.'
  else
    [[ ! -e /var/lib/netaro && ! -L /var/lib/netaro ]] || fail 'Existing installation path: /var/lib/netaro.'
  fi
  for name in netaro.service netaro-agent.service netaro-awg.service; do
    if [[ $mode == local-agent && $name == netaro.service ]]; then continue; fi
    path=$unit_dir/$name
    if [[ -e $path || -L $path ]] || systemctl cat "$name" >/dev/null 2>&1; then
      fail "Existing $name found. Use a clean host."
    fi
  done
  bind_capability=
  if (( install_master_role )); then
    (( 10#$port == 443 || 10#$port >= 1024 )) || fail 'Choose HTTPS port 443 or an unprivileged master port.'
    if (( 10#$port == 443 )); then
      bind_capability='CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE'
    fi
    if id netaro >/dev/null 2>&1; then fail 'The netaro account already exists.'; fi
    for tool in useradd userdel runuser; do command -v "$tool" >/dev/null || fail "Missing $tool"; done
  fi
  if [[ $mode == agent ]]; then
    [[ ! -t 0 ]] || fail 'Redirect the invitation file to stdin.'
  fi
fi
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
maintenance=(update.sh engines.sh uninstall.sh)
if [[ $mode != engines && $mode != local-agent ]]; then
  [[ -d $root/scripts && ! -L $root/scripts ]] || fail 'Missing scripts directory. Extract the full Netaro release.'
  for script in "${maintenance[@]}"; do
    file=$root/scripts/$script
    [[ -f $file && -s $file && ! -L $file ]] || fail "Missing or invalid maintenance script: $file"
    /bin/bash -np "$file" || fail "Invalid Bash syntax: $file"
  done
fi
binary=${NETARO_BINARY:-$root/build/release-bin/netaro-linux-$arch}
[[ -f $binary && -x $binary ]] || fail "Missing executable: $binary. Extract the release archive or set NETARO_BINARY."
"$binary" version
if [[ $mode == engines ]]; then
  cmp -s "$binary" "$agent_home/netaro" || fail 'Update the gateway to this release before adding engines.'
fi

assets=$root/build/release-bin
for n in $engines; do
  [[ -s $assets/$n-$arch.ids ]] || fail "Missing $n package. Extract the full Netaro release."
  (cd "$assets"; sha256sum -c "$n-$arch.sha256")
done
if [[ $mode != master ]]; then
  packages=()
  for dependency in ip:iproute2 nft:nftables wg:wireguard-tools curl:curl; do
    if ! command -v "${dependency%%:*}" >/dev/null; then
      packages+=("${dependency#*:}")
    fi
  done
  if [[ -n $engines ]]; then
    if ! command -v docker >/dev/null; then packages+=(docker.io); fi
    # Debian's docker.io only recommends the parser, but Docker needs it
    # to load the default container profile when AppArmor is enabled.
    if [[ -x /usr/bin/apt-get ]] && grep -qs '^Y' /sys/module/apparmor/parameters/enabled &&
      ! command -v apparmor_parser >/dev/null; then
      packages+=(apparmor)
    fi
  fi
  if (( ${#packages[@]} )); then
    [[ -x /usr/bin/apt-get ]] || fail "Install the gateway dependencies: ${packages[*]}"
    /usr/bin/apt-get update </dev/null
    DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get -y --no-remove --no-install-recommends install "${packages[@]}" </dev/null
  fi
  for tool in curl ip nft wg; do command -v "$tool" >/dev/null || fail "Missing $tool"; done
fi

if [[ $mode != engines ]]; then
  agent_home=$base
  agent_unit=netaro.service
  agent_endpoint=$endpoint
  if [[ $mode == standalone || $mode == local-agent ]]; then
    agent_home=$base/gateway
    agent_unit=netaro-agent.service
    case $host in
      0.0.0.0) agent_endpoint=127.0.0.1:$port ;;
      '[::]') agent_endpoint="[::1]:$port" ;;
    esac
  fi
fi
settings=()
owned=()
remove_new_images() {
  local tag
  for tag in "${owned[@]}"; do docker image rm "$tag" >/dev/null || true; done
}
if [[ -n $engines ]]; then
  if [[ $engines =~ awg|pki|egress && ! -c /dev/net/tun ]]; then
    modprobe tun && [[ -c /dev/net/tun ]] || fail 'Gateway requires /dev/net/tun.'
  fi
  if [[ $engines == *pki* && ! -d /sys/module/xfrm_interface ]]; then
    modprobe xfrm_interface || fail 'IKEv2 requires kernel support for xfrm_interface.'
  fi
  trap remove_new_images EXIT
  systemctl is-active --quiet docker.service || systemctl enable --now docker.service
  for n in $engines; do
    tag=$n-$arch
    key=NETARO_${n^^}_IMAGE
    if [[ $n == egress ]]; then key=NETARO_EXIT_IMAGE; fi
    # Keep a separately updated engine only if the installed gateway still
    # accepts it and all ownership records agree with the live Docker tag.
    if [[ $mode == engines && -f $base/engine-pins ]] && grep -q "^$key=" "$base/engine-pins"; then
      id=$(docker image inspect --format '{{.Id}}' "netaro-engine:$tag")
      [[ $id =~ ^sha256:[0-9a-f]{64}$ ]] &&
        grep -Fxq "$key=$id" "$base/engine-pins" &&
        grep -Fxq "$key=$id" "$agent_home/environment" &&
        grep -Fxq "netaro-engine:$tag $id" "$agent_home/engine-images" ||
        fail "Inconsistent installed engine: $n."
      env -i PATH="$PATH" "$key=$id" "$agent_home/netaro" check-engines "$key"
      continue
    fi
    if ! docker image inspect "netaro-engine:$tag" >/dev/null 2>&1; then
      docker load -q -i "$assets/$tag.tar.gz" </dev/null
      owned+=("netaro-engine:$tag")
    fi
    id=$(docker image inspect --format '{{.Id}}' "netaro-engine:$tag")
    if [[ ! $id =~ ^sha256:[0-9a-f]{64}$ ]] || ! grep -Fxq "$arch $key $id" "$assets/$tag.ids"; then
      fail "Unexpected image for $n."
    fi
    settings+=("$key=$id")
  done
fi

install_awg_helper() {
  local file=$root/scripts/awg-install.sh
  [[ -f $file && -s $file && ! -L $file && ! -L $root/scripts ]] || fail 'Missing AmneziaWG installer.'
  /bin/bash -np "$file"
  install -m 0755 "$file" "$base/awg-install"
}

ensure_awg() {
  [[ " $engines " == *" awg "* && -x $base/awg-install ]] || return 0
  if [[ $mode == engines ]]; then
    # Older installed helpers do not implement --ensure.
    install_awg_helper
  fi
  if ! "$base/awg-install" --ensure; then
    echo 'AmneziaWG kernel setup failed. Using AmneziaWG Go. See journalctl -u netaro-awg.' >&2
  fi
}

configure_engines() {
  [[ -n $engines ]] || return 0
  local env=$agent_home/environment tmp item tag digest
  tmp=$(mktemp "$agent_home/.engines.XXXXXX")
  if [[ -f $env ]]; then cat "$env" > "$tmp"; fi
  for item in "${settings[@]}"; do
    awk -v key="${item%%=*}=" 'index($0, key) != 1' "$tmp" > "$tmp.next"
    printf '%s\n' "$item" >> "$tmp.next"
    mv -f "$tmp.next" "$tmp"
  done
  mv -f "$tmp" "$env"
  for tag in "${owned[@]}"; do
    digest=$(docker image inspect --format '{{.Id}}' "$tag")
    printf '%s %s\n' "$tag" "$digest" >> "$agent_home/engine-images"
  done
}

if [[ $mode == engines ]]; then
  backup=$(mktemp -d "$agent_home/.previous.XXXXXX")
  for file in environment engine-images; do
    if [[ -f $agent_home/$file ]]; then cp "$agent_home/$file" "$backup/$file"; fi
  done
  rollback_engines() {
    local file
    for file in environment engine-images; do
      if [[ -f $backup/$file ]]; then
        mv -f "$backup/$file" "$agent_home/$file"
      else
        rm -f -- "$agent_home/$file"
      fi
    done
    rmdir "$backup"
    systemctl restart "$agent_unit" || echo 'Check gateway service status.' >&2
    remove_new_images
  }
  trap rollback_engines EXIT
  configure_engines
  ensure_awg
  if ! systemctl restart "$agent_unit" || ! systemctl is-active --quiet "$agent_unit"; then
    fail 'Gateway restart failed. Restoring previous settings.'
  fi
  trap - EXIT
  rm -f -- "$backup/environment" "$backup/engine-images"
  rmdir "$backup"
  echo "Gateway engines installed: $engines"
  exit 0
fi

units=()
services=()
created_user=0
rollback() {
  local status=$? i name state
  (( status != 0 )) || return 0
  for (( i=${#services[@]}-1; i>=0; i-- )); do
    name=${services[i]}
    if ! systemctl disable --now "$name" >/dev/null 2>&1; then
      state=$(systemctl show -p ActiveState --value "$name" 2>/dev/null || true)
      if [[ $state != inactive && $state != failed ]]; then
        printf 'Could not stop %s. Installation files kept at %s.\n' "$name" "$install_root" >&2
        return "$status"
      fi
    fi
  done
  if [[ $mode != standalone && -f $agent_home/agent/identity ]]; then
    printf 'Gateway identity kept at %s/agent. See the failed-enrollment recovery instructions.\n' "$agent_home" >&2
    return "$status"
  fi
  for name in "${units[@]}"; do rm -f -- "$unit_dir/$name"; done
  systemctl daemon-reload || true
  remove_new_images
  rm -rf -- "$install_root"
  if (( created_user )); then userdel netaro || true; fi
}
mkdir -m 0755 "$install_root"
trap rollback EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

install_payload() {
  local payload_base=$1
  install -m 0755 "$binary" "$payload_base/netaro"
  mkdir -m 0755 "$payload_base/stage"
  cat > "$payload_base/promote" <<'PROMOTE'
#!/usr/bin/env bash
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")"
# A failed ExecStartPost or an interrupted trial returns here on restart.
if [[ ${1:-} == verify ]]; then
  for ((i=0; i<90; i++)); do
    [[ -e stage/trial ]] || exit 0
    sleep 1
  done
  [[ ! -e stage/trial ]]
  exit
fi
if [[ ${1:-} == agent && -e stage/trial ]]; then
  ln -f stage/previous stage/restore
  mv -f stage/restore netaro
  if [[ -f stage/old-installed ]]; then
    cp -f stage/old-installed stage/installed
  else
    rm -f stage/installed
  fi
  mv -f stage/trial stage/rollback
  exit 0
fi
if [[ ${1:-} == agent && -f stage/request ]]; then
  rm -f stage/healthy stage/rollback
  mv -f stage/request stage/incompatible
  read -r plan digest tag <stage/incompatible
  [[ $plan =~ ^[0-9a-f-]{36}$ && $digest =~ ^[0-9a-f]{64}$ && $tag =~ ^v?[0-9]+(\.[0-9]+){1,4}$ ]] || exit 0
  [[ ! -e stage/sha256 && -f stage/pull && ! -L stage/pull ]] || exit 0
  actual=$(sha256sum stage/pull) || exit 0
  [[ ${actual%% *} == "$digest" ]] || exit 0
  chmod 0755 stage/pull
  version=$(timeout 10 stage/pull version) || exit 0
  schema=$(timeout 10 stage/pull agent-schema) || exit 0
  [[ $version == "$tag" && $schema =~ ^[0-9]+$ && $schema == "$(timeout 10 ./netaro agent-schema)" ]] || exit 0
  engines=()
  for key in NETARO_AWG_IMAGE NETARO_XRAY_IMAGE NETARO_PKI_IMAGE NETARO_EXIT_IMAGE; do
    if [[ -n ${!key:-} ]]; then engines+=("$key"); fi
  done
  if (( ${#engines[@]} )); then timeout 20 stage/pull check-engines "${engines[@]}" || exit 0; fi
  if [[ -f stage/installed ]]; then cp -f stage/installed stage/old-installed; else rm -f stage/old-installed; fi
  cp -p netaro stage/previous.tmp
  mv -f stage/previous.tmp stage/previous
  mv -f stage/incompatible stage/trial
  mv -f stage/pull netaro
  printf '%s\n' "$digest" >stage/installed
  exit 0
fi
case ${1:-} in master|agent) ;; *) exit 1 ;; esac
[[ -f stage/sha256 && -f stage/netaro ]] || exit 0
digest=$(cat stage/sha256)
[[ $digest =~ ^[0-9a-f]{64}$ ]] || exit 0
request=$1/activate-$digest
[[ -d $request && ! -L $request ]] || exit 0
rmdir -- "$request" || exit 0
# Neither the panel nor its account can write to stage or the install root.
actual=$(sha256sum stage/netaro)
[[ ${actual%% *} == "$digest" ]] || exit 0
chmod 0755 stage/netaro
stage/netaro version >/dev/null || exit 0
ln -f netaro stage/previous
mv -f stage/netaro netaro
mv -f stage/sha256 stage/installed
PROMOTE
  chmod 0755 "$payload_base/promote"
}

install_master() {
  useradd --system --user-group --home-dir "$base/master" --no-create-home --shell /usr/sbin/nologin netaro
  created_user=1
  install -d -m 0700 -o netaro -g netaro "$base/master"
  admin_password=$(runuser -u netaro -- "$base/netaro" init "$base/master")
  [[ -n $admin_password ]] || fail 'The binary did not provide an initial password.'
  runuser -u netaro -- bash -euo pipefail -c '
    umask 077
    od -An -v -N5 -tx1 /dev/urandom | tr -d "[:space:]" > "$1"
  ' _ "$base/master/panel.path"
  [[ $(wc -c < "$base/master/panel.path") -eq 10 ]] || fail 'Could not generate the panel path.'
}

install_awg_support() {
  if [[ -x /usr/bin/apt-get ]]; then
    install_awg_helper
    units+=(netaro-awg.service)
    cat > "$unit_dir/netaro-awg.service" <<AWGUNIT
[Unit]
Description=Install AmneziaWG packages or build pinned sources with DKMS
After=network-online.target
[Service]
Type=oneshot
TimeoutStartSec=15min
ExecStart=$base/awg-install
AWGUNIT
    chmod 0644 "$unit_dir/netaro-awg.service"
  fi
}

write_service() {
  local unit=$1 role=$2 service_base=$3 listen=$4 user=root capability='' local_master=''
  if [[ $role == master ]]; then
    user=netaro
    capability=$bind_capability
  elif [[ $mode == standalone || $mode == local-agent ]]; then
    local_master=' netaro.service'
  fi
  local verify=''
  if [[ $role == agent ]]; then
    verify="Environment=NETARO_PULL=1
TimeoutStartSec=180
ExecStartPost=+$service_base/promote verify"
  fi
  units+=("$unit")
  services+=("$unit")
  cat > "$unit_dir/$unit" <<UNIT
[Unit]
Description=Netaro $role
Wants=network-online.target$local_master
After=network-online.target docker.service$local_master

[Service]
User=$user
$capability
UMask=0077
EnvironmentFile=-$service_base/environment
Environment=NETARO_STAGE=$service_base/stage
$verify
ExecStartPre=+$service_base/promote $role
ExecStart=$service_base/netaro $role $service_base/$role $listen
Restart=on-failure
RestartSec=5
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
UNIT
  chmod 0644 "$unit_dir/$unit"
}

start_service() {
  systemctl start "$1"
  systemctl is-active --quiet "$1"
}

wait_for_local_master() {
  local attempt
  for (( attempt=0; attempt<15; attempt++ )); do
    if curl --silent --output /dev/null --max-time 1 --noproxy '*' \
      --cacert "$base/master/master.pem" --connect-to "netaro.internal:$port:$agent_endpoint" \
      "https://netaro.internal:$port/"; then
      return
    fi
    sleep 1
  done
  fail 'The local master did not start listening. Check the listen address and port.'
}

install_payload "$install_root"
if [[ $install_root == "$base" ]]; then
  mkdir -m 0755 "$base/scripts"
  for script in "${maintenance[@]}"; do
    install -m 0755 "$root/scripts/$script" "$base/scripts/$script"
  done
fi
if (( install_master_role )); then
  install_master
  write_service netaro.service master "$base" "$endpoint"
fi
if [[ $mode != master ]]; then
  if [[ $mode == standalone ]]; then
    mkdir -m 0755 "$agent_home"
    install_payload "$agent_home"
  fi
  configure_engines
  install_awg_support
  write_service "$agent_unit" agent "$agent_home" "$agent_endpoint"
fi

systemctl daemon-reload
ensure_awg
if (( install_master_role )); then
  start_service netaro.service
fi
if [[ $mode == standalone ]]; then
  wait_for_local_master
  runuser -u netaro -- "$base/netaro" invite-local "$base/master" |
    "$agent_home/netaro" join "$agent_home/agent" "$agent_endpoint"
elif [[ $mode == local-agent ]]; then
  wait_for_local_master
  runuser -u netaro -- "$agent_home/netaro" invite-local "$base/master" > "$agent_home/invitation"
  "$agent_home/netaro" join "$agent_home/agent" "$agent_endpoint" < "$agent_home/invitation"
  rm -- "$agent_home/invitation"
elif [[ $mode == agent ]]; then
  "$agent_home/netaro" join "$agent_home/agent" "$agent_endpoint"
fi
if [[ $mode != master ]]; then
  start_service "$agent_unit"
fi
systemctl enable "${services[@]}"
if [[ ! -L $cli ]]; then
  mkdir -p "$(dirname "$cli")"
  ln -s "$base/netaro" "$cli"
fi
trap - EXIT INT TERM

echo "Netaro $mode installed at $base."
if [[ $mode == standalone || $mode == local-agent ]]; then
  echo "Local VPN gateway enrolled. Services: netaro.service and netaro-agent.service."
fi
if (( install_master_role )); then
  echo "Panel path: $base/master/panel.path"
  panel_host=netaro.internal
  panel_port=
  if (( 10#$port != 443 )); then panel_port=:$port; fi
  public_ip=$("$base/netaro" public-ip "$endpoint")
  if [[ -n $public_ip ]]; then
    panel_host=$public_ip
    if [[ $public_ip == *:* ]]; then panel_host="[$public_ip]"; fi
    for (( attempt=0; attempt<30; attempt++ )); do
      [[ ! -s $base/master/public-ip.pem ]] || break
      sleep 1
    done
    if [[ ! -s $base/master/public-ip.pem ]]; then
      echo 'Public HTTPS certificate pending. Netaro will retry automatically.'
    fi
  fi
  printf 'Panel URL: https://%s%s/%s/login\n' "$panel_host" "$panel_port" "$(cat "$base/master/panel.path")"
  printf 'Initial admin password (shown once): %s\n' "$admin_password"
  if [[ -z $public_ip ]]; then
    echo "Internal TLS certificate: $base/master/master.pem."
  fi
fi
