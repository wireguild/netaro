#!/usr/bin/env bash

set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
fail() { printf '%s\n' "$*" >&2; exit 1; }
cluster_compose() {
  local context=.
  if [[ $1 == build && -d data/.netaro-release ]]; then
    context=./data/.netaro-release
  fi
  local version=${NETARO_VERSION:-}
  local binary_stage=netaro
  if [[ $1 == build && -z $version && ! -f $context/build/VERSION && -e $context/.git ]]; then
    version=$(git -C "$context" rev-parse HEAD 2>/dev/null || true)
  fi
  if [[ $1 == build && -f $context/build/release-bin/netaro-linux-amd64 && -f $context/build/release-bin/netaro-linux-arm64 ]]; then
    binary_stage=release-binary
  elif [[ $1 == build && ${AWGR_CHANNEL:-} == stable && ${NETARO_STAGED_UPDATE:-} == 1 ]]; then
    fail 'Stable requires prebuilt Linux binaries.'
  fi
  NETARO_VERSION="$version" NETARO_BUILD_CONTEXT="$context" NETARO_BINARY_STAGE="$binary_stage" docker compose -f build/compose.yml --project-directory . --profile master --profile vpn "$@"
}
version_at_least() { [[ $(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1) == "$2" ]]; }

[[ $(id -u) == 0 ]] || fail 'Run the Netaro installer as root.'
[[ $(uname -s) == Linux ]] || fail 'Netaro requires Linux.'
case $(uname -m) in
  x86_64|aarch64) ;;
  *) fail 'Netaro requires Linux amd64 or arm64.' ;;
esac
# shellcheck source=/dev/null
. /etc/os-release
case "${ID:-}" in
  debian) version_at_least "${VERSION_ID:-0}" 11 || fail 'Debian 11 or later is required.' ;;
  ubuntu) version_at_least "${VERSION_ID:-0}" 22.04 || fail 'Ubuntu 22.04 or later is required.' ;;
  *) fail 'Choose Debian 11+ or Ubuntu 22.04+.' ;;
esac
command -v docker >/dev/null && docker compose version >/dev/null 2>&1 || fail 'Docker Engine with the Compose plugin is required.'

if [[ -f data/cluster-options ]]; then
  # shellcheck source=/dev/null
  . data/cluster-options
fi

role=${1:-router}
transition=
panel_origin=
case "${1:-router}" in
  --share) role=master; transition=share ;;
  --join) role=slave; transition="join" ;;
  --promote) role=master; transition=promote ;;
  --demote) role=slave; transition=demote ;;
esac
# Remember the download source when provisioning a gateway or upgrading an
# older release whose configuration still has an empty repository.
save_update_source() (
  local repo=${NETARO_SEED_REPO:-} branch=${NETARO_SEED_BRANCH:-master} stage
  [[ -f netaro.conf && -n $repo ]] || return 0
  [[ $branch =~ ^[a-zA-Z0-9._/+-]+$ ]] || fail 'Invalid GitHub update branch.'
  stage=$(mktemp ./netaro.conf.XXXXXXXX)
  trap 'rm -f -- "$stage"' EXIT
  cp -p netaro.conf "$stage"
  sed -E '/^[[:space:]]*AWGR_(REPO|BRANCH)[[:space:]]*=/d' netaro.conf >"$stage"
  printf '\nAWGR_REPO=%s\nAWGR_BRANCH=%s\n' "$repo" "$branch" >>"$stage"
  mv -f -- "$stage" netaro.conf
)

cluster_services() {
  case "$1" in
    master) services=(master) ;;
    router|slave|panel) services=(vpn) ;;
    *) fail 'Unknown Netaro service.' ;;
  esac
}

print_panel_path() {
  local path
  case "$1" in
    router|panel) path=$(data/bin/netaro cluster panel-path --data data/cluster) || return ;;
    master) path=$(cluster_compose run --rm --no-deps -T master cluster panel-path) || return ;;
    *) return 0 ;;
  esac

  printf 'Panel path: %s\n' "$path"
  if [[ -n ${panel_origin:-} ]]; then
    printf 'Panel URL after certificate issuance: %s/%s\n' "$panel_origin" "${path#/}"
  fi
}

install_cluster_gate() (
  local unit=/etc/systemd/system/netaro-awg-gate.service stage location
  systemctl cat docker.service >/dev/null 2>&1 || return 1
  command -v nft >/dev/null || return 1
  location=${PWD//\\/\\\\}
  location=${location//\"/\\\"}
  location=${location//%/%%}
  stage=$(mktemp "$unit.XXXXXXXX") || return 1
  trap 'rm -f -- "$stage"' EXIT
  cat >"$stage" <<EOF
# Managed by Netaro
[Unit]
Description=Hold AmneziaWG ingress until Netaro routing is ready
After=nftables.service
Before=docker.service
RequiresMountsFor="$location/data"

[Service]
Type=oneshot
ExecStart="$location/data/bin/netaro" cluster boot-guard --data "$location/data/cluster" --node-db "$location/data/node.sqlite"

[Install]
WantedBy=docker.service
EOF
  chmod 0644 "$stage" && mv -f -- "$stage" "$unit" &&
    systemctl daemon-reload && systemctl enable netaro-awg-gate.service
)

remove_cluster_gate() {
  local unit=/etc/systemd/system/netaro-awg-gate.service
  if [[ -f $unit ]] && grep -Fxq '# Managed by Netaro' "$unit"; then
    systemctl disable --now netaro-awg-gate.service
    rm -- "$unit"
    systemctl daemon-reload
  fi
}

install_vpn_tool() (
  local container='' stage
  install -d -m 0700 data/bin
  stage=$(mktemp data/bin/.netaro.XXXXXXXX)
  trap 'if [[ -n $container ]]; then docker rm "$container" >/dev/null || true; fi; rm -f -- "$stage"' EXIT
  container=$(docker create netaro:latest)
  docker cp "$container:/usr/bin/netaro" "$stage"
  chmod 0755 "$stage"
  mv -f -- "$stage" data/bin/netaro
)

vpn_container_label() {
  docker container inspect --format '{{ index .Config.Labels "io.netaro.awg.sqlite" }}' amnezia-awg2 2>/dev/null
}

managed_vpn_owner() {
  docker container inspect --format '{{ if eq (index .Config.Labels "io.netaro.awg.sqlite") "true" }}{{ index .Config.Labels "com.docker.compose.service" }} {{ index .Config.Labels "com.docker.compose.project.working_dir" }}{{ end }}' amnezia-awg2 2>/dev/null
}

has_managed_vpn() {
  [[ -f data/node.sqlite && -x data/bin/netaro ]] &&
    data/bin/netaro cluster vpn-port --data data/cluster --node-db data/node.sqlite >/dev/null 2>&1
}

vpn_manager_state() {
  docker container inspect --format '{{ index .Config.Labels "com.docker.compose.service" }} {{ .State.Running }} {{ index .Config.Labels "com.docker.compose.project.working_dir" }}' netaro 2>/dev/null
}

ensure_vpn_manager() {
  if [[ $(vpn_manager_state) == "vpn true $PWD" ]]; then
    return
  fi
  cluster_compose build vpn
  install_vpn_tool
  cluster_compose up -d --no-build vpn
}

promote_cluster() (
  local replica_file password_file=
  local -a replica_mount=() replica_arg=()
  if has_managed_vpn; then
    cluster_compose run --rm --no-deps -T vpn netaro cluster check-promotion --data /data/cluster
    ensure_vpn_manager
  fi
  if [[ -n ${NETARO_REPLICA_FILE:-} ]]; then
    replica_file=$(realpath -e -- "$NETARO_REPLICA_FILE") || fail 'Could not resolve NETARO_REPLICA_FILE.'
    [[ -f $replica_file && -r $replica_file ]] || fail 'NETARO_REPLICA_FILE must be a readable replica file.'
    replica_mount=(--volume "$replica_file:/promotion.replica:ro")
    replica_arg=(--replica /promotion.replica)
  fi
  if [[ -n ${NETARO_RECOVERY_PASSWORD_FILE:-} ]]; then
    password_file=$(realpath -e -- "$NETARO_RECOVERY_PASSWORD_FILE") || fail 'Could not resolve NETARO_RECOVERY_PASSWORD_FILE.'
  elif [[ -z ${NETARO_REPLICA_FILE:-} ]]; then
    password_file=$(mktemp)
    trap 'rm -f -- "$password_file"' EXIT
    secret 'New admin password for emergency promotion' '' > "$password_file"
  fi
  if [[ -n $password_file ]]; then
    [[ -f $password_file && -r $password_file ]] || fail 'The recovery password file must be readable.'
    replica_mount+=(--volume "$password_file:/promotion.password:ro")
    replica_arg+=(--password-file /promotion.password)
  fi
  secret 'Recovery key' "${NETARO_RECOVERY_FILE:-}" |
    cluster_compose run --rm --no-deps -T "${replica_mount[@]}" master cluster promote --data /var/lib/netaro --old-master-isolated --recovery-key - "${replica_arg[@]}"
)

start_managed_vpn() {
  local port
  if ! port=$(data/bin/netaro cluster vpn-port --data data/cluster --node-db data/node.sqlite); then
    printf 'No managed VPN configuration was found in SQLite.\n' >&2
    return 1
  fi
  NETARO_AWG_PORT=$port cluster_compose up -d --no-build "$@" --wait --wait-timeout 45 awg
}

installed_cluster_role() {
  local image
  [[ -f data/cluster/cluster.sqlite ]] || return 0
  for image in netaro:latest netaro-master:latest; do
    if docker image inspect "$image" >/dev/null 2>&1; then
      docker run --rm --pull never --network none --cap-drop ALL --read-only \
        -e NETARO_INSTALLER_SERVICES=1 -v "$PWD/data/cluster:/cluster" --entrypoint netaro "$image" cluster role --data /cluster
      return
    fi
  done
  return 1
}

installed_role=$(installed_cluster_role) || fail 'The local Netaro image is needed to read the installed cluster role.'

# Never put the invitation fragment in the Compose command or environment.
join_code=''
read_invitation() {
  local input pattern='^(https?://[^/@?#[:space:]]+)/#join=([a-f0-9]{64})$'
  printf '%s (input hidden): ' "$1" >/dev/tty
  IFS= read -rs input </dev/tty || fail 'Use NETARO_MASTER_URL and NETARO_INVITE_FILE for unattended enrollment.'
  printf '\n' >/dev/tty
  if [[ $input =~ $pattern ]]; then
    NETARO_MASTER_URL=${BASH_REMATCH[1]}
    join_code=${BASH_REMATCH[2]}
    if [[ $NETARO_MASTER_URL == http://* ]]; then
      printf 'This link uses HTTP. Enter the HTTPS address of the inviting panel reachable from this gateway: ' >/dev/tty
      IFS= read -r NETARO_MASTER_URL </dev/tty || fail 'The panel HTTPS address is required.'
      [[ $NETARO_MASTER_URL =~ ^https://[^/@?#[:space:]]+/?$ ]] || fail 'Enter the HTTPS address of the inviting panel.'
    fi
  elif [[ $input == https://* && $input != *'#'* && $input != *'?'* ]]; then
    # Older panels issue a separate address and code.
    NETARO_MASTER_URL=$input
  elif [[ -n $input || $role != router ]]; then
    fail 'Invalid invitation. Paste the complete invitation link.'
  else
    return 1
  fi
}

if [[ $role == router && -z $installed_role && -z ${NETARO_PASSWORD_FILE:-} ]] && ( : </dev/tty ) 2>/dev/null; then
  if read_invitation 'Paste an invitation link to join a panel, or press Enter to create a new panel'; then
    role=slave
    transition="join"
  fi
fi
if [[ $transition == join && -z $installed_role ]]; then transition=install-joined; fi

case "$role" in
  --info|--update|--restart|--uninstall)
    [[ -n $installed_role ]] || fail 'Netaro has not been installed.'
    cluster_services "$installed_role"
    local_vpn=
    vpn_owner=
    require_managed=
    if [[ $role != --update ]]; then
      vpn_owner=$(managed_vpn_owner) || vpn_owner=
    fi
    if [[ $role == --uninstall ]]; then
      # Local state and the host helper may be unavailable during uninstall.
      vpn_manager=$(vpn_manager_state) || vpn_manager=
      if [[ $vpn_owner == "awg $PWD" || $vpn_manager == "vpn true $PWD" || $vpn_manager == "vpn false $PWD" ]]; then
        require_managed=yes
      fi
    fi
    if [[ $installed_role == panel || $installed_role == router || $installed_role == slave || $require_managed == yes || $vpn_owner == "awg $PWD" ]] || has_managed_vpn; then
      local_vpn=yes
      if [[ $installed_role == master ]]; then services+=(vpn); fi
    fi
    case "$role" in
      --info)
        if [[ $vpn_owner == "awg $PWD" ]]; then services+=(awg); fi
        cluster_compose ps --all "${services[@]}"
        ;;
      --restart)
        if [[ $vpn_owner == "awg $PWD" ]]; then
          has_managed_vpn || fail 'No managed VPN configuration was found in SQLite.'
          vpn_manager=$(vpn_manager_state) || vpn_manager=
          restart_error=
          if ! cluster_compose stop vpn; then
            restart_error='Could not stop the VPN manager before restarting.'
          elif ! data/bin/netaro cluster boot-guard --data data/cluster --node-db data/node.sqlite; then
            restart_error='Could not guard AmneziaWG ingress before restarting.'
          elif ! cluster_compose restart awg; then
            restart_error='Could not restart the managed AmneziaWG container.'
          elif ! start_managed_vpn --no-recreate; then
            restart_error='The managed AmneziaWG container did not become ready after restart.'
          fi
          if [[ -n $restart_error ]]; then
            if [[ $vpn_manager == "vpn true $PWD" ]]; then
              cluster_compose start vpn || printf 'Could not restore the VPN manager.\n' >&2
            fi
            fail "$restart_error"
          fi
          cluster_compose start vpn
          if [[ $installed_role == master ]]; then cluster_compose restart master; fi
        elif has_managed_vpn; then
          fail 'The managed AmneziaWG container is missing or belongs to another installation.'
        else
          cluster_compose restart "${services[@]}"
        fi
        ;;
      --update)
        if [[ $local_vpn == yes ]]; then
          cluster_compose build "${services[@]}" awg
          install_vpn_tool
          install_cluster_gate
          if [[ $installed_role == router ]]; then
            cluster_compose stop vpn
            if ! data/bin/netaro cluster init-panel --data data/cluster --upgrade-router data/node.sqlite --recovery-key data/cluster/recovery.key; then
              if [[ $(installed_cluster_role) == router ]]; then cluster_compose start vpn; fi
              fail 'Panel upgrade incomplete. Check the recovery key destination and retry the update.'
            fi
            printf '%s\n' 'Move data/cluster/recovery.key to secure storage outside the installation.'
          elif [[ $installed_role == panel ]] && [[ ! -f data/cluster/recovery.key ]]; then
            # A normal running panel holds the role lock. Resume only an interrupted export.
            if [[ $(vpn_manager_state || true) != "vpn true $PWD" ]]; then
              data/bin/netaro cluster init-panel --data data/cluster --resume-key --recovery-key data/cluster/recovery.key
            fi
          fi
          start_managed_vpn
          save_update_source
          cluster_compose up -d --no-build vpn
          if [[ $installed_role == master ]]; then
            cluster_compose up -d --no-build master
          fi
        else
          cluster_compose build "${services[@]}"
          cluster_compose up -d --no-build "${services[@]}"
        fi
        print_panel_path "$installed_role"
        ;;
      --uninstall)
        cluster_compose stop "${services[@]}"
        if [[ $local_vpn == yes ]]; then
          if [[ -n $vpn_owner && $vpn_owner != "awg $PWD" ]]; then
            fail 'Could not verify the managed AmneziaWG container belongs to this Compose installation.'
          fi
          cleanup_flags=(--data /data/cluster --node-db /data/node.sqlite)
          if [[ $require_managed == yes ]]; then
            cleanup_flags+=(--require-managed)
          fi
          cleanup_status=0
          cluster_compose run --rm --no-deps -T vpn netaro cluster cleanup-node "${cleanup_flags[@]}" || cleanup_status=$?
          if [[ $vpn_owner == "awg $PWD" ]]; then
            # Stop the managed VPN even if the manager's cleanup was incomplete.
            stop_status=0
            cluster_compose stop awg || stop_status=$?
            if (( cleanup_status == 0 )); then
              (( stop_status == 0 )) || exit "$stop_status"
              cluster_compose rm -f awg
            fi
          fi
          (( cleanup_status == 0 )) || exit "$cleanup_status"
          remove_cluster_gate
        fi
        cluster_compose rm -f "${services[@]}"
        ;;
    esac
    exit
    ;;
esac
cluster_services "$role"

prompt() {
  local message=$1 flag=$2 value
  if [[ -z ${!flag:-} ]]; then
    printf '%s: ' "$message" >/dev/tty
    read -r value </dev/tty || fail "Set $flag for an unattended installation."
    printf -v "$flag" '%s' "$value"
  fi
  [[ -n ${!flag} ]] || fail "$message is required."
}
secret() {
  local message=$1 path=$2 value
  if [[ -n $path ]]; then
    cat -- "$path"
  else
    printf '%s: ' "$message" >/dev/tty
    IFS= read -rs value </dev/tty || fail 'Provide a secret file for unattended installation.'
    printf '\n' >/dev/tty
    printf '%s\n' "$value"
  fi
}

suggest_master_ip() {
  # Never contact an external service. Behind NAT the operator supplies the public IP.
  command -v ip >/dev/null && command -v python3 >/dev/null || return 0
  ip -o address show scope global | python3 -c '
import ipaddress, sys
for line in sys.stdin:
    parts = line.split()
    if len(parts) < 4 or parts[2] not in ("inet", "inet6") or {"temporary", "tentative", "deprecated"}.intersection(parts):
        continue
    address = ipaddress.ip_interface(parts[3]).ip
    if address.is_global and not address.is_multicast and not address.is_reserved:
        print(address)
        break
' || true
}

configure_panel_https() {
  local host=${NETARO_ACME_DOMAIN:-} suggested='' challenge=http bind=0.0.0.0 stage
  if [[ -z $host ]]; then
    suggested=$(suggest_master_ip)
    if [[ -z ${NETARO_PASSWORD_FILE:-} ]]; then
      printf 'HTTPS domain or public IP%s: ' "${suggested:+ [Enter for $suggested]}" >/dev/tty
      read -r host </dev/tty || fail 'Set NETARO_ACME_DOMAIN for unattended installation.'
    fi
    host=${host:-$suggested}
  fi
  [[ -n $host ]] || fail 'No public IP detected. Set NETARO_ACME_DOMAIN to a domain or public IP.'
  if [[ $host == *:* || $host =~ ^[0-9.]+$ ]]; then
    command -v python3 >/dev/null || fail 'Install python3 to validate the public IP.'
    python3 - "$host" <<'PYTHON' || fail 'Enter a public IPv4 or IPv6 address.'
import ipaddress, sys
try:
    ip = ipaddress.ip_address(sys.argv[1])
except ValueError:
    sys.exit(1)
sys.exit(not (ip.is_global and not ip.is_multicast and not ip.is_reserved and "%" not in sys.argv[1]))
PYTHON
    challenge=tls-alpn-01
    if [[ $host == *:* ]]; then bind=::; fi
    printf 'Allow public TCP port 443 for HTTPS and certificate renewal.\n'
  else
    local label='[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?'
    [[ ${#host} -le 253 && $host =~ ^($label\.)+$label$ ]] || fail 'Enter a DNS name without a scheme, port or path.'
    printf 'Point %s to this server and allow TCP ports 80 (certificate renewal) and 443 (HTTPS).\n' "$host"
  fi
  stage=$(mktemp ./netaro.conf.XXXXXXXX)
  sed -e "s/^PANEL_HOST=.*/PANEL_HOST=$bind/" -e 's/^PANEL_PORT=.*/PANEL_PORT=443/' netaro.conf.example >"$stage"
  printf '\nTLS_MODE=letsencrypt\nTLS_DOMAIN=%s\nACME_CHALLENGE=%s\n' "$host" "$challenge" >>"$stage"
  mv -f -- "$stage" netaro.conf
  if [[ $host == *:* ]]; then host="[$host]"; fi
  panel_origin="https://$host"
  export NETARO_PUBLIC_URL="${NETARO_PUBLIC_URL:-$panel_origin}"
}

choose_master_tls() {
  local mode address suggested challenge
  printf "HTTPS certificate\n  1. Let's Encrypt for a domain\n  2. Let's Encrypt for a public IP\n  3. Existing certificate\nChoice [1/2/3]: " >/dev/tty
  read -r mode </dev/tty || fail 'Set NETARO_ACME_DOMAIN or supply a certificate and key.'
  case "$mode" in
    1) prompt 'Public DNS name' NETARO_ACME_DOMAIN ;;
    2)
      suggested=$(suggest_master_ip)
      printf 'Public IPv4 or IPv6%s: ' "${suggested:+ [${suggested}]}" >/dev/tty
      read -r address </dev/tty || fail 'Set NETARO_ACME_DOMAIN to the public IP.'
      NETARO_ACME_DOMAIN=${address:-$suggested}
      [[ $NETARO_ACME_DOMAIN == *:* || $NETARO_ACME_DOMAIN =~ ^[0-9.]+$ ]] || fail 'Enter a public IPv4 or IPv6 address.'
      if [[ -z ${NETARO_ACME_CHALLENGE:-} ]]; then
        printf 'ACME challenge\n  1. HTTP-01 on TCP port 80\n  2. TLS-ALPN-01 on the HTTPS port 443\nChoice [1/2, default 1]: ' >/dev/tty
        read -r challenge </dev/tty || fail 'Set NETARO_ACME_CHALLENGE to http or tls-alpn-01.'
        case ${challenge:-1} in
          1) export NETARO_ACME_CHALLENGE=http ;;
          2) export NETARO_ACME_CHALLENGE=tls-alpn-01 ;;
          *) fail 'Choose 1 or 2.' ;;
        esac
      fi
      ;;
    3) return ;;
    *) fail 'Choose 1, 2 or 3.' ;;
  esac
  prompt "Let's Encrypt account email" NETARO_ACME_EMAIL
  export NETARO_ACME_DOMAIN NETARO_ACME_EMAIL
}

master_certificate_hosts() {
  command -v openssl >/dev/null || return 0
  openssl x509 -in "$1" -noout -ext subjectAltName 2>/dev/null |
    tr ',' '\n' | sed -En 's/^[[:space:]]*(DNS:|IP Address:)([a-zA-Z0-9.*:-]+)$/\2/p' | sort -u
}

configure_public_url() {
  local certificate=$1 interactive=$2 host=${NETARO_ACME_DOMAIN:-} bind=${NETARO_LISTEN:-8443} suggested='' answer=''
  [[ -z ${NETARO_PUBLIC_URL:-} ]] || return 0
  if [[ -z $host ]]; then
    host=$(master_certificate_hosts "$certificate") || host=
    if [[ $host == *$'\n'* || $host == *'*'* || ( -n $host && $host != *.* && $host != *:* ) ]]; then
      printf 'Certificate names and IP addresses:\n%s\n' "$host" >&2
      host=
    fi
  fi
  if [[ -n $host ]]; then
    if [[ $host == *:* ]]; then host="[$host]"; fi
    suggested="https://$host"
    if [[ ${bind##*:} != 443 ]]; then suggested+=":${bind##*:}"; fi
  fi
  if [[ $interactive == yes ]]; then
    printf 'Public HTTPS URL for profile links (use the external port behind a load balancer)%s: ' "${suggested:+ [${suggested}]}" >/dev/tty
    read -r answer </dev/tty || fail 'Set NETARO_PUBLIC_URL.'
    [[ -n $answer$suggested ]] || fail 'Enter a public HTTPS URL.'
  fi
  if [[ -n $answer$suggested ]]; then
    export NETARO_PUBLIC_URL=${answer:-$suggested}
  else
    printf 'No unique public address found. Set NETARO_PUBLIC_URL or configure it in the panel.\n' >&2
  fi
}

prepare_master_tls() (
  local tls_dir=$1 stage
  if [[ -s $tls_dir/cert.pem && -s $tls_dir/key.pem ]]; then
    cluster_compose run --rm --no-deps -T master cluster master --check-tls --tls-cert /tls/cert.pem --tls-key /tls/key.pem
    return
  fi
  prompt 'Path to the HTTPS certificate chain' NETARO_TLS_CERT_FILE
  prompt 'Path to the HTTPS private key' NETARO_TLS_KEY_FILE
  [[ ! -d $tls_dir/cert.pem && ! -d $tls_dir/key.pem ]] || fail 'The master TLS paths must be files.'
  local absolute_dir
  absolute_dir=$(cd -P -- "$tls_dir" && pwd -P)
  stage=$(mktemp -d "$absolute_dir/.install.XXXXXXXX")
  trap 'rm -rf -- "$stage"' EXIT
  install -m 0644 -- "$NETARO_TLS_CERT_FILE" "$stage/cert.pem"
  install -m 0600 -- "$NETARO_TLS_KEY_FILE" "$stage/key.pem"
  cluster_compose run --rm --no-deps -T --volume "$stage:/tls-candidate:ro" \
    master cluster master --check-tls --tls-cert /tls-candidate/cert.pem --tls-key /tls-candidate/key.pem
  mv -f -- "$stage/cert.pem" "$tls_dir/cert.pem"
  mv -f -- "$stage/key.pem" "$tls_dir/key.pem"
)

if [[ $transition == demote && ( -e data/cluster/recovery.key || -L data/cluster/recovery.key ) ]]; then
  fail 'Move data/cluster/recovery.key to secure storage outside the installation data before demoting this master.'
fi

umask 077
install -d -m 0700 data/cluster
recover_slave=no
resume_slave=no
case "$transition:$installed_role" in
  :router) fail 'Use --update to upgrade this existing router, or --join to accept an invitation.' ;;
  share:master|join:router|install-joined:) ;;
  :panel) [[ $role == router ]] || fail 'The panel is already installed.' ;;
  join:slave)
    if has_managed_vpn; then fail 'This gateway is already enrolled. Use --update.'; fi
    transition=install-joined
    resume_slave=yes
    ;;
  share:panel) fail 'This panel already manages gateways. Use Gateways → Invite gateway.' ;;
  join:panel|join:master) fail 'This server already manages a panel. Use --join on the new server. Existing masters require a managed handover.' ;;
  share:router) has_managed_vpn || fail 'Complete the router installation before sharing.' ;;
  share:*|join:*) fail 'This installation already belongs to a panel.' ;;
  :|:master|:slave) [[ -z $installed_role || $installed_role == "$role" ]] || fail 'Netaro is already configured. Use --update to update it.' ;;
  promote:slave) [[ ${NETARO_OLD_MASTER_ISOLATED:-} == yes ]] || fail 'Stop or isolate the former master, then set NETARO_OLD_MASTER_ISOLATED=yes.' ;;
  demote:panel|demote:master)
    if [[ $installed_role == panel ]]; then cluster_compose stop vpn; else cluster_compose stop master; fi
    if [[ ${NETARO_OLD_MASTER_ISOLATED:-} == yes ]]; then recover_slave=yes; fi
    ;;
  demote:slave)
    [[ ${NETARO_OLD_MASTER_ISOLATED:-} == yes ]] || fail 'This installation already has role slave.'
    cluster_compose stop master
    recover_slave=yes
    resume_slave=yes
    ;;
  *) fail 'Cannot switch from the current role.' ;;
esac

if [[ $role == master ]]; then
  node_master_data=./data/cluster
  tls_dir=${NETARO_TLS_DIR:-./data/master-tls}
  install -d -m 0700 -- "$node_master_data" "$tls_dir" "${NETARO_ACME_WEBROOT_DIR:-./data/acme-webroot}"
  interactive=no
  if [[ ( -z $installed_role || $installed_role == router ) && -z ${NETARO_PASSWORD_FILE:-} ]] && ( : </dev/tty ) 2>/dev/null; then
    interactive=yes
    if [[ -z ${NETARO_ACME_DOMAIN:-} && -z ${NETARO_TLS_CERT_FILE:-} && ! -s $tls_dir/cert.pem ]]; then
      choose_master_tls
    fi
  fi
  if [[ -n ${NETARO_ACME_DOMAIN:-} ]]; then
    if [[ $NETARO_ACME_DOMAIN == *:* || $NETARO_ACME_DOMAIN =~ ^[0-9.]+$ ]]; then
      [[ -z ${NETARO_ACME_DNS_SOURCE_FILE:-}${NETARO_ACME_DNS_TOKEN_FILE:-} ]] || fail 'IP certificates use HTTP-01 or TLS-ALPN-01. Remove the DNS token settings.'
    elif [[ ${NETARO_ACME_CHALLENGE:-} == tls-alpn-01 ]]; then
      fail 'TLS-ALPN-01 requires a public IP address.'
    fi
    if [[ ${NETARO_ACME_CHALLENGE:-} == tls-alpn-01 ]]; then
      if [[ -z $installed_role ]]; then export NETARO_LISTEN=${NETARO_LISTEN:-443}; fi
      if [[ ${NETARO_ACME_BIND:-} == 80:8080 ]]; then unset NETARO_ACME_BIND; fi
    elif [[ -n ${NETARO_ACME_DNS_SOURCE_FILE:-} ]]; then
      install -m 0600 -- "$NETARO_ACME_DNS_SOURCE_FILE" "$tls_dir/cloudflare.token"
      export NETARO_ACME_DNS_TOKEN_FILE=/tls/cloudflare.token
    elif [[ -n ${NETARO_ACME_WEBROOT_DIR:-} ]]; then
      export NETARO_ACME_WEBROOT=/acme-webroot
    elif [[ -z ${NETARO_ACME_DNS_TOKEN_FILE:-} ]]; then
      export NETARO_ACME_BIND=${NETARO_ACME_BIND:-80:8080}
    fi
  fi
  cluster_compose build master
  if [[ -z ${NETARO_ACME_DOMAIN:-} ]]; then
    prepare_master_tls "$tls_dir"
  fi
  configure_public_url "$tls_dir/cert.pem" "$interactive"
  if [[ -n ${NETARO_PUBLIC_URL:-} ]]; then
    cluster_compose run --rm --no-deps -T master cluster master --check-public-url
  fi
  if [[ $transition == promote ]]; then
    promote_cluster
  else
    if ! cluster_compose run --rm --no-deps -T master cluster master-status --data /var/lib/netaro >/dev/null 2>&1; then
      secret 'Shared panel password (10 or more characters)' "${NETARO_PASSWORD_FILE:-}" |
        cluster_compose run --rm --no-deps -T master cluster init-master --data /var/lib/netaro --password-file - --recovery-key /var/lib/netaro/recovery.key
      printf 'Store this key separately from the master and the nodes: %s/recovery.key\n' "$node_master_data"
    else
      cluster_compose run --rm --no-deps -T master cluster init-master --data /var/lib/netaro --resume-key --recovery-key /var/lib/netaro/recovery.key
    fi
  fi
  cluster_compose up -d --no-build master
fi

if [[ $role == router || $role == slave ]]; then
  if [[ $role == slave && $recover_slave == no && $resume_slave == no && -z ${NETARO_MASTER_URL:-} ]]; then
    read_invitation 'Paste the invitation link'
  fi
  if [[ $transition == join ]]; then
    has_managed_vpn || fail 'Complete the router installation before joining.'
  else
    if [[ $role == router && -z $installed_role ]] && { [[ ! -f netaro.conf ]] || cmp -s netaro.conf.example netaro.conf; }; then
      configure_panel_https
    elif [[ ! -f netaro.conf ]]; then
      install -m 0600 netaro.conf.example netaro.conf
    fi
    save_update_source
    if vpn_label=$(vpn_container_label) && [[ $vpn_label != true ]]; then
      fail 'Stop and rename the existing amnezia-awg2 container, then pass its configuration with NETARO_AWG_IMPORT_FILE.'
    fi
    if [[ -n ${NETARO_AWG_IMPORT_FILE:-} && ! -s $NETARO_AWG_IMPORT_FILE ]]; then
      fail 'NETARO_AWG_IMPORT_FILE must be a readable AmneziaWG configuration.'
    fi
    [[ -c /dev/net/tun ]] || fail 'The host must provide /dev/net/tun.'
    port=${NETARO_AWG_PORT:-51820}
    [[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 ]] || fail 'Invalid NETARO_AWG_PORT.'
    cluster_compose build vpn awg
    install_vpn_tool
  fi
  if [[ $role == router ]]; then
    if [[ -z $installed_role ]]; then
      secret 'Administrator password (10 or more characters)' "${NETARO_PASSWORD_FILE:-}" |
        data/bin/netaro cluster init-panel --data data/cluster --password-file - --recovery-key data/cluster/recovery.key
      printf '%s\n' 'Move data/cluster/recovery.key to secure storage outside the installation.'
    elif [[ $installed_role == panel ]]; then
      data/bin/netaro cluster init-panel --data data/cluster --resume-key --recovery-key data/cluster/recovery.key
    fi
  elif [[ $resume_slave == no ]]; then
    ca_mount=()
    registration=enroll
    if [[ $transition == demote ]]; then registration=demote; fi
    register=(cluster "$registration" --data /data/cluster --master "${NETARO_MASTER_URL:-}")
    if [[ $transition == demote ]]; then register+=(--installation-dir /etc/netaro); fi
    if [[ -n ${NETARO_CA_FILE:-} ]]; then
      ca_file=$(realpath -e -- "$NETARO_CA_FILE") || fail 'Could not resolve NETARO_CA_FILE.'
      [[ -f $ca_file && -r $ca_file ]] || fail 'NETARO_CA_FILE must be a readable certificate file.'
      ca_mount=(--volume "$ca_file:/run/netaro-ca.pem:ro")
      register+=(--ca /run/netaro-ca.pem)
    fi
    if [[ $recover_slave == yes ]]; then register+=(--old-master-isolated); fi
    if [[ $recover_slave == yes && -z ${NETARO_INVITE_FILE:-} ]]; then
      cluster_compose run --rm --no-deps -T "${ca_mount[@]}" vpn netaro "${register[@]}" --invite-file '' </dev/null
    else
      if [[ -n $join_code ]]; then
        printf '%s\n' "$join_code"
      else
        secret 'One-time invitation code' "${NETARO_INVITE_FILE:-}"
      fi |
        cluster_compose run --rm --no-deps -T "${ca_mount[@]}" vpn netaro "${register[@]}"
    fi
  fi
  if [[ $transition == join ]]; then
    # Switch the running process only after enrollment has committed.
    cluster_compose up -d --no-build --force-recreate vpn
    exit 0
  fi
  if ! has_managed_vpn; then
    if [[ -n ${NETARO_AWG_IMPORT_FILE:-} ]]; then
      data/bin/netaro cluster init-vpn --data data/cluster --node-db data/node.sqlite --import - <"$NETARO_AWG_IMPORT_FILE"
    else
      data/bin/netaro cluster init-vpn --data data/cluster --node-db data/node.sqlite --port "$port"
    fi
  fi
  install_cluster_gate || fail 'The Netaro boot guard requires systemd and nft on the host.'
  start_managed_vpn
  cluster_compose up -d --no-build vpn
fi
options=$(mktemp data/cluster-options.XXXXXXXX)
trap 'rm -f -- "$options"' EXIT
for setting in NETARO_TLS_DIR NETARO_LISTEN NETARO_PUBLIC_URL NETARO_TRUSTED_PROXIES NETARO_ACME_DOMAIN NETARO_ACME_CHALLENGE NETARO_ACME_EMAIL NETARO_ACME_SERVER NETARO_ACME_BIND NETARO_ACME_DNS_TOKEN_FILE NETARO_ACME_WEBROOT NETARO_ACME_WEBROOT_DIR NETARO_AWG_PORT; do
  if [[ -v $setting ]]; then
    printf 'if [[ ! -v %s ]]; then export %s=%q; fi\n' "$setting" "$setting" "${!setting}" >>"$options"
  fi
done
mv -f -- "$options" data/cluster-options
print_panel_path "$role"
