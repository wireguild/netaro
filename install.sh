#!/usr/bin/env bash
# Linux installation. The local-agent mode enrolls beside an existing master.
set -euo pipefail
umask 077
# Keep progress on stderr and the copyable installation summary on stdout.
accent='' success='' attention='' highlight='' url_highlight='' reset=''
if [[ -t 1 && ${TERM:-} != dumb && -z ${NO_COLOR:-} ]]; then
  accent=$'\033[1;36m'
  success=$'\033[1;32m'
  attention=$'\033[1;33m'
  highlight=$'\033[1;30;103m'
  url_highlight=$'\033[1;30;106m'
  reset=$'\033[0m'
fi
cyan='' red='' plain=''
if [[ -t 2 && ${TERM:-} != dumb && -z ${NO_COLOR:-} ]]; then
  cyan=$'\033[1;36m' red=$'\033[1;31m' plain=$'\033[0m'
fi
header() { printf '\n%s  NETARO  //  %s%s\n  --------------------------------------------------------\n' "$cyan" "$*" "$plain" >&2; }
step() { printf '  %s[%s]%s  %s\n' "$cyan" "$1" "$plain" "$2" >&2; }
fail() { printf '  %s[ERROR]%s  %s\n' "$red" "$plain" "$*" >&2; exit 1; }

# The wizard only collects arguments. The usual installer validates and applies them.
ask() {
  printf '  %s> %s%s ' "$cyan" "$1" "$plain" >&2
  IFS= read -r answer || fail 'Cancelled.'
}

choose_engines() {
  local answer item name
  printf '\n%s  Gateway engines%s   WireGuard is always included\n' "$cyan" "$plain" >&2
  printf '%s\n' '    1  All engines (default)' '    2  WireGuard only' \
    '    3  AmneziaWG' '    4  VLESS Reality, Shadowsocks' \
    '    5  OpenVPN UDP/TCP, IKEv2' '    6  SOCKS5, WARP' >&2
  while :; do
    ask 'Engines [1]  (e.g. 3,4)'
    answer=${answer//[[:space:]]/}
    case $answer in
      ''|1|all) selection=all; return ;;
      2|wireguard) selection=wireguard; return ;;
    esac
    if [[ $answer =~ ^(3|4|5|6|awg|xray|pki|egress)(,(3|4|5|6|awg|xray|pki|egress))*$ ]]; then
      selection=
      for item in ${answer//,/ }; do
        case $item in
          3) name=awg ;; 4) name=xray ;; 5) name=pki ;; 6) name=egress ;; *) name=$item ;;
        esac
        if [[ ,$selection, != *",$name,"* ]]; then selection+=${selection:+,}$name; fi
      done
      return
    fi
    echo '  Choose 1, 2 or a comma-separated list from 3 to 6.' >&2
  done
}

valid_domain() {
  local name=$1 label
  local -a labels
  [[ $name =~ ^[a-z0-9.-]+$ && ${#name} -le 253 && $name != netaro.internal && $name == *.* && $name != *. &&
     ${name##*.} =~ [a-z] ]] || return 1
  IFS=. read -r -a labels <<<"$name"
  for label in "${labels[@]}"; do
    [[ $label =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || return 1
  done
}

ask_panel_domain() {
  local answer
  while :; do
    ask 'Domain (e.g. panel.example.org)'
    if valid_domain "${answer,,}"; then
      panel_domain=${answer,,}
      return
    fi
    echo '  Enter a full DNS name without https://, a path or a port.' >&2
  done
}

show_dns_error() {
  local status=$1 targets=$2 answers=$3 title ip type
  local -a addresses
  case $status in
    mismatch) title='DNS address mismatch' ;;
    missing) title='No A or AAAA records found' ;;
    unavailable) title='DNS lookup failed. Try again later.' ;;
    no-address) title='No public IP found for the panel listener' ;;
    *) fail 'Cannot check panel DNS. Check the listener and Netaro version.' ;;
  esac
  printf '\n  %s[ERROR] %s%s\n\n' "$red" "$title" "$plain"
  printf '  Domain       %s\n' "$panel_domain"
  case $status in
    mismatch)
      printf '  DNS IP       %s%s%s\n' "$red" "${answers//,/, }" "$plain"
      printf '  Server IP    %s%s%s\n\n' "$cyan" "${targets//,/, }" "$plain"
      echo '  Update any A or AAAA records that point to another server.' ;;
    missing)
      echo
      if [[ $targets == *,* ]]; then echo '  Add one of these DNS records:'
      else echo '  Add this DNS record:'; fi
      IFS=, read -r -a addresses <<<"$targets"
      for ip in "${addresses[@]}"; do
        type=A
        if [[ $ip == *:* ]]; then type=AAAA; fi
        printf '    %s%-5s  %s  %s%s\n' "$cyan" "$type" "$panel_domain" "$ip" "$plain"
      done ;;
  esac
}

check_panel_dns() {
  local checker=$1 listen=$2 interactive=$3 report status targets answers answer
  while :; do
    step ... "Checking A and AAAA records for $panel_domain"
    report=$("$checker" check-panel-dns "$listen" "$panel_domain" --report 2>/dev/null) ||
      fail 'Cannot check DNS. Update Netaro and try again.'
    read -r status targets answers <<<"$report"
    if [[ $status == ok ]]; then
      dns_checked=$panel_domain
      step OK "DNS matches the panel listener"
      return
    fi
    show_dns_error "$status" "$targets" "$answers" >&2
    [[ $interactive == yes ]] || fail 'Panel DNS check failed. No certificate requested.'
    printf '\n    1  Check again\n    2  Enter another domain\n' >&2
    if [[ -n $targets ]]; then echo '    3  Use server IP instead' >&2; fi
    echo '    4  Skip local DNS check this time' >&2
    printf '    0  Cancel\n\n' >&2
    while :; do
      ask 'Action [1]'
      case $answer in
        ''|1) break ;;
        2) ask_panel_domain; break ;;
        3) if [[ -n $targets ]]; then panel_domain=''; return 0; fi ;;
        4)
          echo "  Let's Encrypt still validates the domain. Issuance may fail." >&2
          ask 'Continue without local DNS verification? [y/N]'
          case ${answer,,} in
            y|yes) dns_skipped=$panel_domain; return 0 ;;
            *) continue ;;
          esac ;;
        0) echo '  Cancelled.' >&2; exit 0 ;;
      esac
      echo '  Choose one of the listed actions.' >&2
    done
  done
}

# Feed PEM bytes through a pipe, never a command argument or temporary file.
panel_bundle() {
  cat -- "$1" && printf '\n' && cat -- "$2"
}

select_panel_certificate() {
  local checker=$1 dir chain key answer interactive=$2
  cert_chain='' cert_key=''
  if [[ -n ${NETARO_PANEL_CHAIN:-} || -n ${NETARO_PANEL_KEY:-} ]]; then
    cert_chain=${NETARO_PANEL_CHAIN:-} cert_key=${NETARO_PANEL_KEY:-}
    [[ $cert_chain == /* && $cert_key == /* && -f $cert_chain && -f $cert_key ]] ||
      fail 'Set NETARO_PANEL_CHAIN and NETARO_PANEL_KEY to absolute PEM file paths.'
    panel_bundle "$cert_chain" "$cert_key" | "$checker" check-panel-cert "$panel_domain" ||
      fail 'Cannot import the supplied panel certificate.'
    return
  fi
  for dir in "/etc/letsencrypt/live/$panel_domain" "/etc/letsencrypt/live/$panel_domain"-[0-9][0-9][0-9][0-9] \
             "/root/.acme.sh/${panel_domain}_ecc" "/root/.acme.sh/$panel_domain"; do
    if [[ $dir == /root/.acme.sh/* ]]; then
      chain=$dir/fullchain.cer key=$dir/$panel_domain.key
    else
      chain=$dir/fullchain.pem key=$dir/privkey.pem
    fi
    [[ -f $chain && -f $key ]] || continue
    step ... "Checking $chain"
    if panel_bundle "$chain" "$key" | "$checker" check-panel-cert "$panel_domain"; then
      cert_chain=$chain cert_key=$key
      break
    fi
  done
  if [[ -n $cert_chain ]]; then
    echo '  A valid certificate was found. The original files will stay in place.' >&2
    [[ $interactive == yes ]] || fail 'Set NETARO_PANEL_CHAIN and NETARO_PANEL_KEY to import this certificate, or use interactive setup.'
    ask 'Import an encrypted copy of the key and let Netaro renew it? [y/N]'
    case ${answer,,} in y|yes) return ;; *) echo '  Cancelled.' >&2; exit 0 ;; esac
  fi
  [[ $interactive == yes ]] || return 0
  while :; do
    ask "Certificate: 1 Request from Let's Encrypt, 2 Import PEM files [1]"
    case $answer in
      ''|1) return ;;
      2)
        ask 'Full chain PEM (absolute path)'
        chain=$answer
        ask 'Private key PEM (absolute path)'
        key=$answer
        if [[ $chain == /* && $key == /* && -f $chain && -f $key ]] &&
           panel_bundle "$chain" "$key" | "$checker" check-panel-cert "$panel_domain"; then
          cert_chain=$chain cert_key=$key
          return
        fi
        echo '  Cannot use this certificate and key. Check both PEM files.' >&2 ;;
      *) echo '  Choose 1 or 2.' >&2 ;;
    esac
  done
}

choose_https() {
  local listen=$1 checker=$2 answer previous=$panel_domain
  printf "\n%s  Panel HTTPS%s   Let's Encrypt  /  TCP 443\n" "$cyan" "$plain" >&2
  printf '%s\n' '    1  Server IP (automatic detection)' '    2  Domain name' >&2
  while :; do
    ask 'Panel address [1]'
    case $answer in
      ''|1) panel_domain=''; return ;;
      2) break ;;
      *) echo '  Choose 1 or 2.' >&2 ;;
    esac
  done
  echo '  Point DNS A/AAAA records to this server. Allow direct inbound TCP 443.' >&2
  ask_panel_domain
  if [[ -n $checker ]]; then
    check_panel_dns "$checker" "$listen" yes
    [[ -n $panel_domain ]] || return 0
  fi
  if [[ $previous == "$panel_domain" && $cert_status == valid ]]; then
    step OK "Keeping the current panel certificate"
  elif [[ -n $checker ]]; then
    select_panel_certificate "$checker" yes
  else
    echo '  DNS and existing certificates will be checked after downloading Netaro.' >&2
  fi
  ask "Accept Let's Encrypt terms (https://letsencrypt.org/repository/)? [y/N]"
  case ${answer,,} in y|yes) ;; *) echo '  Cancelled.' >&2; exit 0 ;; esac
}

panel_https() {
  local result target
  local -a command=(runuser -u netaro -- "$base/netaro" panel-https "$base/master")
  if [[ $# == 1 && -n $cert_chain ]]; then
    result=$(panel_bundle "$cert_chain" "$cert_key" | "${command[@]}" "$1" --import) || return 1
  elif [[ $# == 1 && $1 == "$dns_skipped" ]]; then
    result=$("${command[@]}" "$1" --skip-dns-once) || return 1
  else
    result=$("${command[@]}" "$@") || return 1
  fi
  read -r target cert_status <<<"$result"
  if [[ $target == ip ]]; then panel_domain=''
  elif valid_domain "$target"; then panel_domain=$target
  else fail 'Invalid panel HTTPS settings.'; fi
}

# Use the same direct HTTPS address for installation and later maintenance.
panel_address() {
  local listen=$1 port=${1##*:} host path
  valid_endpoint "$listen" master || fail 'Invalid panel listen address.'
  path=$(runuser -u netaro -- cat "$base/master/panel.path")
  [[ $path =~ ^[0-9a-f]{10}$ ]] || fail 'Invalid panel path.'
  if [[ -n $panel_domain ]]; then
    panel_url="https://$panel_domain/$path/login"
    return
  fi
  public_ip=$("$base/netaro" public-ip "$listen")
  host=${public_ip:-netaro.internal}
  if [[ $host == *:* ]]; then host="[$host]"; fi
  if (( 10#$port != 443 )); then host+=:$port; fi
  panel_url="https://$host/$path/login"
}

show_access() {
  local password=${1:-} label=${2:-Initial} rule='============================================================'
  printf '\n%s%s\n  NETARO  /  PANEL ACCESS\n%s%s\n' "$accent" "$rule" "$rule" "$reset"
  if [[ -n $panel_domain ]]; then
    if [[ $cert_status == valid ]]; then
      echo "Automatic HTTPS enabled for $panel_domain."
    else
      printf '%sCertificate request: %s. Check DNS and TCP 443.%s\n' "$attention" "$cert_status" "$reset"
      echo 'Wait for trusted HTTPS before signing in. Netaro retries automatically.'
    fi
  elif [[ -z $public_ip ]]; then
    echo "Map netaro.internal to the master's private IP on your computer."
    echo "Internal TLS certificate: $base/master/master.pem."
  elif [[ ! -s $base/master/public-ip.pem ]]; then
    printf '%sPublic HTTPS certificate pending. Netaro will retry automatically.%s\n' "$attention" "$reset"
    echo 'Wait for trusted HTTPS before signing in.'
  fi
  echo "Panel path: $base/master/panel.path"
  if [[ -t 1 ]]; then
    printf '\n  %sPANEL URL%s\n  %s %s %s\n' "$accent" "$reset" "$url_highlight" "$panel_url" "$reset"
    if [[ -n $password ]]; then
      printf '\n  %s%s ADMIN PASSWORD  /  SHOWN ONCE%s\n' "$attention" "${label^^}" "$reset"
      printf '  %s %s %s\n\n' "$highlight" "$password" "$reset"
      echo '  Save the password now. No username is required.'
    fi
  else
    printf '\nPanel URL: %s\n' "$panel_url"
    if [[ -n $password ]]; then printf '%s admin password (shown once): %s\n' "$label" "$password"; fi
  fi
  printf '%s%s%s\n' "$accent" "$rule" "$reset"
}

panel_action() (
  local action=$1 answer line listen='' public_ip panel_url password help
  local prefix="ExecStart=$base/netaro master $base/master "
  exec 9<"$base"
  flock -n 9 || fail 'Another Netaro maintenance command is running.'
  while IFS= read -r line; do
    if [[ $line == "$prefix"* ]]; then listen=${line#"$prefix"}; fi
  done <"$unit_dir/netaro.service"
  help=$("$base/netaro" --help)
  if [[ $help == *panel-https* ]]; then panel_https; fi
  if [[ $action == https ]]; then
    [[ $help == *check-panel-dns* ]] || fail 'Update Netaro before changing panel HTTPS.'
    [[ ${listen##*:} == 443 ]] || fail 'Automatic HTTPS requires the panel listener on TCP 443.'
    printf '  Current selection: %s\n' "${panel_domain:-Server IP}" >&2
    choose_https "$listen" "$base/netaro"
    if [[ -z $panel_domain && -z $("$base/netaro" public-ip "$listen") ]]; then
      fail 'No public IP detected. Choose a domain or keep the current settings.'
    fi
    ask "Use ${panel_domain:-the server IP} and restart the panel? [y/N]"
    case ${answer,,} in y|yes) ;; *) echo '  Cancelled.' >&2; exit 0 ;; esac
    panel_https "${panel_domain:-ip}"
    systemctl restart netaro.service
    systemctl is-active --quiet netaro.service
  fi
  panel_address "$listen"
  if [[ $action != reset ]]; then
    show_access
    exit 0
  fi

  [[ $help == *reset-admin-password* ]] || fail 'Update Netaro before resetting the password.'
  printf '  This signs out all panel sessions. Two-factor settings and passkeys stay unchanged.\n' >&2
  ask 'Type RESET to replace the admin password:'
  [[ $answer == RESET ]] || { echo '  Cancelled.' >&2; exit 0; }

  # The running master keeps sessions in memory. Restore its previous state on failure.
  case $(systemctl show -p ActiveState --value netaro.service) in
    active)
      trap 'systemctl start netaro.service || fail "Could not start netaro.service."' EXIT
      systemctl stop netaro.service ;;
    inactive|failed) ;;
    *) fail 'Cannot determine a stable panel service state.' ;;
  esac
  password=$(runuser -u netaro -- "$base/netaro" reset-admin-password "$base/master" --offline)
  [[ -n $password ]] || fail 'No new password returned.'
  show_access "$password" New
)

# Run maintenance through the installed CLI, which checks its own script paths.
maintenance_menu() {
  local answer path mode_bits version channel gateway='' role remove=3
  [[ -d $base && -f $base/promote && -f $base/netaro && -x $base/netaro ]] ||
    fail "Incomplete installation at $base. Check the existing files before continuing."
  for path in "${base%/*}" "$base" "$base/netaro"; do
    mode_bits=$(stat -c '%u:%a' "$path")
    [[ ! -L $path && $mode_bits =~ ^0:[0-7]?[0-7][0145][0145]$ ]] ||
      fail "Unsafe installation path: $path"
  done
  if [[ -d $base/gateway ]]; then
    gateway=$base/gateway
    role='Panel and local gateway'
  elif [[ -d $base/agent ]]; then
    gateway=$base
    role='Remote gateway'
  elif [[ -d $base/master ]]; then
    role='Panel only'
  else
    fail "No panel or gateway found in $base."
  fi
  if [[ -d $base/master ]]; then remove=6; fi
  version=$("$base/netaro" version)
  while :; do
    header "Maintenance  /  $version"
    printf '  %s  /  %s\n\n' "$role" "$base" >&2
    echo '    1  Update Netaro' >&2
    if [[ -n $gateway ]]; then echo '    2  Manage gateway engines' >&2
    else echo '    2  Add a local gateway' >&2; fi
    if [[ $remove == 6 ]]; then
      printf '%s\n' '    3  Show panel URL' '    4  Reset admin password' '    5  Panel HTTPS (IP or domain)' >&2
    fi
    printf '    %s%s  Uninstall Netaro%s\n    0  Exit\n' "$red" "$remove" "$plain" >&2
    ask 'Action [0]'
    case $answer in
      ''|0) exit 0 ;;
      1)
        channel=$("$base/netaro" update channel)
        ask "Update from $channel and restart services? [y/N]"
        case ${answer,,} in y|yes) exec "$base/netaro" update ;; esac
        ;;
      2)
        if [[ -z $gateway ]]; then
          configure_install local-agent 'Local gateway'
          return
        fi
        engine_menu "$gateway"
        if (( ${#wizard_args[@]} )); then return; fi
        ;;
      "$remove") exec "$base/netaro" uninstall ;;
      3) panel_action view; exit ;;
      4|5)
        if [[ $remove == 6 ]]; then
          if [[ $answer == 4 ]]; then panel_action reset >&2; else panel_action https; fi
          exit
        fi
        echo '  This gateway has no local panel.' >&2 ;;
      *) echo '  Choose one of the listed actions.' >&2 ;;
    esac
  done
}

engine_menu() {
  local gateway=$1 answer op group
  while :; do
    header 'Gateway engines'
    printf '%s\n' '    1  List installed engines' '    2  Check for updates' \
      '    3  Update engines' '    4  Roll back engines' \
      '    5  Add engines' '    0  Back' >&2
    ask 'Action [0]'
    case $answer in
      ''|0) return ;;
      1) op=list ;;
      2) op=check ;;
      3) op=update ;;
      4) op=rollback ;;
      5) configure_install engines 'Additional engines'; return ;;
      *) echo '  Choose a number from 0 to 5.' >&2; continue ;;
    esac
    if ! grep -qsE '^NETARO_(AWG|XRAY|PKI|EXIT)_IMAGE=' "$gateway/environment"; then
      echo '  WireGuard only. Choose 5 to add optional engines.' >&2
      continue
    fi
    if [[ $op == list || $op == check ]]; then
      "$base/netaro" engines "$op" || echo '  Engine command failed.' >&2
      continue
    fi
    printf '%s\n' '    1  All installed engines' '    2  AmneziaWG' \
      '    3  Xray' '    4  OpenVPN, IKEv2' '    5  SOCKS5, WARP' '    0  Back' >&2
    ask 'Engine group [0]'
    case $answer in
      ''|0) continue ;;
      1) group=all ;; 2) group=awg ;; 3) group=xray ;; 4) group=pki ;; 5) group=egress ;;
      *) echo '  Invalid engine group.' >&2; continue ;;
    esac
    ask "Run $op for $group? The gateway may restart. [y/N]"
    case ${answer,,} in y|yes) exec "$base/netaro" engines "$op" "$group" ;; esac
  done
}

wizard() {
  local answer
  wizard_args=()
  if [[ -e $base || -L $base ]]; then
    maintenance_menu
    return
  fi
  header "Setup  /  linux/$arch"
  printf '%s\n' '  What would you like to install?' \
    '    1  Panel and local gateway (default)' '    2  Panel only' \
    '    3  Gateway for a remote panel' >&2
  while :; do
    ask 'Installation [1]'
    case $answer in
      ''|1) configure_install standalone 'Panel and local gateway'; return ;;
      2) configure_install master 'Panel only'; return ;;
      3) configure_install agent 'Remote gateway'; return ;;
      *) echo '  Choose a number from 1 to 3.' >&2 ;;
    esac
  done
}

configure_install() {
  local role=$1 label=$2 answer address='' selection='' default='[::]:443'
  case $role in
    agent) default='' ;;
    local-agent) default=127.0.0.1:443 ;;
  esac
  if [[ $role != engines ]]; then
    while :; do
      case $role in
        agent) ask 'Panel address (HOST:PORT)' ;;
        local-agent) ask "Local panel [$default]" ;;
        *) ask "HTTPS port or HOST:PORT (default $default)" ;;
      esac
      address=${answer:-$default}
      if [[ $address =~ ^[0-9]{1,5}$ && -n $default ]]; then address=${default%:*}:$address; fi
      if valid_endpoint "$address" "$role"; then break; fi
      echo '  Check the host and port. Panels require port 443 or 1024-65535.' >&2
    done
  fi
  if [[ ( $role == standalone || $role == master ) && ${address##*:} == 443 ]]; then
    local checker=''
    if [[ $bundle == local ]]; then checker=${NETARO_BINARY:-$root/build/release-bin/netaro-linux-$arch}; fi
    choose_https "$address" "$checker"
    if [[ -n $panel_domain ]]; then wizard_args+=(--panel-domain "$panel_domain"); fi
  fi
  if [[ $role == agent ]]; then
    while :; do
      ask 'Invitation file path'
      if [[ -f $answer && -r $answer ]]; then invitation=$answer; break; fi
      echo '  Enter the path to a readable invitation file.' >&2
    done
  fi
  if [[ $role != master ]]; then
    choose_engines
    wizard_args+=(--engines "$selection")
  fi
  wizard_args+=("$role")
  printf '\n%s  Review%s\n  Install    %s\n' "$cyan" "$plain" "$label" >&2
  if [[ -n $address ]]; then
    wizard_args+=("$address")
    printf '  Address    %s\n' "$address" >&2
  fi
  if [[ $role == standalone || $role == master ]]; then
    if [[ ${address##*:} == 443 ]]; then
      printf '  HTTPS      %s\n' "${panel_domain:-Server IP (internal TLS if no public IP)}" >&2
    else
      echo '  HTTPS      Internal certificate (automatic issuance requires port 443)' >&2
    fi
  fi
  case $selection in
    all) echo '  Engines    WireGuard + all optional engines' >&2 ;;
    wireguard) echo '  Engines    WireGuard only' >&2 ;;
    ?*) printf '  Engines    WireGuard + %s\n' "$selection" >&2 ;;
  esac
  if [[ $bundle == download ]]; then echo '  Release    Latest stable from GitHub' >&2; fi
  ask 'Install now? [y/N]'
  case ${answer,,} in y|yes) ;; *) echo '  Cancelled.' >&2; exit 0 ;; esac
}

endpoint_pattern='^([a-zA-Z0-9._-]+|\[[0-9a-fA-F:]+\]):([0-9]{1,5})$'
valid_endpoint() {
  [[ $1 =~ $endpoint_pattern ]] || return 1
  local h=${BASH_REMATCH[1]} p=$((10#${BASH_REMATCH[2]}))
  (( p >= 1 && p <= 65535 )) || return 1
  case $2 in
    standalone|master) (( p == 443 || p >= 1024 )) ;;
    local-agent) [[ $h == 127.0.0.1 || $h == '[::1]' ]] ;;
  esac
}

usage() {
  printf '%s\n' 'Run ./install.sh without arguments for interactive setup or maintenance.' \
    'Usage: install.sh [standalone [LISTEN_IP:PORT]]' \
    '       install.sh master [LISTEN_IP:PORT]' \
    '       install.sh agent MASTER_HOST:PORT < invitation' \
    '       install.sh local-agent [LOOPBACK_IP:PORT]' \
    '       install.sh engines [all|awg,xray,pki,egress]' \
    'To import an existing certificate set NETARO_PANEL_CHAIN and NETARO_PANEL_KEY to absolute PEM paths.' \
    'Use --panel-domain NAME before --engines for automatic domain HTTPS on port 443.' \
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
    step ... "Installing build dependencies"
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
  step ... "Building Netaro $version for linux/$arch"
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
  local -a options=("$@")
  if [[ ${1:-} == --panel-domain ]]; then
    valid_domain "${2:-}" || fail 'Invalid panel domain.'
    shift 2
  fi
  mode=${1:-}
  if [[ $mode == --engines ]]; then selection=${2:-}; mode=${3:-}; fi
  case $mode in ''|standalone|master|agent|local-agent|engines) ;; *) usage >&2; exit 1 ;; esac
  [[ $mode != agent || -n ${BASH_SOURCE[0]:-} || -n $invitation ]] || fail 'Run agent from an extracted release with an invitation on stdin.'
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
    step ... "Downloading Netaro ${tag:-latest} for linux/$arch"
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
  if [[ ${options[0]:-} == --panel-domain && -n $panel_domain ]]; then
    # The standalone bootstrap has no binary until the release is extracted.
    bash install.sh "${options[@]}" </dev/tty
  else
    bash install.sh "${options[@]}"
  fi
)

base=/opt/netaro
unit_dir=/etc/systemd/system
bundle=local
panel_domain=''
dns_checked=''
dns_skipped=''
cert_chain='' cert_key=''
cert_status=pending
invitation=''
if [[ -z ${BASH_SOURCE[0]:-} ]]; then
  # Drain the script before reading answers from the controlling terminal.
  cat >/dev/null
  case ${1:-} in -h|--help) usage; exit 0 ;; esac
  bundle=download
  if [[ $# == 0 && -z ${NETARO_ENGINES:-} && -t 1 && -t 2 ]] && ( : </dev/tty ) 2>/dev/null; then
    [[ $(uname -s) == Linux && $(id -u) == 0 ]] || fail 'Run as root on Linux.'
    detect_arch
    wizard </dev/tty
    set -- "${wizard_args[@]}"
  fi
  if [[ -n $invitation ]]; then download_release "$@" <"$invitation"
  else download_release "$@" </dev/null; fi
  exit
elif [[ ${1:-} == --source ]]; then
  download_release "$@"
  exit
elif [[ $# == 0 && -z ${NETARO_ENGINES:-} && -t 0 && -t 2 ]]; then
  [[ $(uname -s) == Linux && $(id -u) == 0 ]] || fail 'Run as root on Linux.'
  detect_arch
  root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
  if [[ -z ${NETARO_BINARY:-} && ! -e $root/build/release-bin/netaro-linux-$arch ]]; then bundle=download; fi
  wizard
  set -- "${wizard_args[@]}"
  if [[ -n $invitation ]]; then exec <"$invitation"; fi
  if [[ $bundle == download ]]; then download_release "$@"; exit; fi
fi

selection=${NETARO_ENGINES:-}
if [[ ${1:-} == --panel-domain ]]; then
  valid_domain "${2:-}" || fail 'Invalid panel domain.'
  panel_domain=$2
  shift 2
fi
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
[[ $endpoint =~ $endpoint_pattern ]] || fail 'Expected HOST:PORT or [IPv6]:PORT.'
host=${BASH_REMATCH[1]}
port=${BASH_REMATCH[2]}
(( 10#$port >= 1 && 10#$port <= 65535 )) || fail 'Invalid port.'
if [[ -n $panel_domain ]]; then
  [[ ( $mode == master || $mode == standalone ) && $port == 443 ]] || fail 'Domain HTTPS requires a panel on port 443.'
fi
[[ $(uname -s) == Linux && $(id -u) == 0 ]] || fail 'Run as root on Linux.'
detect_arch
cli=/usr/local/bin/netaro
if [[ -e $cli || -L $cli ]]; then
  [[ -L $cli && $(readlink "$cli") == "$base/netaro" ]] || fail "Existing command: $cli"
fi
command -v systemctl >/dev/null && [[ -d /run/systemd/system ]] || fail 'A running systemd is required.'
header "Install  /  $mode  /  linux/$arch"
engines=
if [[ $mode != master ]]; then
  if [[ -z $selection && -t 0 && -t 2 && $mode != agent ]]; then
    choose_engines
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
  if [[ -z $engines ]]; then
    printf '%s[OK] WireGuard is included. No changes needed.%s\n' "$success" "$reset"
    exit 0
  fi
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
version=$("$binary" version)
if [[ -n $panel_domain && $dns_checked != "$panel_domain" && $dns_skipped != "$panel_domain" ]]; then
  interactive=no
  if [[ -t 0 && -t 2 ]]; then interactive=yes; fi
  check_panel_dns "$binary" "$endpoint" "$interactive"
  if [[ -n $panel_domain ]]; then select_panel_certificate "$binary" "$interactive"; fi
fi
if [[ $mode == engines ]]; then total=2; else total=4; fi
step "1/$total" "Checking Netaro $version and selected packages"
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
    step ... "Installing gateway dependencies: ${packages[*]}"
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
  step ... "Preparing gateway engines: $engines"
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
  step 2/2 "Applying engines and restarting $agent_unit"
  configure_engines
  ensure_awg
  if ! systemctl restart "$agent_unit" || ! systemctl is-active --quiet "$agent_unit"; then
    fail 'Gateway restart failed. Restoring previous settings.'
  fi
  trap - EXIT
  rm -f -- "$backup/environment" "$backup/engine-images"
  rmdir "$backup"
  printf '\n%s[OK] Gateway engines installed: %s%s\n' "$success" "$engines" "$reset"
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

step 2/4 "Installing Netaro $version in $install_root"
install_payload "$install_root"
if [[ $install_root == "$base" ]]; then
  mkdir -m 0755 "$base/scripts"
  for script in "${maintenance[@]}"; do
    install -m 0755 "$root/scripts/$script" "$base/scripts/$script"
  done
fi
if (( install_master_role )); then
  install_master
  if [[ -n $panel_domain ]]; then panel_https "$panel_domain"; fi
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

step 3/4 "Starting services"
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
  if (( ! install_master_role )); then step 4/4 "Starting gateway"; fi
  start_service "$agent_unit"
fi
systemctl enable "${services[@]}"
if [[ ! -L $cli ]]; then
  mkdir -p "$(dirname "$cli")"
  ln -s "$base/netaro" "$cli"
fi
trap - EXIT INT TERM

if (( install_master_role )); then
  step 4/4 "Checking panel HTTPS"
  panel_address "$endpoint"
  if [[ -n $panel_domain && $cert_status == valid ]]; then
    step OK "Using existing HTTPS certificate for $panel_domain"
  elif [[ -n $panel_domain ]]; then
    step ... "Requesting HTTPS certificate for $panel_domain"
    for (( attempt=0; attempt<15; attempt++ )); do
      sleep 2
      panel_https || break
      [[ $cert_status == pending || $cert_status == running ]] || break
    done
  elif [[ -n $public_ip ]]; then
    for (( attempt=0; attempt<30; attempt++ )); do
      [[ ! -s $base/master/public-ip.pem ]] || break
      sleep 1
    done
  fi
fi

printf '\n%s[OK] Netaro %s installed at %s.%s\n' "$success" "$mode" "$install_root" "$reset"
if [[ $mode == standalone || $mode == local-agent ]]; then
  echo "     Services: netaro.service and netaro-agent.service"
fi
if (( install_master_role )); then
  show_access "$admin_password"
fi
