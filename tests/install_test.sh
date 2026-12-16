#!/usr/bin/env bash

set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
installer="$root/install.sh"
for script in "$installer" "$root/installer/"*.sh; do
  bash -n "$script"
done

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export FIXTURE_CALLS="$tmp/calls" FIXTURE_LOCK="$tmp/install.lock"
mkdir -p "$tmp/bin" "$tmp/checkout/installer"
for tool in jq flock; do
  printf '#!/bin/sh\nexit 0\n' >"$tmp/bin/$tool"
done
printf '#!/bin/sh\necho Linux\n' >"$tmp/bin/uname"
printf '#!/bin/sh\necho 0\n' >"$tmp/bin/id"
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH"

fixture_file_url() {
  local LC_ALL=C path=$1 escaped="" byte i
  for ((i = 0; i < ${#path}; i++)); do
    byte=${path:i:1}
    case "$byte" in
      [a-zA-Z0-9/._~-]) ;;
      *) printf -v byte '%%%02X' "'$byte" ;;
    esac
    escaped+="$byte"
  done
  printf 'file://%s' "$escaped"
}

install_fixture() {
  local dir="$1" label="$2"
  mkdir -p "$dir/installer" "$dir/build"
  sed -e 's|^  local lock=/run/netaro-install\.lock$|  local lock="${FIXTURE_LOCK:?}"|' \
      -e 's|/etc/ssl/certs/ca-certificates.crt|"${FIXTURE_CA:?}"|g' "$installer" >"$dir/install.sh"
  printf 'module github.com/wireguild/netaro\n' >"$dir/go.mod"
  touch "$dir/build/compose.yml" "$dir/netaro.conf.example"
  printf 'printf "%%s %%s\\n" %q "$1" >>"$FIXTURE_CALLS"\nexit "${FIXTURE_EXIT:-0}"\n' "$label" >"$dir/installer/cluster.sh"
  printf 'printf "kernel\\n" >>"$FIXTURE_CALLS"\n' >"$dir/installer/kernel.sh"
}

checkout="$tmp/checkout"
install_fixture "$checkout" checkout
export FIXTURE_CA="$tmp/ca-bundle"
cat >"$tmp/bin/apt-get" <<'APT'
#!/bin/sh
echo "$*" >>"$FIXTURE_CA.calls"
exit "${FIXTURE_APT_EXIT:-0}"
APT
cat >"$tmp/bin/update-ca-certificates" <<'CA'
#!/bin/sh
echo "fixture roots" >"$FIXTURE_CA"
CA
chmod +x "$tmp/bin/apt-get" "$tmp/bin/update-ca-certificates"
(
  run_ca_fixture() { FIXTURE_CALLS="$tmp/ca-actions" bash "$checkout/install.sh" "$@"; }
  run_ca_fixture --info
  test ! -f "$FIXTURE_CA.calls"
  if FIXTURE_APT_EXIT=1 run_ca_fixture 2>/dev/null; then
    echo 'Continued installation without a CA bundle' >&2
    exit 1
  fi
  run_ca_fixture
  test -s "$FIXTURE_CA"
  grep -q 'install .*ca-certificates' "$FIXTURE_CA.calls"
  cp "$FIXTURE_CA.calls" "$tmp/before"
  run_ca_fixture
  cmp "$tmp/before" "$FIXTURE_CA.calls"
)
for invalid in --reconfigure --rebuild-cluster --role; do
  if bash "$checkout/install.sh" "$invalid" 2>/dev/null; then
    printf 'Accepted unsupported option %s\n' "$invalid" >&2
    exit 1
  fi
done
if bash "$checkout/install.sh" --role master 2>/dev/null || NETARO_ROLE=slave bash "$checkout/install.sh" 2>/dev/null; then
  echo 'Accepted an obsolete installation role' >&2
  exit 1
fi

bash "$checkout/install.sh"
for action in --share --join --promote --demote --info --restart --uninstall; do
  bash "$checkout/install.sh" "$action"
done
bash "$checkout/install.sh" --install-kernel
cat >"$tmp/expected" <<'CALLS'
checkout router
checkout --share
checkout --join
checkout --promote
checkout --demote
checkout --info
checkout --restart
checkout --uninstall
kernel
CALLS
cmp "$FIXTURE_CALLS" "$tmp/expected"

(
  cd "$checkout"
  # Exercise the actual handoff from the bootstrap to the gateway installer.
  sed -n '/^save_update_source() ($/,/^)/p' "$root/installer/cluster.sh" >installer/cluster.sh
  echo 'save_update_source' >>installer/cluster.sh
  mkdir -p data/cluster
  touch data/cluster/cluster.sqlite
  cp "$root/netaro.conf.example" netaro.conf
  bash install.sh
  cmp "$root/netaro.conf.example" netaro.conf
  NETARO_STAGED_UPDATE=1 AWGR_REPO=wireguild/netaro bash install.sh --update
  grep -Fxq 'AWGR_REPO=wireguild/netaro' netaro.conf
  grep -Fxq 'AWGR_BRANCH=master' netaro.conf
  cp netaro.conf "$tmp/expected-source"
  AWGR_REPO=other/fork AWGR_BRANCH=dev bash install.sh
  cmp "$tmp/expected-source" netaro.conf
  cp "$root/netaro.conf.example" netaro.conf
  AWGR_REPO=other/fork AWGR_BRANCH=feature/test bash install.sh
  grep -Fxq 'AWGR_REPO=other/fork' netaro.conf
  grep -Fxq 'AWGR_BRANCH=feature/test' netaro.conf
  rm netaro.conf
  install_fixture "$checkout" checkout
)

candidate="$tmp/release/netaro"
install_fixture "$candidate" release
# Module contents can exceed a pipe buffer after the first matching line.
awk 'BEGIN { for (i = 0; i < 8192; i++) print "// Pad a valid release manifest past the pipe buffer." }' >>"$candidate/go.mod"
chmod 0755 "$candidate/installer"
printf 'v1.2.3' >"$candidate/build/VERSION"
tar -czf "$tmp/release.tgz" -C "$tmp/release" netaro
AWGR_SRC_URL="$(fixture_file_url "$tmp/release.tgz")"
export AWGR_SRC_URL
export AWGR_DIR="$tmp/downloaded"
if AWGR_CHANNEL=stable bash -s <"$checkout/install.sh" 2>/dev/null; then
  echo 'Stable accepted an archive without prebuilt binaries' >&2
  exit 1
fi
bash -s <"$checkout/install.sh"
grep -Fxq 'release router' "$FIXTURE_CALLS"
test -f "$AWGR_DIR/build/compose.yml"
test "$(cat "$AWGR_DIR/build/VERSION")" = v1.2.3

# Exercise the Git archive header used for branch installs without a checkout.
(
  git init -q "$tmp/branch"
  cp -R "$candidate/." "$tmp/branch/"
  cd "$tmp/branch"
  git add . ':!build/VERSION'
  git -c user.email=fixture@example.org -c user.name=fixture -c commit.gpgsign=false commit -qm fixture
  git archive --prefix=netaro/ --format=tar.gz -o "$tmp/branch.tgz" HEAD
  AWGR_SRC_URL="$(fixture_file_url "$tmp/branch.tgz")" AWGR_DIR="$tmp/from-branch" bash -s <"$checkout/install.sh"
  test "$(cat "$tmp/from-branch/build/VERSION")" = "$(git rev-parse HEAD)"
)

mkdir -p "$checkout/data/cluster"
touch "$checkout/data/cluster/cluster.sqlite"
printf 'current configuration\n' >"$checkout/data/preserve"
chmod 0700 "$checkout/installer"
rc=0
FIXTURE_EXIT=19 bash "$checkout/install.sh" --update || rc=$?
test "$rc" = 19
grep -Fq 'checkout' "$checkout/installer/cluster.sh"
grep -Fxq 'current configuration' "$checkout/data/preserve"
if [ -z "$(find "$checkout/installer" -prune -perm 0700 -print)" ]; then
  echo 'A failed update changed the mode of the existing installer directory' >&2
  exit 1
fi
bash "$checkout/install.sh" --update
grep -Fxq 'release --update' "$FIXTURE_CALLS"
grep -Fq 'release' "$checkout/installer/cluster.sh"
if [ -z "$(find "$checkout/installer" -prune -perm 0700 -print)" ]; then
  echo 'An update changed the mode of the existing installer directory' >&2
  exit 1
fi

(
  # shellcheck source=install.sh
  source <(sed -n '/^run_release_update() ($/,/^)$/p' "$installer")
  previous="$tmp/interrupted"
  release="$tmp/interrupted-release"
  mkdir "$previous" "$release"
  mkdir -p "$previous/data/.netaro-release"
  printf 'previous build source\n' >"$previous/data/.netaro-release/source.txt"
  printf 'previous\n' >"$previous/config.txt"
  printf 'candidate\n' >"$release/config.txt"
  touch "$release/new.txt"
  mkdir -p "$release/new-dir/nested"
  touch "$release/new-dir/nested/child.txt"
  cat >"$release/install.sh" <<'STAGED'
kill -TERM "$PPID"
exit 19
STAGED
  fetch_code() { cp -a -- "$release/." "$1/"; }
  rc=0
  run_release_update "$previous" || rc=$?
  test "$rc" = 143
  grep -Fxq previous "$previous/config.txt"
  grep -Fxq 'previous build source' "$previous/data/.netaro-release/source.txt"
  test ! -e "$previous/new.txt"
  test ! -e "$previous/new-dir"
)

(
  # shellcheck source=install.sh
  source <(sed -n '/^run_release_update() ($/,/^)$/p' "$installer")
  previous="$tmp/installed build"
  release="$tmp/candidate build"
  mkdir -p "$previous/cmd/fixture" "$previous/data" "$release/cmd/fixture" "$release/build"
  touch "$previous/cmd/fixture/old.go" "$previous/data/preserve" "$release/cmd/fixture/new.go" "$release/build/Dockerfile" "$release/build/awg.Dockerfile"
  awk '/^cluster_compose\(\)/ { capture=1 } capture { print } capture && (/^}$/ || /^cluster_compose.*}$/) { exit }' \
    "$root/installer/cluster.sh" >"$release/install.sh"
  cat >>"$release/install.sh" <<'STAGED'
set -euo pipefail
docker() {
  test "${*:1:5}" = "compose -f build/compose.yml --project-directory ."
  local context=${NETARO_BUILD_CONTEXT:-.}
  if [[ "${*: -2}" == "build vpn" ]]; then
    test -f "$context/cmd/fixture/new.go"
    test -f "$context/build/Dockerfile"
    test -f "$context/build/awg.Dockerfile"
    if [[ -e "$context/cmd/fixture/old.go" ]]; then
      echo 'The release build still sees the replaced source file' >&2
      return 1
    fi
  else
    test "$context" = .
    test -f data/preserve
  fi
}
cluster_compose build vpn
cluster_compose up -d --no-build vpn
STAGED
  fetch_code() { cp -a -- "$release/." "$1/"; }
  run_release_update "$previous"
  test -f "$previous/data/preserve"
  test -f "$previous/cmd/fixture/old.go"
  ( cd "$previous" && bash ./install.sh )
)

rm -- "$candidate/installer/kernel.sh"
tar -czf "$tmp/incomplete.tgz" -C "$tmp/release" netaro
if AWGR_SRC_URL="$(fixture_file_url "$tmp/incomplete.tgz")" bash "$checkout/install.sh" --update; then
  echo 'Accepted an incomplete cluster release' >&2
  exit 1
fi

# An AWG image can have the same name as a container.
# shellcheck source=installer/cluster.sh
source <(sed -n '/^vpn_container_label() {$/,/^}$/p' "$root/installer/cluster.sh")
docker() {
  [[ $1 == container && $2 == inspect && $5 == amnezia-awg2 ]] || return 1
  case "$vpn_fixture" in
    absent) return 1 ;;
    external) printf '\n' ;;
    managed) printf 'true\n' ;;
  esac
}
vpn_fixture=absent
if vpn_container_label; then
  echo 'Treated an absent AWG container as present' >&2
  exit 1
fi
vpn_fixture=external
vpn_container_label
if [[ $(vpn_container_label) == true ]]; then
  echo 'Claimed an external AWG container' >&2
  exit 1
fi
vpn_fixture=managed
[[ $(vpn_container_label) == true ]]

check_uninstall() {
  local ownership=$1 cleanup_status=$2 stop_status=$3 want_status=$4 want_calls=$5 actual_status=0
  local calls="$tmp/uninstall-calls"
  : >"$calls"
  bash -s -- "$root/installer/cluster.sh" "$calls" "$ownership" "$cleanup_status" "$stop_status" <<'UNINSTALL' || actual_status=$?
set -euo pipefail
installer=$1 calls=$2 ownership=$3 injected_cleanup_status=$4 injected_stop_status=$5
services=(vpn)
local_vpn=yes
vpn_owner=
require_managed=
if [[ $ownership == managed ]]; then vpn_owner="awg $PWD"; require_managed=yes; fi
cluster_compose() {
  printf '%s\n' "$*" >>"$calls"
  case "$*" in
    'run '*) return "$injected_cleanup_status" ;;
    'stop awg') return "$injected_stop_status" ;;
  esac
}
remove_cluster_gate() { printf 'remove boot guard\n' >>"$calls"; }
source <(sed -n '/^      --uninstall)$/,/^        ;;$/p' "$installer" | sed '1d;$d')
UNINSTALL
  if [ "$actual_status" != "$want_status" ]; then
    printf 'Uninstall status for %s with cleanup %d and stop %d: got %d, want %d\n' \
      "$ownership" "$cleanup_status" "$stop_status" "$actual_status" "$want_status" >&2
    exit 1
  fi
  {
    local cleanup='run --rm --no-deps -T vpn netaro cluster cleanup-node --data /data/cluster --node-db /data/node.sqlite'
    if [[ $ownership == managed ]]; then cleanup+=' --require-managed'; fi
    printf '%s\n' 'stop vpn' "$cleanup"
    if [ -n "$want_calls" ]; then printf '%s\n' "$want_calls"; fi
  } >"$tmp/expected-uninstall"
  diff -u "$tmp/expected-uninstall" "$calls"
}
check_uninstall managed 42 0 42 'stop awg'
check_uninstall managed 42 17 42 'stop awg'
check_uninstall managed 0 17 17 'stop awg'
check_uninstall managed 0 0 0 $'stop awg\nrm -f awg\nremove boot guard\nrm -f vpn'
check_uninstall external 42 0 42 ''
check_uninstall external 0 0 0 $'remove boot guard\nrm -f vpn'

(
  # Feed simulated terminal answers to just the installer prompts.
  # shellcheck source=installer/cluster.sh
  source <(sed -n '/^prompt() {$/,/^}$/p; /^suggest_master_ip() {$/,/^prepare_master_tls() ($/{ /^prepare_master_tls() ($/!p; }' "$root/installer/cluster.sh" |
    sed 's|</dev/tty|<\&3|g; s|>/dev/tty|>/dev/null|g')
  fail() { printf '%s\n' "$*" >&2; exit 1; }
  unset NETARO_ACME_DOMAIN NETARO_ACME_CHALLENGE NETARO_ACME_EMAIL NETARO_PUBLIC_URL NETARO_LISTEN
  ip() {
    printf '%s\n' '1: eth0 inet 10.1.1.1/24 scope global' '1: eth0 inet6 2606:4700::1/64 scope global temporary' '1: eth0 inet6 2606:4700::2/64 scope global'
  }
  if command -v python3 >/dev/null; then
    choose_master_tls 3<<<$'2\n\n\nadmin@example.com'
    test "$NETARO_ACME_DOMAIN" = '2606:4700::2'
    test "$NETARO_ACME_CHALLENGE" = http
    test "$NETARO_ACME_EMAIL" = admin@example.com
    configure_public_url '' yes 3<<<''
    test "$NETARO_PUBLIC_URL" = 'https://[2606:4700::2]:8443'
  fi
  unset NETARO_ACME_DOMAIN NETARO_ACME_CHALLENGE NETARO_ACME_EMAIL NETARO_PUBLIC_URL
  choose_master_tls 3<<<$'2\n8.8.8.8\n2\nadmin@example.com'
  test "$NETARO_ACME_DOMAIN" = 8.8.8.8
  test "$NETARO_ACME_CHALLENGE" = tls-alpn-01
  unset NETARO_ACME_DOMAIN NETARO_ACME_CHALLENGE NETARO_ACME_EMAIL NETARO_PUBLIC_URL
  choose_master_tls 3<<<$'1\nmaster.example.com\nadmin@example.com'
  test "$NETARO_ACME_DOMAIN" = master.example.com
  configure_public_url '' yes 3<<<'https://master.example.com'
  test "$NETARO_PUBLIC_URL" = https://master.example.com
  unset NETARO_ACME_DOMAIN NETARO_ACME_EMAIL NETARO_PUBLIC_URL
  choose_master_tls 3<<<'3'
  openssl() { printf 'X509v3 Subject Alternative Name:\n    %s\n' "$names"; }
  for names in DNS:master DNS:localhost 'DNS:*.example.com' 'DNS:a.example.com, DNS:b.example.com'; do
    configure_public_url fixture.pem no
    test -z "${NETARO_PUBLIC_URL:-}"
  done
  names='IP Address:192.0.2.56'
  NETARO_LISTEN=127.0.0.1:9443
  configure_public_url fixture.pem no
  test "$NETARO_PUBLIC_URL" = https://192.0.2.56:9443
  unset NETARO_PUBLIC_URL
  names='DNS:example.com, DNS:*.example.com, IP Address:192.0.2.56'
  configure_public_url fixture.pem yes 3<<<'https://panel.example.com'
  test "$NETARO_PUBLIC_URL" = https://panel.example.com

  mkdir "$tmp/panel-install"
  cd "$tmp/panel-install"
  cp "$root/netaro.conf.example" .
  unset NETARO_PUBLIC_URL
  NETARO_ACME_DOMAIN=panel.example.com configure_panel_https
  test "$NETARO_PUBLIC_URL" = https://panel.example.com
  unset NETARO_PUBLIC_URL
  NETARO_ACME_DOMAIN=2606:4700::2 configure_panel_https
  test "$NETARO_PUBLIC_URL" = 'https://[2606:4700::2]'
  NETARO_PUBLIC_URL=https://proxy.example.com:8443
  NETARO_ACME_DOMAIN=panel.example.com configure_panel_https
  test "$NETARO_PUBLIC_URL" = https://proxy.example.com:8443
)

(
  export FIXTURE_INSTALL="$tmp/master install" FIXTURE_COMPOSE_CALLS="$tmp/master-compose"
  mkdir -p "$FIXTURE_INSTALL/installer" "$FIXTURE_INSTALL/data/master-tls"
  printf 'ID=debian\nVERSION_ID=12\n' >"$FIXTURE_INSTALL/os-release"
  sed 's|^\. /etc/os-release$|. "$FIXTURE_INSTALL/os-release"|' \
    "$root/installer/cluster.sh" >"$FIXTURE_INSTALL/installer/cluster.sh"
  uname() { if [[ $1 == -m ]]; then echo x86_64; else echo Linux; fi; }
  docker() {
    if [[ $1 == compose && $2 == version ]]; then return 0; fi
    [[ $1 == compose && $2 == -f ]] || return 1
    shift 9
    printf '%s\n' "$*" >>"$FIXTURE_COMPOSE_CALLS"
    if [[ $1 == run && "$*" == *"master cluster master "* && "$*" == *" --check-tls "* ]]; then
      local directory="$FIXTURE_INSTALL/data/master-tls" argument
      for argument in "$@"; do
        if [[ $argument == *:/tls-candidate:ro ]]; then directory=${argument%:/tls-candidate:ro}; fi
      done
      cmp -s "$directory/cert.pem" "$directory/key.pem"
    elif [[ $* == "run --rm --no-deps -T master cluster panel-path" ]]; then
      printf '/fixture-master-panel/\n'
    fi
  }
  export -f uname docker
  export NETARO_TLS_DIR="$FIXTURE_INSTALL/data/master-tls"
  export NETARO_TLS_CERT_FILE="$FIXTURE_INSTALL/candidate.crt" NETARO_TLS_KEY_FILE="$FIXTURE_INSTALL/candidate.key"
  export NETARO_ACME_DOMAIN="" NETARO_PASSWORD_FILE=/dev/null
  unset NETARO_PUBLIC_URL
  printf 'previous certificate\n' >"$NETARO_TLS_DIR/cert.pem"
  printf 'new certificate\n' >"$NETARO_TLS_CERT_FILE"
  printf 'unrelated key\n' >"$NETARO_TLS_KEY_FILE"
  if bash "$FIXTURE_INSTALL/installer/cluster.sh" master; then
    echo 'Accepted an incompatible master TLS pair' >&2
    exit 1
  fi
  grep -Fxq 'previous certificate' "$NETARO_TLS_DIR/cert.pem"
  test ! -e "$NETARO_TLS_DIR/key.pem"
  if grep -Eq 'cluster (init-master|master-status)|^up ' "$FIXTURE_COMPOSE_CALLS"; then
    echo 'Changed cluster state or started the master after TLS validation failed' >&2
    exit 1
  fi
  if [[ -n $(find "$NETARO_TLS_DIR" -mindepth 1 -maxdepth 1 -type d -print) ]]; then
    echo 'Left staged TLS files behind' >&2
    exit 1
  fi
  cp "$NETARO_TLS_CERT_FILE" "$NETARO_TLS_KEY_FILE"
  bash "$FIXTURE_INSTALL/installer/cluster.sh" master >"$tmp/master-install-result"
  grep -Fxq 'Panel path: /fixture-master-panel/' "$tmp/master-install-result"
  cmp "$NETARO_TLS_DIR/cert.pem" "$NETARO_TLS_CERT_FILE"
  cmp "$NETARO_TLS_DIR/key.pem" "$NETARO_TLS_KEY_FILE"
  grep -Fxq 'up -d --no-build master' "$FIXTURE_COMPOSE_CALLS"
  : >"$FIXTURE_COMPOSE_CALLS"
  bash "$FIXTURE_INSTALL/installer/cluster.sh" master
  grep -Fxq 'run --rm --no-deps -T master cluster master --check-tls --tls-cert /tls/cert.pem --tls-key /tls/key.pem' "$FIXTURE_COMPOSE_CALLS"
  export NETARO_ACME_DOMAIN=1.1.1.1 NETARO_LISTEN=443
  if NETARO_ACME_DNS_TOKEN_FILE=/unused bash "$FIXTURE_INSTALL/installer/cluster.sh" master; then
    echo 'Accepted DNS challenge for an IP certificate' >&2
    exit 1
  fi
  bash "$FIXTURE_INSTALL/installer/cluster.sh" master
  grep -Fxq 'run --rm --no-deps -T master cluster master --check-public-url' "$FIXTURE_COMPOSE_CALLS"
  unset NETARO_ACME_DOMAIN NETARO_LISTEN
  source "$FIXTURE_INSTALL/data/cluster-options"
  test "$NETARO_PUBLIC_URL" = https://1.1.1.1
  test "$NETARO_ACME_DOMAIN" = 1.1.1.1
  NETARO_ACME_CHALLENGE=tls-alpn-01 bash "$FIXTURE_INSTALL/installer/cluster.sh" master
  unset NETARO_ACME_CHALLENGE NETARO_ACME_BIND NETARO_LISTEN
  source "$FIXTURE_INSTALL/data/cluster-options"
  test "$NETARO_ACME_CHALLENGE" = tls-alpn-01
  test "$NETARO_LISTEN" = 443
  test -z "${NETARO_ACME_BIND:-}"
)

(
  export FIXTURE_INSTALL="$tmp/demote install" FIXTURE_COMPOSE_CALLS="$tmp/demote-compose"
  mkdir -p "$FIXTURE_INSTALL/installer" "$FIXTURE_INSTALL/data/cluster"
  printf 'ID=debian\nVERSION_ID=12\n' >"$FIXTURE_INSTALL/os-release"
  touch "$FIXTURE_INSTALL/data/cluster/cluster.sqlite"
  sed 's|^\. /etc/os-release$|. "$FIXTURE_INSTALL/os-release"|' \
    "$root/installer/cluster.sh" >"$FIXTURE_INSTALL/installer/cluster.sh"
  uname() { if [[ $1 == -m ]]; then echo x86_64; else echo Linux; fi; }
  docker() {
    case "$1 $2" in
      'compose version'|'image inspect') ;;
      'run --rm') printf '%s\n' "$FIXTURE_ROLE" ;;
      'compose -f')
        shift 9
        printf '%s\n' "$*" >>"$FIXTURE_COMPOSE_CALLS"
        return 27 ;;
      *) return 1 ;;
    esac
  }
  export -f uname docker
  export NETARO_OLD_MASTER_ISOLATED=yes
  recovery_key="$FIXTURE_INSTALL/data/cluster/recovery.key"
  printf 'synthetic key\n' >"$recovery_key"
  export FIXTURE_ROLE=master
  if bash "$FIXTURE_INSTALL/installer/cluster.sh" --demote >"$tmp/demote-result" 2>&1; then
    echo 'Allowed demotion with a retained recovery key' >&2
    exit 1
  fi
  grep -Fq 'Move data/cluster/recovery.key to secure storage' "$tmp/demote-result"
  grep -Fxq 'synthetic key' "$recovery_key"
  test ! -s "$FIXTURE_COMPOSE_CALLS"
  mv "$recovery_key" "$tmp/offline-recovery.key"
  ln -s "$tmp/absent-recovery.key" "$recovery_key"
  export FIXTURE_ROLE=slave
  if bash "$FIXTURE_INSTALL/installer/cluster.sh" --demote >"$tmp/demote-result" 2>&1; then
    echo 'Allowed demotion resume with a retained recovery key symlink' >&2
    exit 1
  fi
  grep -Fq 'Move data/cluster/recovery.key to secure storage' "$tmp/demote-result"
  test -L "$recovery_key"
  test ! -s "$FIXTURE_COMPOSE_CALLS"
  rm "$recovery_key"
  export FIXTURE_ROLE=master
  rc=0
  bash "$FIXTURE_INSTALL/installer/cluster.sh" --demote || rc=$?
  test "$rc" = 27
  grep -Fxq 'stop master' "$FIXTURE_COMPOSE_CALLS"
)

(
  export FIXTURE_INSTALL="$tmp/promoted install" FIXTURE_COMPOSE_CALLS="$tmp/promoted-compose"
  mkdir -p "$FIXTURE_INSTALL/installer" "$FIXTURE_INSTALL/data/cluster"
  printf 'ID=debian\nVERSION_ID=12\n' >"$FIXTURE_INSTALL/os-release"
  touch "$FIXTURE_INSTALL/data/cluster/cluster.sqlite" "$FIXTURE_INSTALL/data/node.sqlite"
  sed -e 's|^\. /etc/os-release$|. "$FIXTURE_INSTALL/os-release"|' \
      -e 's|^  local unit=/etc/systemd/system/netaro-awg-gate.service$|  local unit="$FIXTURE_INSTALL/netaro-awg-gate.service"|' \
      "$root/installer/cluster.sh" >"$FIXTURE_INSTALL/installer/cluster.sh"
  uname() { if [[ $1 == -m ]]; then echo x86_64; else echo Linux; fi; }
  docker() {
    case "$1 $2" in
      'compose version'|'image inspect') ;;
      'run --rm') printf 'master\n' ;;
      'compose -f')
        shift 9
        printf '%s\n' "$*" >>"$FIXTURE_COMPOSE_CALLS"
        if [[ $1 == run ]]; then return "$FIXTURE_CLEANUP_RC"; fi ;;
      'container inspect')
        case "$5" in
          netaro)
            case "$FIXTURE_MANAGER" in
              running) printf 'vpn true %s\n' "$FIXTURE_INSTALL" ;;
              stopped) printf 'vpn false %s\n' "$FIXTURE_INSTALL" ;;
              foreign) printf 'vpn true %s\n' "$FIXTURE_INSTALL/other" ;;
              *) return 1 ;;
            esac ;;
          amnezia-awg2)
            case "$FIXTURE_AWG" in
              owned) printf 'awg %s\n' "$FIXTURE_INSTALL" ;;
              foreign) printf 'awg %s\n' "$FIXTURE_INSTALL/other" ;;
              external) printf '\n' ;;
              *) return 1 ;;
            esac ;;
          *) return 1 ;;
        esac ;;
      *) return 1 ;;
    esac
  }
  export -f uname docker
  check_promoted_uninstall() {
    local manager=$1 awg=$2 expected_status=$3 expected_calls=$4 cleanup_rc=${5:-0} rc=0
    : >"$FIXTURE_COMPOSE_CALLS"
    FIXTURE_MANAGER=$manager FIXTURE_AWG=$awg FIXTURE_CLEANUP_RC=$cleanup_rc \
      bash "$FIXTURE_INSTALL/installer/cluster.sh" --uninstall || rc=$?
    if [ "$rc" != "$expected_status" ]; then
      printf 'Promoted uninstall with %s manager and %s AWG returned %d, want %d\n' "$manager" "$awg" "$rc" "$expected_status" >&2
      exit 1
    fi
    printf '%s\n' "$expected_calls" >"$tmp/expected-promoted"
    diff -u "$tmp/expected-promoted" "$FIXTURE_COMPOSE_CALLS"
  }
  cleanup='run --rm --no-deps -T vpn netaro cluster cleanup-node --data /data/cluster --node-db /data/node.sqlite --require-managed'
  checked_manager=$'stop master vpn\n'"$cleanup"$'\nrm -f master vpn'
  checked_awg=$'stop master vpn\n'"$cleanup"$'\nstop awg\nrm -f awg\nrm -f master vpn'
  master_only=$'stop master\nrm -f master'
  check_promoted_uninstall running absent 0 "$checked_manager"
  check_promoted_uninstall stopped absent 0 "$checked_manager"
  check_promoted_uninstall absent owned 0 "$checked_awg"
  check_promoted_uninstall stopped absent 1 $'stop master vpn\n'"$cleanup" 1
  check_promoted_uninstall absent owned 1 $'stop master vpn\n'"$cleanup"$'\nstop awg' 1
  check_promoted_uninstall foreign foreign 0 "$master_only"
  check_promoted_uninstall absent external 0 "$master_only"
  check_promoted_uninstall running foreign 1 'stop master vpn'
)

(
  # shellcheck source=installer/cluster.sh
  source <(sed -n '/^ensure_vpn_manager() {$/,/^}$/p; /^promote_cluster() ($/,/^)$/p' "$root/installer/cluster.sh")
  has_managed_vpn() { return 0; }
  vpn_manager_state() { printf 'vpn true %s\n' "$PWD"; }
  secret() {
    if [[ $1 == 'Recovery key' ]]; then printf 'test key\n'; else printf 'test recovery password\n'; fi
  }
  cluster_compose() {
    local arg password_path
    local -a recorded=()
    if [[ $* == *'cluster promote'* ]]; then
      read -r key
      [[ $key == 'test key' ]]
    fi
    for arg in "$@"; do
      if [[ $arg == *:/promotion.password:ro ]]; then
        password_path=${arg%:/promotion.password:ro}
        [[ $(<"$password_path") == 'test recovery password' ]]
        printf '%s\n' "$password_path" >"$tmp/emergency-password-path"
        arg=PASSWORD_FILE:/promotion.password:ro
      fi
      recorded+=("$arg")
    done
    printf '%s\n' "${recorded[*]}" >>"$tmp/promotion"
  }
  realpath() { printf '%s\n' "${!#}"; }
  : >"$tmp/final.replica"
  NETARO_REPLICA_FILE="$tmp/final.replica" NETARO_RECOVERY_PASSWORD_FILE="" promote_cluster
  mkdir "$tmp/promotion-tmp"
  NETARO_REPLICA_FILE="" NETARO_RECOVERY_PASSWORD_FILE="" TMPDIR="$tmp/promotion-tmp" promote_cluster
  [[ -s $tmp/emergency-password-path && ! -e $(<"$tmp/emergency-password-path") ]]
  [[ -z $(ls -A "$tmp/promotion-tmp") ]]
  cat >"$tmp/expected-promotion" <<CALLS
run --rm --no-deps -T vpn netaro cluster check-promotion --data /data/cluster
run --rm --no-deps -T --volume $tmp/final.replica:/promotion.replica:ro master cluster promote --data /var/lib/netaro --old-master-isolated --recovery-key - --replica /promotion.replica
run --rm --no-deps -T vpn netaro cluster check-promotion --data /data/cluster
run --rm --no-deps -T --volume PASSWORD_FILE:/promotion.password:ro master cluster promote --data /var/lib/netaro --old-master-isolated --recovery-key - --password-file /promotion.password
CALLS
  cmp "$tmp/promotion" "$tmp/expected-promotion"
)

(
  mkdir "$tmp/vpn-tool"
  cd "$tmp/vpn-tool"
  # shellcheck source=/dev/null
  source <(sed -n '/^install_vpn_tool() ($/,/^)$/p' "$root/installer/cluster.sh")
  docker() {
    case "$1" in
      create) return 17 ;;
      *) return 1 ;;
    esac
  }
  export -f docker install_vpn_tool
  rc=0
  bash -e -c 'install_vpn_tool' || rc=$?
  test "$rc" = 17
  if compgen -G 'data/bin/.netaro.*' >/dev/null; then
    echo 'Failed Docker create left a temporary Netaro binary' >&2
    exit 1
  fi
)

check_vpn_service_command() {
  local command=$1 installed=$2 managed=$3 owner=$4 expected_status=$5 expected=$6 status=0
  local guard_status=${7:-0} fail_stage=${8:-}
  local stage="$tmp/service-command"
  mkdir -p "$stage/data/bin"
  printf 'true\n' >"$stage/vpn-running"
  cat >"$stage/data/bin/netaro" <<'STUB'
#!/usr/bin/env bash
case "$2" in
  boot-guard)
    printf 'guard %s\n' "$*"
    exit "${GUARD_STATUS:-0}"
    ;;
  vpn-port)
    if [[ $FAIL_STAGE == port ]]; then exit 17; fi
    printf '51820\n'
    ;;
  *) exit 99 ;;
esac
STUB
  chmod +x "$stage/data/bin/netaro"
  GUARD_STATUS=$guard_status FAIL_STAGE=$fail_stage bash -s -- "$root/installer/cluster.sh" "$stage" "$command" "$installed" "$managed" "$owner" >"$tmp/actual-services" <<'SERVICES' || status=$?
set -euo pipefail
installer=$1
cd -- "$2"
role=$3 installed_role=$4 managed=$5 owner=$6
has_managed_vpn() { [[ $managed == yes ]]; }
managed_vpn_owner() {
  case "$owner" in
    own) printf 'awg %s\n' "$PWD" ;;
    foreign) printf 'awg %s/foreign\n' "$PWD" ;;
    external) printf '\n' ;;
    missing) return 1 ;;
  esac
}
cluster_compose() {
  printf '%s\n' "$*"
  if [[ $* == 'stop vpn' ]]; then
    [[ $(<vpn-running) == true ]] || return 96
    printf 'false\n' >vpn-running
    if [[ $FAIL_STAGE == stop ]]; then return 17; fi
  fi
  if [[ $* == 'start vpn' ]]; then
    [[ $(<vpn-running) == false ]] || return 96
    printf 'true\n' >vpn-running
  fi
  if [[ $* == 'restart awg' && $FAIL_STAGE == restart ]]; then return 17; fi
  if [[ $1 == up && ${*: -1} == awg ]]; then
    [[ $NETARO_AWG_PORT == 51820 ]] || return 98
    if [[ $FAIL_STAGE == wait ]]; then return 17; fi
  fi
}
vpn_manager_state() { printf 'vpn %s %s\n' "$(<vpn-running)" "$PWD"; }
fail() { printf '%s\n' "$*" >&2; exit 1; }
source <(sed -n '/^cluster_services() {$/,/^}$/p' "$installer")
source <(sed -n '/^start_managed_vpn() {$/,/^}$/p' "$installer")
source <(sed -n '/^case "\$role" in$/,/^cluster_services "\$role"$/p' "$installer")
SERVICES
  if [[ $status != "$expected_status" ]]; then
    printf '%s %s AWG=%s returned %d, want %d\n' "$command" "$installed" "$owner" "$status" "$expected_status" >&2
    exit 1
  fi
  if [[ $(<"$stage/vpn-running") != true ]]; then
    printf '%s %s AWG=%s left the VPN manager stopped\n' "$command" "$installed" "$owner" >&2
    exit 1
  fi
  if [[ -n "$expected" ]]; then printf '%s\n' "$expected" >"$tmp/expected-services"; else : >"$tmp/expected-services"; fi
  diff -u "$tmp/expected-services" "$tmp/actual-services"
}
check_vpn_service_command --info slave yes own 0 'ps --all vpn awg'
check_vpn_service_command --info master yes own 0 'ps --all master vpn awg'
check_vpn_service_command --info panel yes own 0 'ps --all vpn awg'
check_vpn_service_command --info router yes own 0 'ps --all vpn awg'
check_vpn_service_command --info master no missing 0 'ps --all master'
guard='guard cluster boot-guard --data data/cluster --node-db data/node.sqlite'
restart_managed=$'stop vpn\n'"$guard"$'\nrestart awg\nup -d --no-build --no-recreate --wait --wait-timeout 45 awg\nstart vpn'
check_vpn_service_command --restart panel yes own 0 "$restart_managed"
check_vpn_service_command --restart slave yes own 0 "$restart_managed"
check_vpn_service_command --restart master yes own 0 "$restart_managed"$'\nrestart master'
check_vpn_service_command --restart slave yes foreign 1 ''
check_vpn_service_command --restart slave yes missing 1 ''
check_vpn_service_command --restart slave no external 0 'restart vpn'
check_vpn_service_command --restart slave yes own 1 $'stop vpn\nstart vpn' 0 stop
check_vpn_service_command --restart slave yes own 1 $'stop vpn\n'"$guard"$'\nstart vpn' 1
check_vpn_service_command --restart slave yes own 1 $'stop vpn\n'"$guard"$'\nrestart awg\nstart vpn' 0 restart
check_vpn_service_command --restart slave yes own 1 "$restart_managed" 0 wait
check_vpn_service_command --restart slave yes own 1 $'stop vpn\n'"$guard"$'\nrestart awg\nstart vpn' 0 port

# A clean host runs one manager. Both entry paths provision its local VPN.
for entry in router domain auto-ip ipv6 invalid missing existing --join link join-link http-link bad-link; do
  (
    export FIXTURE_INSTALL="$tmp/fresh-$entry" FIXTURE_CALLS="$tmp/fresh-$entry.calls"
    mkdir -p "$FIXTURE_INSTALL/installer" "$FIXTURE_INSTALL/data/bin"
    cp "$root/netaro.conf.example" "$FIXTURE_INSTALL/netaro.conf.example"
    printf 'ID=debian\nVERSION_ID=12\n' >"$FIXTURE_INSTALL/os-release"
    sed -e 's|^\. /etc/os-release$|. "$FIXTURE_INSTALL/os-release"|' \
        -e 's|</dev/tty|<\&3|g; s|>/dev/tty|>/dev/null|g' \
        -e 's|/dev/net/tun|/dev/null|g' \
        -e 's/^    install_vpn_tool$/    :/' \
        -e 's/^  install_cluster_gate .*/  :/' \
        "$root/installer/cluster.sh" >"$FIXTURE_INSTALL/installer/cluster.sh"
    cat >"$FIXTURE_INSTALL/data/bin/netaro" <<'TOOL'
#!/usr/bin/env bash
echo "$*" >>"$FIXTURE_CALLS"
case $2 in
  init-panel) read -r password && [[ $password == fixture ]] ;;
  init-vpn) touch data/node.sqlite ;;
  panel-path) printf '/fixture-local-panel/\n' ;;
  vpn-port) echo 51820 ;;
esac
TOOL
    chmod +x "$FIXTURE_INSTALL/data/bin/netaro"
    uname() { if [[ $1 == -m ]]; then echo x86_64; else echo Linux; fi; }
    docker() {
      if [[ $1 == compose && $2 == version ]]; then return 0; fi
      [[ $1 == compose && $2 == -f ]] || return 1
      shift 9
      echo "$*" >>"$FIXTURE_CALLS"
      if [[ $1 == run ]]; then read -r code && [[ $code == "$expected_code" ]]; fi
    }
    export -f uname docker
    export NETARO_PASSWORD_FILE="$FIXTURE_INSTALL/password" NETARO_INVITE_FILE="$FIXTURE_INSTALL/invite"
    export NETARO_MASTER_URL=https://panel.example.com
    printf 'fixture\n' >"$NETARO_PASSWORD_FILE"
    printf 'invite\n' >"$NETARO_INVITE_FILE"
    action=$entry
    export expected_code=invite
    input=''
    unset NETARO_ACME_DOMAIN
    ip() { echo '1: eth0 inet 8.8.8.8/24 scope global'; }
    export -f ip
    case $entry in
      domain|auto-ip)
        unset NETARO_PASSWORD_FILE
        action=router
        input=$'\n\nfixture'
        if [[ $entry == domain ]]; then input=$'\npanel.example.org\nfixture'; fi ;;
      ipv6)
        action=router
        export NETARO_ACME_DOMAIN=2606:4700::2 ;;
      invalid|missing)
        if [[ $entry == invalid ]]; then
          export NETARO_ACME_DOMAIN=$'panel.example.org\nTLS_MODE=off'
        else
          ip() { echo '1: eth0 inet 10.0.0.1/24 scope global'; }
          export -f ip
        fi
        if bash "$FIXTURE_INSTALL/installer/cluster.sh" router 3<<<'' 2>"$tmp/error"; then exit 1; fi
        grep -Eq 'No public IP detected|Enter a DNS name' "$tmp/error"
        test ! -e "$FIXTURE_INSTALL/netaro.conf"
        exit 0 ;;
      existing)
        action=router
        echo PANEL_PORT=9443 >"$FIXTURE_INSTALL/netaro.conf" ;;
    esac
    if [[ $entry == *link ]]; then
      unset NETARO_PASSWORD_FILE NETARO_INVITE_FILE NETARO_MASTER_URL
      action=router
      if [[ $entry == join-link ]]; then action=--join; fi
      expected_code=$(printf '%064d' 1)
      input="https://panel.example.com:8443/#join=$expected_code"
      if [[ $entry == http-link ]]; then
        input="http://127.0.0.1:15174/#join=$expected_code"$'\n''https://panel.example.com:8443'
      fi
      if [[ $entry == bad-link ]]; then
        if bash "$FIXTURE_INSTALL/installer/cluster.sh" "$action" 3<<<"${input%?}" 2>"$tmp/error"; then exit 1; fi
        grep -q 'Invalid invitation' "$tmp/error"
        exit 0
      fi
    fi
    bash "$FIXTURE_INSTALL/installer/cluster.sh" "$action" 3<<<"$input" >"$tmp/install-result"
    if [[ $entry == *link ]]; then
      grep -q 'cluster enroll --data /data/cluster --master https://panel.example.com:8443$' "$FIXTURE_CALLS"
      if grep -Fq "$expected_code" "$FIXTURE_CALLS"; then exit 1; fi
    fi
    grep -q '^cluster init-vpn ' "$FIXTURE_CALLS"
    grep -Fxq 'up -d --no-build vpn' "$FIXTURE_CALLS"
    if grep -Eq '^up .* master$|cluster init-router ' "$FIXTURE_CALLS"; then exit 1; fi
    if [[ $action == router && $entry != *link ]]; then
      config="$FIXTURE_INSTALL/netaro.conf"
      if [[ $entry == existing ]]; then
        test "$(cat "$config")" = PANEL_PORT=9443
      else
        host=8.8.8.8
        challenge=tls-alpn-01
        if [[ $entry == domain ]]; then host=panel.example.org; challenge=http; fi
        bind=0.0.0.0
        if [[ $entry == ipv6 ]]; then host=$NETARO_ACME_DOMAIN; bind=::; fi
        grep -Fxq "PANEL_HOST=$bind" "$config"
        grep -Fxq PANEL_PORT=443 "$config"
        grep -Fxq TLS_MODE=letsencrypt "$config"
        grep -Fxq "TLS_DOMAIN=$host" "$config"
        grep -Fxq "ACME_CHALLENGE=$challenge" "$config"
        if [[ $entry == ipv6 ]]; then host="[$host]"; fi
        grep -Fq "https://$host/fixture-local-panel/" "$tmp/install-result"
      fi
      grep -Fxq 'Panel path: /fixture-local-panel/' "$tmp/install-result"
      grep -q '^cluster init-panel ' "$FIXTURE_CALLS"
      if grep -q 'cluster enroll ' "$FIXTURE_CALLS"; then exit 1; fi
    else
      if grep -q 'Panel path:' "$tmp/install-result"; then exit 1; fi
      grep -q 'cluster enroll --data /data/cluster --master https://panel.example.com' "$FIXTURE_CALLS"
      if grep -q 'cluster init-panel ' "$FIXTURE_CALLS"; then exit 1; fi
    fi
  )
done
