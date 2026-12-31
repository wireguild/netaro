#!/usr/bin/env bash
# Exercise the installer against a disposable filesystem and service manager.
set -euo pipefail
cd "$(dirname "$0")/.."
bash -n install.sh
work=$(mktemp -d "${TMPDIR:-/tmp}/netaro.XXXXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/bin" "$work/systemd"
unset NETARO_ENGINES NETARO_BINARY NETARO_PANEL_CHAIN NETARO_PANEL_KEY
export FIXTURE="$work" PATH="$work/bin:$PATH"
sed -e 's|^base=/opt/netaro$|base="$FIXTURE/netaro"|' \
    -e 's|^cli=/usr/local/bin/netaro$|cli="$FIXTURE/bin/netaro"|' \
    -e 's|^unit_dir=/etc/systemd/system$|unit_dir="$FIXTURE"|' \
    -e 's|/usr/bin/apt-get|"$FIXTURE/bin/apt-get"|g' \
    -e 's|/etc/ssl/certs/ca-certificates.crt|"$FIXTURE/ca-certificates.crt"|g' \
    -e 's|/sys/module/apparmor/parameters/enabled|"$FIXTURE/apparmor-enabled"|g' \
    -e 's|command -v apparmor_parser|command -v "$FIXTURE/bin/apparmor_parser"|' \
    -e 's|/etc/letsencrypt/live|$FIXTURE/live|g' \
    -e 's|/root/.acme.sh|$FIXTURE/acme|g' \
    -e 's|/dev/net/tun|/dev/null|g' \
    -e 's|/run/systemd/system|"$FIXTURE/systemd"|' \
    -e 's|/var/lib/netaro|"$FIXTURE/previous"|' install.sh >"$work/install"
grep -q '^base="\$FIXTURE/netaro"$' "$work/install"
grep -q '^unit_dir="\$FIXTURE"$' "$work/install"
for tool in flock apt-cache apt-get modprobe modinfo awg curl systemctl useradd userdel runuser install id ip nft wg uname; do
  cat >"$work/bin/$tool" <<'STUB'
#!/usr/bin/env bash
case ${0##*/} in
  flock) [[ ! -e $FIXTURE/maintenance-busy ]] ;;
  apt-cache) if [[ $2 == docker-buildx ]]; then echo '  Candidate: 1.0'; fi ;;
  apt-get)
    echo "$*" >>"$FIXTURE/apt-requests"
    if [[ $* == *docker-buildx* ]]; then touch "$FIXTURE/build-tools"; fi ;;
  uname) if [[ $1 == -m ]]; then echo x86_64; else echo Linux; fi ;;
  modinfo) test -f "$FIXTURE/module" ;;
  awg) echo "amneziawg-tools v3.1.20260812" ;;
  id) [[ $1 == -u ]] && echo 0 ;;
  systemctl)
    if [[ $* == "start netaro-awg.service" ]]; then
      touch "$FIXTURE/module"
      echo ready >"$FIXTURE/netaro/awg-status"
    fi
    if [[ $1 == restart && -f $FIXTURE/fail-restart ]]; then
      rm "$FIXTURE/fail-restart"
      exit 1
    fi
    if [[ $1 == show && $* == *User* ]]; then echo netaro
    elif [[ $1 == show && $* == *ActiveState* ]]; then echo active
    elif [[ $1 != cat ]]; then echo "$*" >>"$FIXTURE/systemctl"
    else exit 1
    fi
    ;;
  curl)
    if [[ -d $FIXTURE/release ]]; then
      echo "${!#}" >>"$FIXTURE/urls"
      case ${!#} in
        */releases/latest) echo '{"tag_name":"v1.2.3"}' ;;
        */commits/master) printf '{"sha":"%064d"}' 1 ;;
        https://codeload.github.com/*) cp "$FIXTURE/release/source.tar.gz" . ;;
        *) cp "$FIXTURE/release/$(basename "${!#}")" . ;;
      esac
    else
      echo "https $*" >>"$FIXTURE/systemctl"
    fi
    ;;
  userdel) echo "userdel $*" >>"$FIXTURE/systemctl" ;;
  runuser) shift 3; exec "$@" ;;
  install) if [[ $1 == -d ]]; then mkdir -m 700 "${!#}"; else cp "$3" "$4"; chmod "$2" "$4"; fi ;;
esac
STUB
  chmod +x "$work/bin/$tool"
done
# Exercise the stdin installer with a local release and no network.
(
  mkdir -p "$work/release/netaro/build"
  cd "$work/release"
  echo v1.2.3 >netaro/build/VERSION
  echo 'echo "$PWD $*" >>"$FIXTURE/invoked"' >netaro/install.sh
  tar -czf netaro-install-linux-amd64.tar.gz netaro
  sha256sum netaro-install-linux-amd64.tar.gz >netaro-install-linux-amd64.tar.gz.sha256
)
cat install.sh | bash >"$work/bootstrap-output"
grep -Fxq 'https://github.com/wireguild/netaro/releases/latest/download/netaro-install-linux-amd64.tar.gz' "$work/urls"
bash -s -- --tag v1.2.3 --engines wireguard <install.sh
grep -Fxq 'https://github.com/wireguild/netaro/releases/download/v1.2.3/netaro-install-linux-amd64.tar.gz' "$work/urls"
grep -q ' --engines wireguard$' "$work/invoked"
# Simulate terminal input without requiring a PTY in CI.
sed -e 's/\&\& -t 0 \&\& -t 2/\&\& true/' \
    -e 's/\&\& -t 1 \&\& -t 2/\&\& true/' \
    -e 's/stat -c /fixture_stat -c /' \
    -e 's|/dev/tty|"$FIXTURE/answers"|g' "$work/install" >"$work/menu"
cat >"$work/bin/fixture_stat" <<'STUB'
#!/usr/bin/env bash
echo "${TEST_OWNER:-0:755}"
STUB
chmod +x "$work/bin/fixture_stat"
printf '\n\n\n\nn\n' | bash "$work/menu" >"$work/cancelled" 2>&1
grep -q 'Cancelled.' "$work/cancelled"
[[ $(wc -l <"$work/invoked") -eq 2 ]]
printf '9\n1\n80\n8443\n2,3\n3, 4,3\ny\n' | bash "$work/menu" >"$work/choices" 2>&1
grep -Fq ' --engines awg,xray standalone [::]:8443' "$work/invoked"
printf '2\n\n2\nhttps://bad.example\nPanel.Example.org\ny\ny\n' >"$work/answers"
bash <"$work/menu" >"$work/piped" 2>&1
grep -Fq ' --panel-domain panel.example.org master [::]:443' "$work/invoked"
while read -r dir _; do [[ ! -d $dir ]]; done <"$work/invoked"
if bash -s -- --tag v2 <install.sh; then exit 1; fi
echo corrupt >>"$work/release/netaro-install-linux-amd64.tar.gz"
if bash <install.sh >"$work/corrupt-output"; then exit 1; fi
[[ $(wc -l <"$work/invoked") -eq 4 ]]
# Source builds use only GitHub source archives, even for pinned releases.
cat >"$work/bin/docker" <<'STUB'
#!/usr/bin/env bash
case "$1 $2" in
  "buildx version") test -f "$FIXTURE/build-tools" ;;
  "info ") grep -qx 'start docker.service' "$FIXTURE/systemctl" ;;
  "save "*) cat "$FIXTURE/release/image.tar" ;;
  "build "*)
    if [[ $6 == netaro-engine:xray-* && -f $FIXTURE/fail-build ]]; then exit 1; fi
    touch "$FIXTURE/$6" ;;
  "image inspect")
    [[ -e $FIXTURE/${!#} ]] || exit 1
    echo "sha256:$(printf '%064d' 1)" ;;
  "image rm") rm "$FIXTURE/$3" ;;
  "buildx build")
    echo "$*" >>"$FIXTURE/builds"
    touch build/release-bin/netaro ;;
esac
STUB
chmod +x "$work/bin/docker"
(
  cd "$work/release"
  touch netaro/build/Dockerfile
  mkdir -p netaro/tests/phase0
  touch netaro/tests/{phase0/Dockerfile,pki.Dockerfile,egress.Dockerfile}
  digest=$(printf '%064d' 1)
  echo '[{"Config":"'$digest'.json"}]' >manifest.json
  echo '{"os":"linux","architecture":"amd64"}' >"$digest.json"
  tar -cf image.tar manifest.json "$digest.json"
  echo 'test -f build/release-bin/netaro-linux-amd64 || exit 1' >netaro/install.sh
  echo 'echo "installed $*" >>"$FIXTURE/source-runs"' >>netaro/install.sh
  tar -czf source.tar.gz netaro
)
echo test >"$work/ca-certificates.crt"
touch "$work/fail-build"
if bash -s -- --source <"$work/install"; then exit 1; fi
[[ ! -e $work/netaro-engine:awg-amd64 ]]
rm "$work/fail-build"
bash -s -- --source <"$work/install"
for name in awg xray pki egress; do [[ ! -e $work/netaro-engine:$name-amd64 ]]; done
grep -q 'install docker-buildx$' "$work/apt-requests"
grep -qx 'start docker.service' "$work/systemctl"
grep -Fq 'VERSION=v1.2.3 --build-arg ENGINE_PINS=NETARO_AWG_IMAGE=sha256:' "$work/builds"
bash "$work/install" --source --tag v1.2.2 --engines wireguard
grep -Fxq 'https://codeload.github.com/wireguild/netaro/tar.gz/refs/tags/v1.2.2' "$work/urls"
grep -Fxq 'installed --engines wireguard' "$work/source-runs"
bash -s -- --source --master master 127.0.0.1:443 <"$work/install"
grep -Fq "VERSION=git-$(printf '%064d' 1) --build-arg ENGINE_PINS= " "$work/builds"
grep -Fxq 'installed master 127.0.0.1:443' "$work/source-runs"
if bash -s -- --source --master --tag v1 <install.sh; then exit 1; fi
if bash -s -- --source --tag ../invalid <install.sh; then exit 1; fi
[[ $(wc -l <"$work/source-runs") -eq 3 ]]
[[ $(grep -cx update "$work/apt-requests") -eq 1 ]]
[[ $(grep -cx 'start docker.service' "$work/systemctl") -eq 1 ]]
mv "$work/bin/docker" "$work/source-docker"
mv "$work/release" "$work/tested-release"

export NETARO_ENGINES=wireguard
export NETARO_BINARY="$work/fake"
cat >"$NETARO_BINARY" <<'STUB'
#!/usr/bin/env bash
case $1 in
  version) echo test ;;
  --help) echo 'check-panel-dns LISTEN HOST; panel-https DIR; restore-panel-access DIR; reset-admin-password DIR --offline' ;;
  check-panel-dns)
    echo "$*" >>"$FIXTURE/dns-checks"
    [[ $4 == --report ]] || exit 1
    case $3 in
      timeout.example.org) echo 'unavailable 198.51.100.10' ;;
      nat.example.org) echo 'no-address' ;;
      wrong.example.org) echo 'mismatch 198.51.100.10 203.0.113.25' ;;
      missing.example.org) echo 'missing 198.51.100.10,2001:db8::1' ;;
      *) echo ok ;;
    esac ;;
  check-panel-cert)
    [[ $(cat) == $'chain\nprivate' ]] ;;

  panel-https)
    [[ $2 == "$FIXTURE/netaro/master" ]] || exit 1
    if [[ $# == 4 && $4 == --skip-dns-once ]]; then
      echo "$3" >>"$FIXTURE/skipped"
    elif [[ $# == 4 ]]; then
      [[ $4 == --import && $(cat) == $'chain\nprivate' ]] || exit 1
      echo "$3" >>"$FIXTURE/imports"
    fi
    if [[ $# -ge 3 ]]; then echo "$3" >"$2/test-host"; fi
    if [[ -f $2/test-host ]]; then echo "$(cat "$2/test-host") valid"; else echo "ip auto"; fi ;;
  restore-panel-access)
    [[ $# == 2 && $2 == "$FIXTURE/netaro/master" ]] || exit 1
    read -r choice && [[ $choice == 2 ]] || exit 1
    echo 'selected VPN user 2' ;;
  reset-admin-password)
    [[ $2 == "$FIXTURE/netaro/master" && $3 == --offline ]] || exit 1
    echo reset >>"$FIXTURE/systemctl"
    [[ ${FAIL_RESET:-} != 1 ]] || exit 1
    echo 'Replacement-Password_42' ;;
  update|engines|uninstall)
    echo "$*" >>"$FIXTURE/commands"
    if [[ $* == 'update channel' ]]; then echo stable; fi
    if [[ $1 == uninstall ]]; then
      [[ $# == 1 ]] || exit 1
      read -r answer && [[ $answer == DELETE ]] || exit 1
    fi
    ;;
  check-engines) [[ $2 == NETARO_XRAY_IMAGE && $NETARO_XRAY_IMAGE == sha256:$(printf '%064d' 1) ]] ;;
  public-ip)
    if [[ -n ${TEST_PUBLIC_IP:-} ]]; then
      echo "$TEST_PUBLIC_IP"
      echo fixture > "$FIXTURE/netaro/master/public-ip.pem"
    fi
    ;;
  init) echo 'Dummy-Password_42' ;;
  invite-local) echo 'invite' >>"$FIXTURE/systemctl"; echo invitation ;;
  join)
    read -r secret && [[ "$secret" == invitation ]] || exit 1
    echo "join $3" >>"$FIXTURE/systemctl"
    [[ ${FAIL_JOIN:-} != before ]] || exit 1
    mkdir -m 700 "$2"
    touch "$2/identity"
    [[ ${FAIL_JOIN:-} != 1 ]]
    ;;
  *) exit 1 ;;
esac
STUB
chmod +x "$NETARO_BINARY"
reject() {
  if bash "$work/install" "$@" >/dev/null 2>&1; then echo "Accepted invalid installation: $*" >&2; exit 1; fi
}
reject master
mkdir "$work/scripts"
cp scripts/*.sh "$work/scripts/"
sed -e 's|/usr/bin/apt-get|"$FIXTURE/bin/apt-get"|g' \
    -e 's|/opt/netaro/awg-status|"$FIXTURE/netaro/awg-status"|g' \
    scripts/awg-install.sh >"$work/scripts/awg-install.sh"
mv "$work/scripts/update.sh" "$work/update"
reject master
ln -s "$work/update" "$work/scripts/update.sh"
reject master
rm "$work/scripts/update.sh"
mv "$work/update" "$work/scripts/update.sh"
# Keep all maintenance scripts available so an unrelated missing file cannot mask a bad installation.
reject --panel-domain example.org master 127.0.0.1:8443
reject --panel-domain example.org agent 127.0.0.1:443
reject --panel-domain https://example.org master
reject --panel-domain wrong.example.org master </dev/null
reject --panel-domain missing.example.org master </dev/null
reject --panel-domain timeout.example.org master </dev/null
reject master 'localhost:8443 --extra'
reject master 'localhost:99999'
reject master 127.0.0.1:80
reject standalone 127.0.0.1:80
reject agent
reject --update
mkdir "$work/previous"
reject master
rmdir "$work/previous"
check_scripts() {
  cmp "$work/install" "$work/netaro/install.sh"
  [[ -x $work/netaro/install.sh && $(readlink "$work/bin/netaro-setup") == "$work/netaro/install.sh" ]]
  for script in update engines uninstall; do
    cmp "scripts/$script.sh" "$work/netaro/scripts/$script.sh"
    test -x "$work/netaro/scripts/$script.sh"
  done
  test ! -e "$work/netaro/gateway/scripts"
}
run_menu() {
  printf '%b' "$1" | NETARO_ENGINES='' bash "$work/menu" >"$work/menu-output" 2>&1
}
TEST_PUBLIC_IP=192.0.2.1 bash "$work/install" master >"$work/master-output"
check_scripts
run_menu '\n'
grep -Fq 'Add a local gateway' "$work/menu-output"
grep -Fq 'Restore admin panel access' "$work/menu-output"
test ! -e "$work/commands"
if TEST_OWNER=1000:755 run_menu '1\ny\n'; then exit 1; fi
if TEST_OWNER=0:775 run_menu '1\ny\n'; then exit 1; fi
test ! -e "$work/commands"
run_menu '1\nn\n0\n'
[[ $(cat "$work/commands") == 'update channel' ]]
: >"$work/commands"
printf '1\ny\n' >"$work/answers"
NETARO_ENGINES='' bash <"$work/menu" >"$work/piped" 2>&1
[[ $(cat "$work/commands") == $'update channel\nupdate' ]]
: >"$work/commands"
if run_menu '7\nno\n'; then exit 1; fi
[[ $(cat "$work/commands") == uninstall ]]
TEST_PUBLIC_IP=192.0.2.1 run_menu '3\n'
grep -Fxq "Panel URL: https://192.0.2.1/$(cat "$work/netaro/master/panel.path")/login" "$work/menu-output"
if grep -qi 'password_42' "$work/menu-output"; then exit 1; fi
mkdir -p "$work/live/panel.example.org"
printf 'chain' >"$work/live/panel.example.org/fullchain.pem"
printf 'private' >"$work/live/panel.example.org/privkey.pem"
run_menu '5\n2\npanel.example.org\nn\n'
test ! -f "$work/imports"
test ! -f "$work/netaro/master/test-host"
run_menu '5\n2\nmissing.example.org\n\n0\n'
[[ $(grep -Fc 'No A or AAAA records found' "$work/menu-output") == 2 ]]
grep -Eq 'A +missing.example.org +198.51.100.10' "$work/menu-output"
grep -Eq 'AAAA +missing.example.org +2001:db8::1' "$work/menu-output"
test ! -f "$work/netaro/master/test-host"
for name in nat missing wrong; do
  run_menu "5\n2\n$name.example.org\n4\n\n0\n"
  grep -Fq 'Skip local DNS' "$work/menu-output"
  grep -Fq 'Continue without local DNS verification? [y/N]' "$work/menu-output"
  test ! -f "$work/skipped"
  test ! -f "$work/netaro/master/test-host"
done
for name in timeout missing wrong; do
  run_menu "5\n2\n$name.example.org\n4\ny\n1\ny\ny\n"
  grep -Fxq "$name.example.org" "$work/skipped"
  grep -Fq "https://$name.example.org/" "$work/menu-output"
done
run_menu '5\n2\nnetaro.internal\n192.0.2.1\nwrong.example.org\n2\nPanel.Example.org\ny\ny\ny\n'
grep -Fxq 'check-panel-dns [::]:443 wrong.example.org --report' "$work/dns-checks"
grep -Fxq 'check-panel-dns [::]:443 panel.example.org --report' "$work/dns-checks"
grep -Fxq 'panel.example.org' "$work/imports"
if grep -Fxq 'private' "$work/menu-output"; then exit 1; fi
grep -Fxq "Panel URL: https://panel.example.org/$(cat "$work/netaro/master/panel.path")/login" "$work/menu-output"
run_menu '3\n'
grep -Fq 'https://panel.example.org/' "$work/menu-output"
TEST_PUBLIC_IP=192.0.2.1 run_menu '5\n2\nwrong.example.org\n3\ny\n'
grep -Fq 'DNS address mismatch' "$work/menu-output"
grep -Fq '203.0.113.25' "$work/menu-output"
grep -Fq '198.51.100.10' "$work/menu-output"
grep -Fq 'https://192.0.2.1/' "$work/menu-output"
cp "$work/systemctl" "$work/before-reset"
run_menu '4\nno\n'
cmp "$work/systemctl" "$work/before-reset"
if FAIL_RESET=1 run_menu '4\nRESET\n'; then exit 1; fi
[[ $(tail -3 "$work/systemctl") == $'stop netaro.service\nreset\nstart netaro.service' ]]
run_menu '4\nRESET\n'
[[ $(tail -3 "$work/systemctl") == $'stop netaro.service\nreset\nstart netaro.service' ]]
[[ $(grep -Fc 'Replacement-Password_42' "$work/menu-output") == 1 ]]
if grep -Fq 'Dummy-Password_42' "$work/menu-output"; then exit 1; fi
grep -Fq 'NETARO  /  PANEL ACCESS' "$work/master-output"
if grep -q $'\033' "$work/master-output"; then exit 1; fi
grep -Fxq 'Initial admin password (shown once): Dummy-Password_42' < <(tail -n 2 "$work/master-output")
grep -Fxq "Panel URL: https://192.0.2.1/$(cat "$work/netaro/master/panel.path")/login" "$work/master-output"
test "$(readlink "$work/bin/netaro")" = "$work/netaro/netaro"
test "$(grep -Fc 'Dummy-Password_42' "$work/master-output")" = 1
test ! -e "$work/netaro/master/admin.password"
grep -Eq '^[0-9a-f]{10}$' "$work/netaro/master/panel.path"
(
 cd "$work/netaro"
 grep -Fxq "ExecStartPre=+$work/netaro/promote master" "$work/netaro.service"
 cp netaro stage/netaro
 echo '# staged' >> stage/netaro
 sha256sum stage/netaro | cut -d' ' -f1 >stage/sha256
 digest=$(cat stage/sha256)
 mkdir "master/activate-$digest"
 echo '# mismatch' >>stage/netaro
 ./promote master
 cmp netaro "$NETARO_BINARY"
 cp netaro stage/netaro
 echo '# staged' >>stage/netaro
 mkdir "master/activate-$digest"
 ./promote master
 cmp stage/previous "$NETARO_BINARY"
 grep -Fxq '# staged' netaro
 test ! -f stage/sha256
)
grep -Fxq 'User=netaro'  "$work/netaro.service"
grep -Fxq "ExecStart=$work/netaro/netaro master $work/netaro/master [::]:443" "$work/netaro.service"
grep -Fxq 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE' "$work/netaro.service"
grep -Fxq 'AmbientCapabilities=CAP_NET_BIND_SERVICE' "$work/netaro.service"
reject master
mv "$work/netaro" "$work/old"
reject master
mv "$work/netaro.service" "$work/old.service"
test ! -e "$work/netaro-awg.service"
echo invitation >"$work/invitation file"
printf '3\n[2001:db8::1]:8443\n%s\n2\ny\n' "$work/invitation file" |
  NETARO_ENGINES='' bash "$work/menu" >"$work/enroll" 2>&1
if grep -Fxq invitation "$work/enroll"; then exit 1; fi
run_menu '2\n1\n0\n0\n'
grep -Fq 'Remote gateway' "$work/menu-output"
if grep -Eq 'Show panel URL|Reset admin password|Restore admin panel access' "$work/menu-output"; then exit 1; fi
grep -Fq 'WireGuard only' "$work/menu-output"
test -x "$work/netaro/awg-install"
grep -Fxq "ExecStart=$work/netaro/awg-install" "$work/netaro-awg.service"
touch "$work/module"
bash "$work/netaro/awg-install"
rm "$work/module"
grep -q ' ready$' "$work/netaro/awg-status"
if bash "$work/netaro/awg-install"; then exit 1; fi
grep -q ' verify$' < <(tail -2 "$work/netaro/awg-status")
grep -q ' failed$' < <(tail -1 "$work/netaro/awg-status")
grep -Fxq 'User=root' "$work/netaro.service"
if grep -Eq '^(AmbientCapabilities|CapabilityBoundingSet)=' "$work/netaro.service"; then
  echo 'Unexpected port capability for agent' >&2
  exit 1
fi
grep -Fxq "ExecStart=$work/netaro/netaro agent $work/netaro/agent [2001:db8::1]:8443" "$work/netaro.service"
test "$(grep -c '^enable netaro.service$' "$work/systemctl")" = 2
mv "$work/netaro" "$work/old-agent"
rm "$work/netaro.service" "$work/netaro-awg.service"

export FAIL_JOIN=1
: >"$work/systemctl"
if echo invitation | bash "$work/install" agent 198.51.100.10:443; then exit 1; fi
test -f "$work/netaro/agent/identity"
test -f "$work/netaro.service"
mv "$work/netaro" "$work/interrupted-agent"
rm "$work/netaro.service" "$work/netaro-awg.service"

: >"$work/systemctl"
reject standalone 0.0.0.0:8443
unset FAIL_JOIN
test ! -e "$work/netaro"
test ! -e "$work/netaro.service"
test ! -e "$work/netaro-agent.service"
test ! -e "$work/netaro-awg.service"
grep -Fxq 'start netaro.service' "$work/systemctl"
grep -Fxq 'join 127.0.0.1:8443' "$work/systemctl"
grep -Fxq 'disable --now netaro.service' "$work/systemctl"
grep -Fxq 'userdel netaro' "$work/systemctl"
test -z "$(grep -Fx 'start netaro-agent.service' "$work/systemctl" || true)"

: >"$work/systemctl"
bash "$work/install" >"$work/standalone-output"
cp "$work/systemctl" "$work/before-access"
run_menu '6\n2\n'
grep -Fq 'Restore admin panel access for a VPN user' "$work/menu-output"
grep -Fq 'selected VPN user 2' "$work/menu-output"
grep -Fq '7  Uninstall Netaro' "$work/menu-output"
cmp "$work/systemctl" "$work/before-access"
grep -Fxq "Panel URL: https://netaro.internal/$(cat "$work/netaro/master/panel.path")/login" "$work/standalone-output"
grep -Fq 'Internal TLS certificate:' "$work/standalone-output"
test -x "$work/netaro/netaro"
test -x "$work/netaro/gateway/netaro"
test -d "$work/netaro/gateway/agent"
test -d "$work/netaro/gateway/stage"
grep -Eq '^[0-9a-f]{10}$' "$work/netaro/master/panel.path"
grep -Fxq 'User=netaro' "$work/netaro.service"
grep -Fxq 'User=root' "$work/netaro-agent.service"
grep -Fxq 'After=network-online.target docker.service netaro.service' "$work/netaro-agent.service"
grep -Fxq "Environment=NETARO_STAGE=$work/netaro/gateway/stage" "$work/netaro-agent.service"
grep -Fxq "Environment=NETARO_PULL=1" "$work/netaro-agent.service"
grep -Fxq "ExecStartPost=+$work/netaro/gateway/promote verify" "$work/netaro-agent.service"
grep -Fxq "ExecStartPre=+$work/netaro/gateway/promote agent" "$work/netaro-agent.service"
grep -Fxq "ExecStart=$work/netaro/gateway/netaro agent $work/netaro/gateway/agent [::1]:443" "$work/netaro-agent.service"
grep -Fxq "https --silent --output /dev/null --max-time 1 --noproxy * --cacert $work/netaro/master/master.pem --connect-to netaro.internal:443:[::1]:443 https://netaro.internal:443/" "$work/systemctl"
sed -nE '/^(start|invite|join|enable)( |$)/p' "$work/systemctl" >"$work/started"
cat >"$work/expected" <<'STEPS'
start netaro.service
invite
join [::1]:443
start netaro-agent.service
enable netaro.service netaro-agent.service
STEPS
cmp "$work/expected" "$work/started"
reject standalone

mv "$work/netaro" "$work/old-standalone"
rm "$work/netaro.service" "$work/netaro-agent.service" "$work/netaro-awg.service"
bash "$work/install" master 127.0.0.1:8443
cp "$work/netaro.service" "$work/before-attach.service"
cp "$work/netaro/master/panel.path" "$work/before-attach.path"
: >"$work/systemctl"
touch "$work/maintenance-busy"
reject local-agent 127.0.0.1:8443
test ! -e "$work/netaro/gateway"
test ! -s "$work/systemctl"
rm "$work/maintenance-busy"
FAIL_JOIN=before reject local-agent 127.0.0.1:8443
grep -Fxq 'join 127.0.0.1:8443' "$work/systemctl"
test ! -e "$work/netaro/gateway"
test ! -e "$work/netaro/awg-install"
ln -s "$work/before-attach.path" "$work/netaro/awg-install"
reject local-agent 127.0.0.1:8443
test -L "$work/netaro/awg-install"
cmp "$work/before-attach.path" "$work/netaro/master/panel.path"
rm "$work/netaro/awg-install"
echo old >"$work/netaro/awg-install"
FAIL_JOIN=before reject local-agent 127.0.0.1:8443
grep -Fxq old "$work/netaro/awg-install"
FAIL_JOIN=1 reject local-agent 127.0.0.1:8443
test -f "$work/netaro/gateway/agent/identity"
cmp "$work/scripts/awg-install.sh" "$work/netaro/awg-install"
mv "$work/netaro/gateway" "$work/interrupted-local"
rm "$work/netaro-agent.service" "$work/netaro-awg.service"
: >"$work/systemctl"
run_menu '2\n8443\n2\ny\n'
cmp "$work/scripts/awg-install.sh" "$work/netaro/awg-install"
run_menu '3\n'
grep -Fxq "Panel URL: https://netaro.internal:8443/$(cat "$work/netaro/master/panel.path")/login" "$work/menu-output"
cmp "$work/before-attach.service" "$work/netaro.service"
cmp "$work/before-attach.path" "$work/netaro/master/panel.path"
test -f "$work/netaro/gateway/agent/identity"
test ! -e "$work/netaro/gateway/invitation"
grep -Fxq 'join 127.0.0.1:8443' "$work/systemctl"
grep -Fxq 'enable netaro-agent.service' "$work/systemctl"
test -z "$(grep -Fx 'start netaro.service' "$work/systemctl" || true)"
echo 'clean install PASS'

assets=$work/build/release-bin
mkdir -p "$assets"
cat > "$work/bin/docker" <<'STUB'
#!/usr/bin/env bash
case "$1" in
  load) touch "$FIXTURE/$(basename "$4" .tar.gz)" ;;
  image)
    if [[ $2 == rm ]]; then rm "$FIXTURE/${3#*:}"; exit; fi
    tag=${!#}
    [[ -e $FIXTURE/${tag#*:} ]] || exit 1
    if [[ -s $FIXTURE/${tag#*:} ]]; then cat "$FIXTURE/${tag#*:}"
    else printf 'sha256:%064d\n' 0; fi ;;
  *) exit 1 ;;
esac
STUB
chmod +x "$work/bin/docker"
for n in awg xray pki egress; do
  tag=$n-amd64
  echo "$n" > "$assets/$tag.tar.gz"
  (cd "$assets"; sha256sum "$tag.tar.gz" > "$tag.sha256")
  key=$(echo "$n" | tr '[:lower:]' '[:upper:]')
  [[ $key != EGRESS ]] || key=EXIT
  printf 'amd64 NETARO_%s_IMAGE sha256:%064d\n' "$key" 0 > "$assets/$tag.ids"
done
envfile=$work/netaro/gateway/environment
echo 'EXISTING=yes' > "$envfile"
reject engines unknown
reject engines ""
touch "$work/fail-restart"
reject engines pki
test ! -e "$work/netaro/gateway/engine-images"
test ! -e "$work/pki-amd64"
test "$(cat "$envfile")" = EXISTING=yes
echo Y >"$work/apparmor-enabled"
run_menu '2\n5\n4\ny\n'
: >"$work/commands"
run_menu '2\n1\n2\n3\n3\ny\n'
run_menu '2\n4\n1\ny\n'
[[ $(cat "$work/commands") == $'engines list\nengines check\nengines update xray\nengines rollback all' ]]
grep -q 'install .*apparmor' "$work/apt-requests"
grep -q '^NETARO_XRAY_IMAGE=' "$envfile"
test ! -e "$work/pki-amd64"
if grep -Fxq 'start netaro-awg.service' "$work/systemctl"; then exit 1; fi
echo old >"$work/netaro/awg-install"
mkdir "$work/netaro/awg-status"
reject engines awg
rmdir "$work/netaro/awg-status"
grep -Fxq old "$work/netaro/awg-install"
echo previous >"$work/netaro/awg-status"
touch "$work/fail-restart"
reject engines awg
test ! -e "$work/fail-restart"
grep -Fxq old "$work/netaro/awg-install"
grep -Fxq previous "$work/netaro/awg-status"
rm "$work/module"
bash "$work/install" engines pki,awg
cmp "$work/scripts/awg-install.sh" "$work/netaro/awg-install"
grep -Fxq ready "$work/netaro/awg-status"
grep -Fxq 'start netaro-awg.service' "$work/systemctl"
# A gateway can already be running an independently upgraded Xray.
updated=$(printf 'sha256:%064d' 1)
echo "$updated" >"$work/xray-amd64"
reject engines xray
echo "NETARO_XRAY_IMAGE=$updated" >"$work/netaro/engine-pins"
reject engines xray
manifest=$work/netaro/gateway/engine-images
sed "s/^NETARO_XRAY_IMAGE=.*/NETARO_XRAY_IMAGE=$updated/" "$envfile" >"$work/new"
mv "$work/new" "$envfile"
reject engines xray
sed "s/^netaro-engine:xray-amd64 .*/netaro-engine:xray-amd64 $updated/" "$manifest" >"$work/new"
mv "$work/new" "$manifest"
unset NETARO_ENGINES
bash "$work/install" engines </dev/null
grep -Fxq "NETARO_XRAY_IMAGE=$updated" "$envfile"
grep -Fxq "netaro-engine:xray-amd64 $updated" "$manifest"
test "$(grep -c '^NETARO_.*_IMAGE=' "$envfile")" = 4
grep -Fxq 'EXISTING=yes' "$envfile"
cmp "$work/before-attach.path" "$work/netaro/master/panel.path"
grep -Fxq 'restart netaro-agent.service' "$work/systemctl"
test "$(wc -l < "$work/netaro/gateway/engine-images")" -eq 4
cp "$envfile" "$work/previous-env"
echo broken >> "$assets/awg-amd64.tar.gz"
reject engines awg
cmp "$envfile" "$work/previous-env"
echo awg > "$assets/awg-amd64.tar.gz"
mv "$work/netaro" "$work/previous-all"
rm "$work/xray-amd64"
rm "$work/netaro.service" "$work/netaro-agent.service" "$work/netaro-awg.service"
rm "$work/module"
: >"$work/systemctl"
NETARO_PANEL_CHAIN="$work/live/panel.example.org/fullchain.pem" NETARO_PANEL_KEY="$work/live/panel.example.org/privkey.pem" \
  bash "$work/install" --panel-domain vpn.example.org </dev/null >"$work/domain-install"
grep -Fxq vpn.example.org "$work/imports"
grep -Fxq "Panel URL: https://vpn.example.org/$(cat "$work/netaro/master/panel.path")/login" "$work/domain-install"
grep -Fxq 'start netaro-awg.service' "$work/systemctl"
test "$(grep -c '^NETARO_.*_IMAGE=' "$envfile")" = 4
check_scripts
echo 'engine selection PASS'
