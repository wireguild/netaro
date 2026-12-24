#!/usr/bin/env bash
# Exercise the installer against a disposable filesystem and service manager.
set -euo pipefail
cd "$(dirname "$0")/.."
bash -n install.sh
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/bin" "$work/systemd"
export FIXTURE="$work" PATH="$work/bin:$PATH"
sed -e 's|^base=/opt/netaro$|base="$FIXTURE/netaro"|' \
    -e 's|^cli=/usr/local/bin/netaro$|cli="$FIXTURE/bin/netaro"|' \
    -e 's|^unit_dir=/etc/systemd/system$|unit_dir="$FIXTURE"|' \
    -e 's|/usr/bin/apt-get|"$FIXTURE/bin/apt-get"|g' \
    -e 's|/sys/module/apparmor/parameters/enabled|"$FIXTURE/apparmor-enabled"|g' \
    -e 's|command -v apparmor_parser|command -v "$FIXTURE/bin/apparmor_parser"|' \
    -e 's|/dev/net/tun|/dev/null|g' \
    -e 's|/run/systemd/system|"$FIXTURE/systemd"|' \
    -e 's|/var/lib/netaro|"$FIXTURE/previous"|' install.sh >"$work/install"
grep -q '^base="\$FIXTURE/netaro"$' "$work/install"
grep -q '^unit_dir="\$FIXTURE"$' "$work/install"
for tool in flock apt-cache apt-get modprobe modinfo awg curl systemctl useradd userdel runuser install id ip nft wg uname; do
  cat >"$work/bin/$tool" <<'STUB'
#!/usr/bin/env bash
case ${0##*/} in
  apt-get) echo "$*" >>"$FIXTURE/apt-requests" ;;
  uname) if [[ $1 == -m ]]; then echo x86_64; else echo Linux; fi ;;
  modinfo) test -f "$FIXTURE/module" ;;
  awg) echo "amneziawg-tools v3.1.20260812" ;;
  id) [[ $1 == -u ]] && echo 0 ;;
  systemctl)
    if [[ $* == "start netaro-awg.service" ]]; then touch "$FIXTURE/module"; fi
    if [[ $1 == restart && -f $FIXTURE/fail-restart ]]; then
      rm "$FIXTURE/fail-restart"
      exit 1
    fi
    if [[ $1 == show && $* == *User* ]]; then echo netaro
    elif [[ $1 != cat ]]; then echo "$*" >>"$FIXTURE/systemctl"
    else exit 1
    fi
    ;;
  curl) echo "https $*" >>"$FIXTURE/systemctl" ;;
  userdel) echo "userdel $*" >>"$FIXTURE/systemctl" ;;
  runuser) shift 3; exec "$@" ;;
  install) if [[ $1 == -d ]]; then mkdir -m 700 "${!#}"; else cp "$3" "$4"; chmod "$2" "$4"; fi ;;
esac
STUB
  chmod +x "$work/bin/$tool"
done
export NETARO_ENGINES=wireguard
export NETARO_BINARY="$work/fake"
cat >"$NETARO_BINARY" <<'STUB'
#!/usr/bin/env bash
case $1 in
  version) echo test ;;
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
reject master 'localhost:8443 --extra'
reject master 'localhost:99999'
reject master 127.0.0.1:80
reject standalone 127.0.0.1:80
reject agent
reject --update
mkdir "$work/previous"
reject master
rmdir "$work/previous"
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
check_scripts() {
  for script in update engines uninstall; do
    cmp "scripts/$script.sh" "$work/netaro/scripts/$script.sh"
    test -x "$work/netaro/scripts/$script.sh"
  done
  test ! -e "$work/netaro/gateway/scripts"
}
TEST_PUBLIC_IP=192.0.2.1 bash "$work/install" master >"$work/master-output"
check_scripts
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
echo invitation | bash "$work/install" agent '[2001:db8::1]:8443'
test -x "$work/netaro/awg-install"
grep -Fxq "ExecStart=$work/netaro/awg-install" "$work/netaro-awg.service"
touch "$work/module"
bash "$work/netaro/awg-install"
rm "$work/module"
grep -q ' ready$' "$work/netaro/awg-status"
if bash "$work/netaro/awg-install"; then exit 1; fi
tail -2 "$work/netaro/awg-status" | grep -q ' verify$'
tail -1 "$work/netaro/awg-status" | grep -q ' failed$'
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
bash "$work/install"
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
bash "$work/install" local-agent 127.0.0.1:8443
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
bash "$work/install" engines xray
grep -q 'install .*apparmor' "$work/apt-requests"
grep -q '^NETARO_XRAY_IMAGE=' "$envfile"
test ! -e "$work/pki-amd64"
if grep -Fxq 'start netaro-awg.service' "$work/systemctl"; then exit 1; fi
bash "$work/install" engines pki,awg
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
bash "$work/install" </dev/null
grep -Fxq 'start netaro-awg.service' "$work/systemctl"
test "$(grep -c '^NETARO_.*_IMAGE=' "$envfile")" = 4
check_scripts
echo 'engine selection PASS'
