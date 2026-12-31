#!/usr/bin/env bash
# shellcheck disable=SC2016
# Exercise the installed updater without root, Docker or a live release.
set -euo pipefail
cd "$(dirname "$0")/.."
export FIXTURE
FIXTURE=$(mktemp -d "${TMPDIR:-/tmp}/netaro.XXXXXXXXXX")
trap 'rm -rf -- "$FIXTURE"' EXIT
cp scripts/awg-install.sh "$FIXTURE/helper"
cd "$FIXTURE"
base=$FIXTURE/netaro-host
gateway=$base/gateway
assets=netaro/build/release-bin
mkdir -p netaro/scripts "$base/scripts" "$base/master" "$gateway/agent" "$assets" bin
for name in update engines uninstall; do
  echo "# old $name" >"$base/scripts/$name.sh"
  echo "# new $name" >"netaro/scripts/$name.sh"
done
echo '# old installer' >"$base/install.sh"
echo '# new installer' >netaro/install.sh
cp "$OLDPWD/scripts/promote.sh" netaro/scripts/
touch "$base/master/identity" "$gateway/agent/identity" "$base/promote" "$gateway/promote"
echo old >"$base/netaro"
chmod 755 "$base/netaro"
cp "$base/netaro" "$gateway/netaro"
# Both services previously installed a binary through the panel.
old_sum=$(sha256sum "$base/netaro")
for home in "$base" "$gateway"; do
  mkdir "$home/stage"
  echo "${old_sum%% *}" >"$home/stage/installed"
done
sed -e 's|^base=/opt/netaro$|base=$FIXTURE/netaro-host|' \
    -e 's|^export PATH=.*|export PATH=$FIXTURE/bin:$PATH|' \
    -e 's|^\[\[ $EUID .*|:|' \
    "$OLDPWD/scripts/update.sh" >update
sed -e 's|/etc/systemd/system/netaro-awg.service|$FIXTURE/netaro-awg.service|' \
    -e 's|^setup=/usr/local/bin/netaro-setup$|setup=$FIXTURE/bin/netaro-setup|' \
    -e 's|"/proc/$pid/exe"|"$pid"|' -e 's/^sleep 3$/:/' \
    "$OLDPWD/scripts/apply-update.sh" >netaro/scripts/apply-update.sh
grep -Fqx 'base=$FIXTURE/netaro-host' update
cat >bin/stub <<'STUB'
#!/usr/bin/env bash
set -eu
cd "$FIXTURE"
case ${0##*/} in
  uname) echo x86_64 ;;
  flock) exit 0 ;;
  modinfo) test -f module ;;
  modprobe) exit 0 ;;
  awg) test -f tools && echo "amneziawg-tools v$(cat tools)" ;;
  git)
    echo "${!#}" >ref
    printf '%040d\t%s\n' 1 "${!#}" ;;
  curl)
    if [[ ${!#} == *codeload* ]]; then cp source.tar.gz "$8"; exit; fi
    echo "${!#}" >>downloads
    case ${!#} in *.sha256) cp release.sha256 "$8" ;; *) cp release "$8" ;; esac ;;
  systemctl)
    case $1 in
      start)
        [[ $2 == netaro-awg.service ]]
        echo repair >>repairs
        touch module; echo 3.1.20260812 >tools ;;
      restart)
        echo "$2" >>restarts
        if [[ -f fail-single || ( $2 == netaro-agent.service && -f fail ) ]]; then rm -f fail fail-single; exit 1; fi ;;
      show)
        if [[ ${!#} == netaro-agent.service ]]; then echo "$FIXTURE/netaro-host/gateway/netaro"
        else echo "$FIXTURE/netaro-host/netaro"; fi ;;
    esac ;;
  docker)
    case $1 in
      buildx)
        grep -q '^refs/heads/' ref
        for arg in "$@"; do
          if [[ $arg == type=local,dest=* ]]; then cp valid "${arg#*=local,dest=}/netaro"; fi
        done
        echo "$*" >build ;;
      image) cat image ;;
      load) cp new-id image ;;
      tag) echo "$2" >image ;;
      *) exit 1 ;;
    esac ;;
esac
STUB
chmod +x bin/stub
for cmd in uname flock curl git systemctl docker modinfo modprobe awg; do ln -s stub "bin/$cmd"; done
old=sha256:$(printf '%064d' 1)
new=sha256:$(printf '%064d' 2)
echo "$old" >image
echo "$new" >new-id
echo "netaro-engine:pki-amd64 $old" >"$gateway/engine-images"
printf 'OTHER=keep\nNETARO_PKI_IMAGE=%s\n' "$old" >"$gateway/environment"
echo "amd64 NETARO_PKI_IMAGE $new" >"$assets/pki-amd64.ids"
touch "$assets/pki-amd64.tar.gz"
cat >"$assets/netaro-linux-amd64" <<'STUB'
#!/usr/bin/env bash
set -eu
case $1 in
  version) echo v1.0.0-rc.4 ;;
  update-release)
    echo "$2" >channel-check
    if [[ ! -f no-update ]]; then echo v1.0.0-rc.4; fi ;;
  update|engines|uninstall)
    [[ $2 == --help && ! -e incompatible ]] || exit 1
    if [[ ! -e "empty-$1" ]]; then echo "Usage: netaro $1"; fi ;;
  check-engines)
    [[ $# == 1 ]] || [[ $# == 2 && $2 == NETARO_PKI_IMAGE && $NETARO_PKI_IMAGE == sha256:$(printf '%064d' 2) ]] ;;
  *) exit 1 ;;
esac
STUB
pack() {
  tar -czf release netaro/build/release-bin netaro/scripts netaro/install.sh
  sha256sum release >release.sha256
}
reject() {
  if bash update release; then echo 'Expected rejection' >&2; exit 1; fi
  for name in update engines uninstall; do grep -qx "# old $name" "$base/scripts/$name.sh"; done
  grep -qx '# old installer' "$base/install.sh"
  [[ ! -L bin/netaro-setup ]]
  grep -qx old "$base/netaro"
  grep -qx old "$gateway/netaro"
  for home in "$base" "$gateway"; do
    grep -Fxq "${old_sum%% *}" "$home/stage/installed"
  done
  [[ ! -s $gateway/promote ]]
  grep -qx "NETARO_PKI_IMAGE=$old" "$gateway/environment"
  grep -qx "netaro-engine:pki-amd64 $old" "$gateway/engine-images"
  grep -qx "$old" image
}
mv netaro/scripts/apply-update.sh apply
pack
reject
echo 'true' >netaro/scripts/apply-update.sh
pack
reject
mv apply netaro/scripts/apply-update.sh
echo 'echo applied >>applications' >> netaro/scripts/apply-update.sh
pack
echo corrupt >>release
reject
mv netaro/scripts/uninstall.sh missing
pack
reject
echo 'if then' >netaro/scripts/uninstall.sh
pack
reject
mv missing netaro/scripts/uninstall.sh
cp "$assets/netaro-linux-amd64" valid
echo 'exit 1' >>"$assets/netaro-linux-amd64"
sed 's/version) echo v1.0.0-rc.4/version) echo v1.0.0-rc.4; exit 0/' "$assets/netaro-linux-amd64" >broken
mv broken "$assets/netaro-linux-amd64"
pack
reject
[[ ! -e restarts ]]
cp valid "$assets/netaro-linux-amd64"
pack
touch empty-engines
reject
rm empty-engines
[[ ! -e restarts ]]
touch fail
reject
[[ $(wc -l <restarts) -eq 4 ]]
before=$(wc -l <restarts)
bash update release
[[ $(wc -l <restarts) -eq $((before + 2)) ]]
[[ $(wc -l <applications) -eq 1 ]]
for name in update engines uninstall; do
  cmp "$base/scripts/$name.sh" "netaro/scripts/$name.sh"
  test -x "$base/scripts/$name.sh"
done
cmp netaro/install.sh "$base/install.sh"
[[ -x $base/install.sh && $(readlink bin/netaro-setup) == "$base/install.sh" ]]
cmp valid "$base/netaro"
cmp valid "$gateway/netaro"
new_sum=$(sha256sum valid)
for home in "$base" "$gateway"; do
  grep -Fxq "${new_sum%% *}" "$home/stage/installed"
done
cmp netaro/scripts/promote.sh "$gateway/promote"
test -x "$gateway/promote"
grep -qx OTHER=keep "$gateway/environment"
grep -qx "NETARO_PKI_IMAGE=$new" "$gateway/environment"
grep -qx "netaro-engine:pki-amd64 $new" "$gateway/engine-images"
grep -qx "$new" image
mkdir src
cp -R netaro/scripts netaro/install.sh src/
echo '# branch' >>src/install.sh
echo '# branch' >>src/scripts/update.sh
echo 'touch branch-applied' >>src/scripts/apply-update.sh
tar -czf source.tar.gz src
[[ $(bash update channel) == stable ]]
echo unstable >"$base/update-channel"
[[ $(bash update channel) == unstable:master ]]
grep -Fxq unstable:master "$base/update-channel"
bash update
grep -Fxq refs/heads/master ref
rm ref branch-applied
if bash update channel unstable:feature; then exit 1; fi
if bash update channel stable master; then exit 1; fi
[[ $(bash update channel unstable master) == unstable:master ]]
[[ $(bash update channel unstable) == unstable ]]
[[ $(bash update channel) == unstable ]]
bash update
grep -qx unstable channel-check
grep -Fxq 'https://github.com/wireguild/netaro/releases/download/v1.0.0-rc.4/netaro.tar.gz' downloads
[[ ! -e ref ]]
touch no-update
before=$(wc -l <downloads)
bash update stable
grep -qx stable channel-check
[[ $(wc -l <downloads) == "$before" ]]
rm no-update
bash update channel unstable feature/review
touch incompatible
before=$(wc -l <restarts)
if bash update unstable master; then exit 1; fi
[[ $(wc -l <restarts) == "$before" ]]
cmp "$base/scripts/update.sh" netaro/scripts/update.sh
rm incompatible
bash update
test -f branch-applied
cmp "$base/scripts/update.sh" src/scripts/update.sh
cmp "$base/install.sh" src/install.sh
grep -qx refs/heads/feature/review ref
grep -q "ENGINE_PINS=NETARO_PKI_IMAGE=$new" build
bash update unstable master
grep -qx refs/heads/master ref
[[ $(bash update channel) == unstable:feature/review ]]
if bash update unstable ../invalid; then exit 1; fi
bash update channel stable
mv "$gateway" standalone-agent
bash update
mv "$base" master-only
mv standalone-agent "$base"
bash update release
rm "$base/environment" "$base/engine-images"
bash update release
[[ ! -e $base/environment ]]
# An extracted updater can migrate a binary-only installation.
mv "$base/scripts" saved-scripts
(cd netaro && tar -czf ../release build/release-bin scripts install.sh)
sha256sum release >release.sha256
bash update release
for name in update engines uninstall; do cmp "$base/scripts/$name.sh" "netaro/scripts/$name.sh"; done
# A loaded driver without a file, and a missing CLI, each require repair.
cp helper netaro/scripts/awg-install.sh
echo old-helper >"$base/awg-install"
touch tools
chmod +x "$base/awg-install"
sed 's/NETARO_PKI_IMAGE/NETARO_AWG_IMAGE/g' valid >"$assets/netaro-linux-amd64"
echo "amd64 NETARO_AWG_IMAGE $new" >"$assets/awg-amd64.ids"
echo "NETARO_AWG_IMAGE=$new" >"$base/environment"
echo "netaro-engine:awg-amd64 $new" >"$base/engine-images"
pack
touch fail-single
if bash update release; then exit 1; fi
grep -qx old-helper "$base/awg-install"
bash update release
cmp helper "$base/awg-install"
test -e module
rm tools "$base/awg-install"
touch netaro-awg.service
bash update release
cmp helper "$base/awg-install"
test -e tools
bash update release
[[ $(wc -l <repairs) -eq 2 ]]
echo 3.1.20260101 >tools
bash update release
grep -qx 3.1.20260812 tools
echo 3.1.20261201 >tools
bash update release
grep -qx 3.1.20261201 tools
[[ $(wc -l <repairs) -eq 3 ]]
echo 'Update scenarios passed.'
