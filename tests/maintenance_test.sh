#!/usr/bin/env bash
# Run the real CLI and scripts only inside a disposable, offline Linux container.
set -euo pipefail
cd "$(dirname "$0")/.."
binary=${1:?Pass a Linux Netaro binary for the Docker host architecture}
docker run --rm -i --network none \
  -v "$PWD/scripts:/bundle/scripts:ro" -v "$PWD/install.sh:/bundle/install.sh:ro" \
  -v "$binary:/bundle/netaro:ro" debian:bookworm-slim bash -seu <<'CONTAINER'
set -o pipefail
mkdir -p /run/systemd/system /etc/systemd/system
cat >/usr/local/bin/systemctl <<'STUB'
#!/bin/bash
case $1 in
  cat) exit 1 ;;
  restart)
    if [[ -e /fail ]]; then rm /fail; exit 1; fi
    if [[ -f /pid ]]; then kill "$(cat /pid)" || true; fi
    /opt/netaro/netaro demo 18443 </dev/null >/dev/null 2>&1 9>&- &
    echo "$!" > /pid ;;
  show) cat /pid ;;
  stop) if [[ -f /pid ]]; then kill "$(cat /pid)" || true; rm /pid; fi ;;
esac
STUB
chmod 755 /usr/local/bin/systemctl
export NETARO_BINARY=/bundle/netaro
install_master() { bash /bundle/install.sh master 127.0.0.1:18443 >/dev/null; }
install_master
base=/opt/netaro
setup=/usr/local/bin/netaro-setup
[[ $(readlink "$setup") == "$base/install.sh" && $(stat -c '%u:%a' "$base/install.sh") == 0:755 ]]
cmp "$setup" /bundle/install.sh
printf '0\n' | script -qec 'unset NETARO_BINARY; netaro-setup' /dev/null > /menu
grep -q Maintenance /menu
for cmd in engines update uninstall; do
  file=$base/scripts/$cmd.sh
  [[ $(stat -c '%u:%a' "$file") == 0:755 ]]
  cmp "$file" "/bundle/scripts/$cmd.sh"
  netaro "$cmd" --help | grep -q "netaro $cmd"
done
[[ $(netaro update channel) == stable ]]
[[ $(netaro update channel unstable feature/review) == unstable:feature/review ]]
if netaro update channel unstable ../bad; then exit 1; fi
[[ $(netaro update channel) == unstable:feature/review ]]
cp "$base/master/panel.path" /panel-path
file=$base/scripts/engines.sh
mv "$file" /original
if netaro engines --help; then exit 1; fi
ln -s /original "$file"
if netaro engines --help; then exit 1; fi
mv -f /original "$file"
chmod 0777 "$file"
if netaro engines --help; then exit 1; fi
chmod 0755 "$file"
# A replacement script must take effect without rebuilding the CLI.
echo 'printf "%s\n" "$@"' >"$file"
[[ $(netaro engines 'two words' '; false') == $'two words\n; false' ]]
case $(uname -m) in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; *) exit 1 ;; esac
mkdir -p /release/netaro/build/release-bin
cp /bundle/netaro "/release/netaro/build/release-bin/netaro-linux-$arch"
cp -R /bundle/scripts /bundle/install.sh /release/netaro/
echo '# next release' >>/release/netaro/install.sh
# Only the target package knows about this new installation step.
echo 'echo applied >>/applied' >>/release/netaro/scripts/apply-update.sh
echo '# next release' >>/release/netaro/scripts/update.sh
tar -czf release.tar.gz -C /release netaro
sha256sum release.tar.gz > release.tar.gz.sha256
touch /fail
if netaro update ./release.tar.gz; then exit 1; fi
[[ ! -e /fail && $(netaro engines rollback) == rollback ]]
cmp "$setup" /bundle/install.sh
rm "$setup" "$base/install.sh"
netaro update ./release.tar.gz
cmp "$setup" /release/netaro/install.sh
[[ $(cat /applied) == applied ]]
cmp "$base/scripts/update.sh" /release/netaro/scripts/update.sh
cmp "$file" /bundle/scripts/engines.sh
netaro engines --help
# The verified release updater also works when the previous CLI had no scripts.
mv "$base/scripts" /old-scripts
bash -p /bundle/scripts/update.sh ./release.tar.gz
for cmd in engines update uninstall; do
  cmp "$base/scripts/$cmd.sh" "/release/netaro/scripts/$cmd.sh"
  netaro "$cmd" --help
done
cmp /panel-path "$base/master/panel.path"
[[ $(netaro update channel) == unstable:feature/review ]]
if netaro uninstall <<<NO; then exit 1; fi
netaro uninstall --yes
[[ ! -e $base && ! -L $setup && ! -L /usr/local/bin/netaro && ! -e /etc/systemd/system/netaro.service ]]
ln -s /unrelated "$setup"
install_master
netaro update --help
netaro uninstall --yes
[[ $(readlink "$setup") == /unrelated ]]
echo 'Maintenance CLI PASS'
CONTAINER
