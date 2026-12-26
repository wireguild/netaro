#!/usr/bin/env bash
# Run the actual systemd hooks in an isolated installation, without a daemon.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d "${TMPDIR:-/tmp}/netaro.XXXXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
sed 's/i<90/i<1/;s/sleep 1/sleep 0/' scripts/promote.sh >"$work/promote"
cd "$work"
mkdir stage
chmod +x promote
cat >netaro <<'BIN'
#!/bin/sh
if [ "$1" = agent-schema ]; then echo 2; else echo v1.0; fi
BIN
chmod +x netaro
plan=00000000-0000-7000-8000-000000000001
prepare(){
  local target=${2:-v1.1}
  sed "s/v1.0/$target/;s/echo 2/echo $1/" netaro > stage/pull
  digest=$(sha256sum stage/pull)
  echo "$plan ${digest%% *} $target" >stage/request
}
prepare 3
./promote agent
[[ -e stage/incompatible && $(./netaro version) == v1.0 ]]
prepare 2
echo changed >>stage/pull
./promote agent
[[ ! -e stage/trial && $(./netaro version) == v1.0 ]]
echo old >stage/installed
prepare 2
./promote agent
[[ -e stage/trial && $(./netaro version) == v1.1 ]]
if ./promote verify; then exit 1; fi
./promote agent
[[ -e stage/rollback && $(./netaro version) == v1.0 && $(cat stage/installed) == old ]]
# A restart can interrupt rollback after restoring the binary but before
# restoring the digest and moving the trial marker.
mv stage/rollback stage/trial
echo interrupted >stage/installed
./promote agent
[[ -e stage/rollback && ! -e stage/trial && $(cat stage/installed) == old ]]
# The restored executable and previous are hard links to the same file.
mkdir agent
cp netaro stage/netaro
manual=$(sha256sum stage/netaro)
echo "${manual%% *}" >stage/sha256
mkdir "agent/activate-${manual%% *}"
./promote agent
[[ ! -e stage/netaro && $(cat stage/installed) == "${manual%% *}" ]]
prepare 2 v1.1.0-rc.4
./promote agent
mv stage/trial stage/healthy
./promote verify
./promote agent
[[ $(./netaro version) == v1.1.0-rc.4 && $(cat stage/installed) == "${digest%% *}" ]]
