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
  # A previous rollback may have restored the binary before being interrupted.
  if [[ ! stage/previous -ef netaro ]]; then
    ln -f stage/previous stage/restore
    mv -f stage/restore netaro
  fi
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
  [[ $plan =~ ^[0-9a-f-]{36}$ && $digest =~ ^[0-9a-f]{64}$ && -n $tag && ${#tag} -le 64 && $tag != *[!a-zA-Z0-9.-]* ]] || exit 0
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
