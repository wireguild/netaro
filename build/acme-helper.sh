#!/usr/bin/env bash
# Install outside the writable state directory. No script paths come from HTTP.
set -euo pipefail
umask 077
action=$1 mode=$2 host=$3 token=$4 value=$5
[[ $host == "${NETARO_ACME_HOST:?}" && $host =~ ^[a-z0-9.-]+$ && $token =~ ^[A-Za-z0-9_-]+$ ]]
case "$action" in present|cleanup) ;; *) exit 2 ;; esac
case "$mode" in
  http-01)
    root=${NETARO_ACME_WEBROOT:?}
    [[ $root == /* && -d $root && $value =~ ^[A-Za-z0-9_.-]+$ ]]
    if [[ $action == present ]]; then
      tmp=$(mktemp "$root/.challenge.XXXXXXXX")
      trap 'rm -f -- "$tmp"' EXIT
      printf %s "$value" > "$tmp"
      chmod 0644 "$tmp"
      mv -f -- "$tmp" "$root/$token"
    else
      rm -f -- "$root/$token"
    fi
    ;;
  dns-01)
    [[ $value =~ ^[A-Za-z0-9_-]+$ ]]
    operation=delete
    if [[ $action == present ]]; then operation=add; fi
    {
      printf 'server %s\n' "${NETARO_DNS_SERVER:?}"
      if [[ $operation == add ]]; then
        printf 'update add _acme-challenge.%s. 60 TXT "%s"\n' "$host" "$value"
      else
        printf 'update delete _acme-challenge.%s. TXT "%s"\n' "$host" "$value"
      fi
      printf 'send\n'
    } | nsupdate -k "${NETARO_DNS_KEY:?}"
    if [[ $action == present ]]; then sleep 20; fi
    ;;
  *) exit 2 ;;
esac
