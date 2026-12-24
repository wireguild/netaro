#!/usr/bin/env bash
# Called by a trusted service wrapper with a fixed environment. Include this
# snippet only inside the HTTP server block for NETARO_ACME_HOST.
set -euo pipefail
umask 077
[[ $1 == "${NETARO_ACME_HOST:?}" && $1 =~ ^[a-z0-9.-]+$ ]]
dir=${NETARO_NGINX_INCLUDE_DIR:?}
root=${NETARO_ACME_WEBROOT:?}
[[ $dir == /* && -d $dir && $root =~ ^/[a-zA-Z0-9_./-]+$ && -d $root ]]
file=$dir/netaro-acme.conf
[[ ! -L $file ]]
if [[ -f $file ]]; then grep -qxF '# Netaro ACME' "$file"; fi
temp=$(mktemp -d "$dir/.netaro.XXXXXXXX")
trap 'rm -rf -- "$temp"' EXIT
if [[ -f $file ]]; then cp -p "$file" "$temp/old"; fi
printf '# Netaro ACME\nlocation ^~ /.well-known/acme-challenge/ {\n    alias %s/;\n    default_type text/plain;\n}\n' "${root%/}" > "$temp/new"
chmod 0644 "$temp/new"
mv -f "$temp/new" "$file"
if ! nginx -t || ! nginx -s reload; then
  if [[ -f $temp/old ]]; then mv -f "$temp/old" "$file"; else rm -f -- "$file"; fi
  exit 1
fi
