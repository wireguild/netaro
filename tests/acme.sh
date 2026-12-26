#!/usr/bin/env bash
# Exercise challenge publication and proxy rollback without modifying the host.
set -euo pipefail
tmp=$(mktemp -d "${TMPDIR:-/tmp}/netaro.XXXXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
export NETARO_ACME_HOST=panel.example.org NETARO_ACME_WEBROOT=$tmp NETARO_NGINX_INCLUDE_DIR=$tmp
export NETARO_DNS_SERVER=ns.example.org NETARO_DNS_KEY=$tmp/key
export PATH="$tmp:$PATH"
cat > "$tmp/nginx" <<'STUB'
#!/bin/sh
test "${FAIL:-}" != "$1"
STUB
cat > "$tmp/nsupdate" <<'STUB'
#!/bin/sh
cat >> "$NETARO_ACME_WEBROOT/updates"
STUB
printf '#!/bin/sh\nexit 0\n' > "$tmp/sleep"
chmod 0755 "$tmp/nginx" "$tmp/nsupdate" "$tmp/sleep"
for method in http-01 dns-01; do
  build/acme-helper.sh present "$method" "$NETARO_ACME_HOST" token proof
  if [[ $method == http-01 ]]; then test "$(cat "$tmp/token")" = proof; fi
  build/acme-helper.sh cleanup "$method" "$NETARO_ACME_HOST" token proof
  test ! -f "$tmp/token"
done
grep -q 'update add _acme-challenge.panel.example.org. 60 TXT "proof"' "$tmp/updates"
grep -q 'update delete _acme-challenge.panel.example.org. TXT "proof"' "$tmp/updates"
if build/acme-helper.sh present http-01 other.example.org token proof; then exit 1; fi
build/acme-nginx.sh "$NETARO_ACME_HOST"
grep -q 'acme-challenge/' "$tmp/netaro-acme.conf"
echo '# previous' >> "$tmp/netaro-acme.conf"
for flag in -t -s; do
  if FAIL=$flag build/acme-nginx.sh "$NETARO_ACME_HOST"; then exit 1; fi
  grep -q previous "$tmp/netaro-acme.conf"
done
echo 'ACME helpers PASS'
