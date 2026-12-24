#!/usr/bin/env bash
# Disposable browser test. The browser only connects to the test master.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
chrome=${CHROME:-google-chrome}
if [[ $(uname) == Darwin ]]; then
 chrome=${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}
fi
m=ui-master-$$
a=ui-gateway-$$
d=$(mktemp -d)
cleanup(){
 if [[ -n ${pid:-} ]]; then
   kill "$pid" 2>/dev/null || true
   wait "$pid" || true
 fi
 rm -rf -- "$d"
 docker rm -f "$m" "$a" >/dev/null
 docker network rm "$m" >/dev/null
}
docker network create "$m" >/dev/null
trap cleanup EXIT
docker run --name "$m" --network "$m" -p 127.0.0.1::8443 --tmpfs /tmp --entrypoint sleep -d "${1:-netaro:ci}" 600 >/dev/null
docker run --name "$a" --network "$m" --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 -d netaro-phase0 sleep 600 >/dev/null
docker cp "$m:/usr/bin/netaro" "$d/netaro"
docker cp "$d/netaro" "$a:/usr/bin/netaro"
docker exec "$m" netaro init /tmp/master >"$d/admin.password"
docker exec "$m" netaro backup-key /tmp/key
export NETARO_TEST_BUNDLE=yes
docker exec -d -e NETARO_BACKUP_KEY_FILE=/tmp/key "$m" netaro master /tmp/master :8443
docker exec "$m" cat /tmp/master/master.pem >"$d/master.pem"
docker exec "$m" timeout 10 sh -c 'until nc -w 1 127.0.0.1 8443 </dev/null; do sleep .1; done'
export NETARO_TEST_WG=yes
export NETARO_DISPOSABLE=yes
NETARO_TEST_PORT=$(docker port "$m" 8443/tcp | cut -d: -f2)
NETARO_TEST_PATH=$(docker exec "$m" cat /tmp/master/panel.path)
export NETARO_TEST_PATH NETARO_TEST_PORT
dir=$d
profile="$d/profile"
export NETARO_TEST_PASSWORD=$dir/admin.password
pin=$(openssl x509 -in "$dir/master.pem" -pubkey -noout | openssl pkey -pubin -outform DER | openssl dgst -sha256 -binary | openssl base64 -A)
"$chrome" --headless --disable-background-networking --no-first-run --no-default-browser-check --user-data-dir="$profile" --remote-debugging-port=0 --no-proxy-server --host-resolver-rules="MAP netaro.internal 127.0.0.1" --ignore-certificate-errors-spki-list="$pin" about:blank >"$d/test-chrome.log" 2>&1 &
pid=$!
for _ in {1..50}; do test -f "$profile/DevToolsActivePort" && break; sleep .1; done
NETARO_TEST_BROWSER=$(head -1 "$profile/DevToolsActivePort")
export NETARO_TEST_BROWSER
NETARO_EMPTY_MASTER=yes node tests/console_browser.mjs
docker exec "$m" netaro invite /tmp/master | docker exec -i "$a" netaro join /tmp/agent "$m:8443"
docker exec "$m" cat /tmp/key | docker exec -i "$a" sh -ec 'umask 077; cat >/tmp/key'
docker exec -d -e NETARO_BACKUP_KEY_FILE=/tmp/key -e NETARO_SHARE_BACKUP=yes "$a" netaro agent /tmp/agent "$m:8443"
node tests/console_browser.mjs
