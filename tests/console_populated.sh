#!/usr/bin/env bash
set -eu
: "${1:?Supply the original console dist directory}"
chrome=${CHROME:-google-chrome}
if [[ $(uname) == Darwin ]]; then
 chrome=${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}
fi
profile=$(mktemp -d)
"$chrome" --headless --disable-background-networking --no-first-run --no-default-browser-check --user-data-dir="$profile" --remote-debugging-port=0 --no-proxy-server --host-resolver-rules="MAP netaro.internal 127.0.0.1" about:blank >"$profile/chrome.log" 2>&1 &
pid=$!
trap 'kill "$pid" || true; wait "$pid" || true; rm -rf "$profile"' EXIT
for i in {1..50}; do test -f "$profile/DevToolsActivePort" && break; sleep .1; done
NETARO_TEST_BROWSER=$(head -1 "$profile/DevToolsActivePort")
export NETARO_TEST_BROWSER
node tests/console_populated.mjs "$1" frontend/dist "${2:-.cache/populated}"
