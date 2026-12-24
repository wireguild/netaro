#!/usr/bin/env bash
# Verify the shipped binary with no network or access to the Docker socket.
set -euo pipefail
cd "$(dirname "$0")/.."
name=netaro-control-$$
image=${1:-netaro:ci}
docker run -d --rm --name "$name" --network none --no-healthcheck --tmpfs /tmp:mode=1777 \
    --entrypoint sleep "$image" 90 >/dev/null
trap 'docker stop -t 1 "$name" >/dev/null' EXIT
master() { docker exec -u 10001 "$name" netaro "$@"; }
master init /tmp/master
master backup-key /tmp/key
master backup master /tmp/master /tmp/key /tmp/master.bin
report=$(master recover /tmp/restore /tmp/key /tmp/master.bin)
grep -Fxq 'complete=true' <<<"$report"
version=$(docker exec "$name" netaro version)
if [[ $version != '(devel)' && $version != unknown ]]; then
    grep -Fq "release=$version " <<<"$report"
fi
docker exec -du 10001 "$name" netaro master /tmp/master 127.0.0.1:8443
docker exec "$name" timeout 10 sh -c 'until nc -w 1 127.0.0.1 8443 </dev/null; do sleep .1; done'
master invite /tmp/master | docker exec -i -u 10002 "$name" netaro join /tmp/agent 127.0.0.1:8443
docker exec -u 10001 "$name" sh -ec 'test ! -r /tmp/agent/identity; test ! -r /var/run/docker.sock; test -r /tmp/master/master.sqlite'
docker exec -u 10002 "$name" sh -ec 'test ! -r /tmp/master/identity; test -r /tmp/agent/gateway.sqlite'
echo "backup, registration and role isolation PASS"
