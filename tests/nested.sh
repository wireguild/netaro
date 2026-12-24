#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
engine=$(docker run --rm -d --privileged --network none --entrypoint sh docker:29.4.0-dind -ec '
  while :; do
    dockerd --host=unix:///var/run/docker.sock --storage-driver=vfs --bridge=none --iptables=false &
    wait "$!" || true
  done')
trap 'docker stop -t 2 "$engine" >/dev/null' EXIT
inside(){ docker exec "$engine" "$@"; }
ready(){
    local pid
    for ((i=0;i<60;i++)); do
        if pid=$(inside cat /run/docker.pid 2>/dev/null) && [[ $pid != "${1:-}" ]] && inside docker info >/dev/null 2>&1; then return; fi
        sleep .5
    done
    docker logs --tail 10 "$engine"
    exit 1
}
ready
docker cp bin/netaro-test "$engine:/check"
docker save netaro-phase0 netaro-local:awg | docker exec -i "$engine" docker load
image=$(inside docker image inspect netaro-local:awg -f '{{.Id}}')
inside docker image inspect netaro-local:awg --format '{{.Id}} {{.Os}}/{{.Architecture}}'
docker image inspect netaro-local:awg --format '{{.Id}} {{.Os}}/{{.Architecture}}'
for phase in before after; do
    if [[ $phase == after ]]; then
        pid=$(inside cat /run/docker.pid)
        inside kill -TERM "$pid"
        ready "$pid"
    fi
    inside docker run -d --rm --name gw --network host --cap-add NET_ADMIN netaro-phase0 sleep 90
    inside env NETARO_NESTED="$phase" NETARO_AWG_IMAGE="$image" /check -test.v -test.run TestNested
done
