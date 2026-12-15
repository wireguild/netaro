#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
image=${1:-netaro:ci}
dind_image=docker:29.4.0-dind
test_dir=$(mktemp -d)
engine=""
cleanup() {
  if [ -n "$engine" ]; then docker rm -fv "$engine" >/dev/null 2>&1 || true; fi
  rm -rf -- "$test_dir"
}
trap cleanup EXIT

arch=$(docker image inspect --format '{{.Architecture}}' "$image")
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -o "$test_dir/panel.test" ./internal/panel
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -c -o "$test_dir/awg.test" ./internal/awg

engine=$(docker run --rm -d --privileged --network none \
  --volume /e2e --entrypoint /bin/sh "$dind_image" -ec '
  while :; do
    dockerd --host=unix:///var/run/docker.sock --storage-driver=vfs &
    wait "$!" || true
  done')
docker cp "$test_dir/." "$engine:/e2e/"
wait_engine() {
  local prior=${1:-} pid attempt
  for ((attempt=0; attempt<45; attempt++)); do
    if pid=$(docker exec "$engine" cat /run/docker.pid 2>/dev/null) &&
       [ "$pid" != "$prior" ] && docker exec "$engine" docker info >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  docker logs "$engine" >&2
  return 1
}
wait_engine
docker save "$image" | docker exec -i "$engine" docker load
docker exec "$engine" docker run --rm --privileged --pid host --network host --no-healthcheck \
  --volume /e2e:/e2e --volume /var/run/docker.sock:/var/run/docker.sock \
  --volume /usr/local/bin/docker:/usr/local/bin/docker:ro \
  --env "NETARO_TEST_EXTERNAL_RESTART_IMAGE=$image" --entrypoint /e2e/panel.test "$image" \
  -test.run '^TestExternalAWG(SQLite)?CrashWaitsForRouting$' -test.v -test.timeout=180s

run_daemon_phase() {
  docker exec "$engine" docker run --rm --privileged --pid host --network host --no-healthcheck \
    --volume /e2e:/e2e --env "NETARO_TEST_EXTERNAL_RESTART_IMAGE=$image" \
    --env "NETARO_TEST_DAEMON_PHASE=$1" --entrypoint /e2e/awg.test "$image" \
    -test.run '^TestExternalAWGEngineRestart$' -test.v -test.timeout=90s
}
run_daemon_phase prepare
prior=$(docker exec "$engine" cat /run/docker.pid)
docker exec "$engine" kill -TERM "$prior"
wait_engine "$prior"
run_daemon_phase verify
