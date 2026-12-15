#!/usr/bin/env bash

set -euo pipefail

test -f /etc/netaro-ci-guest
cd /e2e
image=$2

install_gate() (
  cd -- "$1"
  if [ ! -f data/cluster/cluster.sqlite ]; then
    install -d -m 0700 data/cluster data/bin
    sqlite3 data/cluster/cluster.sqlite \
      "CREATE TABLE documents(name TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT;
       INSERT INTO documents VALUES('cluster/role', CAST('\"slave\"' AS BLOB));"
    install -m 0755 /e2e/netaro data/bin/netaro
  fi
  # shellcheck source=/dev/null
  source <(sed -n '/^install_cluster_gate() (/,/^)/p' /e2e/installer-cluster.sh)
  install_cluster_gate
)

check_gate_at_docker_start() {
  local host_port=$1 bridge_port=${2:-$1} guard_done docker_started
  guard_done=$(systemctl show netaro-awg-gate.service -p ExecMainExitTimestampMonotonic --value)
  docker_started=$(systemctl show docker.service -p ExecMainStartTimestampMonotonic --value)
  printf 'Ingress guard completed at %s µs, Docker started at %s µs\n' "$guard_done" "$docker_started"
  (( guard_done > 0 && guard_done < docker_started ))
  nft list table inet netaro_awg_start | grep -F "udp dport $host_port drop"
  nft list table bridge netaro_awg_start | grep -F "udp dport $bridge_port drop"
}

run_reboot_phase() {
  docker run --rm --privileged --pid host --network host --no-healthcheck \
    -v /e2e:/e2e -e "NETARO_TEST_EXTERNAL_RESTART_IMAGE=$image" -e "NETARO_TEST_DAEMON_PHASE=$1" \
    -e NETARO_TEST_SQLITE_STATE=1 -e "NETARO_TEST_HOST_REBOOT=${2:-0}" --entrypoint /e2e/awg.test "$image" \
    -test.run '^TestExternalAWGEngineRestart$' -test.v -test.timeout=90s
}

case "$1" in
  install)
    export DEBIAN_FRONTEND=noninteractive
    apt=(apt-get -o Acquire::Languages=none -o Acquire::Retries=2 -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15
         -o "Acquire::http::Proxy=$3")
    "${apt[@]}" -o APT::Update::Error-Mode=any update -qq
    "${apt[@]}" install -y --no-install-recommends docker.io nftables sqlite3 curl openssl >/e2e/apt.log 2>&1 || { cat /e2e/apt.log; exit 1; }
    install -D -m 0755 /e2e/docker-compose /usr/local/lib/docker/cli-plugins/docker-compose
    modprobe tun
    systemctl enable --now nftables.service
    systemctl enable docker.service
    # Docker's package can start the daemon before nftables loads its host policy.
    systemctl restart docker.service
    ;;
  prepare)
    run_reboot_phase prepare
    install_gate /e2e/always-stopped
    ;;
  rebooted)
    check_gate_at_docker_start 52000
    run_reboot_phase verify 1
    ;;
  live-restore)
    install -d /etc/docker /e2e/live-restore
    printf '%s\n' '{"live-restore":true}' >/etc/docker/daemon.json
    systemctl reload docker.service
    for ((attempt=0; attempt<30; attempt++)); do
      [ "$(docker info --format '{{.LiveRestoreEnabled}}')" = true ] && break
      sleep 1
    done
    [ "$(docker info --format '{{.LiveRestoreEnabled}}')" = true ]

    runner=$(docker run -d --privileged --pid host --network host --no-healthcheck \
      -v /e2e:/e2e -v /e2e/docker:/usr/local/bin/docker:ro \
      -e DOCKER_HOST=unix:///proc/1/root/run/docker.sock \
      -e "NETARO_TEST_EXTERNAL_RESTART_IMAGE=$image" -e NETARO_TEST_SQLITE_STATE=1 -e NETARO_TEST_LIVE_RESTORE_DIR=/e2e/live-restore \
      --entrypoint /e2e/panel.test "$image" -test.run '^TestExternalAWGLiveRestore$' -test.v -test.timeout=150s)
    trap 'docker logs "$runner" >&2 || true; docker rm -f "$runner" >/dev/null 2>&1 || true' EXIT
    for ((attempt=0; attempt<45; attempt++)); do
      [ ! -s /e2e/live-restore/ready ] || break
      [ "$(docker inspect -f '{{.State.Running}}' "$runner")" = true ] || exit 1
      sleep 1
    done
    install_gate "$(cat /e2e/live-restore/ready)"
    prior=$(systemctl show docker.service -p MainPID --value)
    systemctl restart docker.service
    current=$(systemctl show docker.service -p MainPID --value)
    printf 'Docker PID changed from %s to %s\n' "$prior" "$current"
    [ "$prior" != "$current" ]
    [ "$(docker info --format '{{.LiveRestoreEnabled}}')" = true ]
    check_gate_at_docker_start 51822 51820
    touch /e2e/live-restore/restarted
    [ "$(docker wait "$runner")" = 0 ]
    ;;
  managed-*)
    trap 'docker logs --tail 10 amnezia-awg2 >&2 || true; docker logs --tail 10 netaro >&2 || true' ERR
    bash /e2e/managed_vpn_guest.sh "$1" "$image" "$3"
    ;;
  *) exit 2 ;;
esac
