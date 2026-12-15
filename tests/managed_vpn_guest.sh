#!/usr/bin/env bash

set -euo pipefail

test -f /etc/netaro-ci-guest
install -d -m 0700 /e2e/managed
cd /e2e/managed
manager_image=$2
vpn_image=$3
export NETARO_AWG_PORT=52100
cluster_compose() { docker compose -f build/compose.yml --project-directory . -f override.yml "$@"; }
admin() { /e2e/netaro cluster "$@" --data master; }
master_healthy() { curl --cacert master.crt -fsS https://127.0.0.1:18443/healthz >/dev/null 2>&1; }

probe_vpn() {
  local profile=${1:-client.conf} expected=allowed
  if [[ $profile == restricted.conf ]]; then expected=blocked; fi
  docker run --rm -i --network host \
    --cap-add NET_ADMIN --device /dev/net/tun --tmpfs /run --entrypoint bash "$vpn_image" -ec '
      umask 077
      awk "/^DNS[[:space:]]*=/ {next} {print} /^\[Interface\]$/ {print \"Table = off\"}" >/run/awgc0.conf
      printf "go\n" >/run/awgc0.netaro-engine
      trap "awg-quick down /run/awgc0.conf" EXIT
      awg-quick up /run/awgc0.conf
      ip -4 route replace "$1/32" dev awgc0
      for i in {1..25}; do
        if ping -n -c1 -W1 "$1"; then
          test "$2" = allowed
          awg show awgc0 latest-handshakes | awk "\$2 > 0 {ok=1} END {exit !ok}"
          exit
        fi
        if [ "$2" = blocked ] && [ "$i" -ge 3 ]; then
          awg show awgc0 latest-handshakes | awk "\$2 > 0 {ok=1} END {exit !ok}"
          exit
        fi
      done
      exit 1
    ' client 10.8.1.1 "$expected" <"$profile"
}

case "$1" in
  managed-prepare)
    install -D -m 0755 /e2e/netaro data/bin/netaro
    install -D -m 0644 /e2e/compose.yml ./build/compose.yml
    printf 'DATA_DIR=/data/runtime\nPUBLIC_HOST=127.0.0.1\nRECONCILE_INTERVAL=1\n' >netaro.conf
    cat >override.yml <<EOF
services:
  vpn:
    image: $manager_image
    volumes:
      - /e2e/netaro:/usr/bin/netaro:ro
  awg:
    image: $vpn_image
EOF
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=127.0.0.1 \
      -addext subjectAltName=IP:127.0.0.1 -keyout master.key -out master.crt >/dev/null 2>&1
    printf 'temporary test password\n' | admin init-master --password-file - --recovery-key /e2e/master.recovery
    /e2e/netaro cluster master --data master --listen 127.0.0.1:18443 --tls-cert master.crt --tls-key master.key >master.log 2>&1 &
    master_pid=$!
    trap 'kill "$master_pid" 2>/dev/null || true' EXIT
    # The guest clock can step back during boot. Allow a small margin past
    # NotBefore before consuming the single-use invitation.
    for ((attempt=0; attempt<40; attempt++)); do
      if openssl verify -attime "$(($(date +%s) - 2))" -CAfile master.crt master.crt >/dev/null 2>&1 &&
        master_healthy; then
        break
      fi
      sleep .25
    done
    if ((attempt == 40)); then
      echo "Master TLS health check timed out" >&2
      exit 1
    fi
    admin invite --name linux-reboot | data/bin/netaro cluster enroll --data data/cluster \
      --master https://127.0.0.1:18443 --ca master.crt
    data/bin/netaro cluster init-vpn --data data/cluster --node-db data/node.sqlite --port "$NETARO_AWG_PORT"
    # shellcheck source=/dev/null
    source <(sed -n -e '/^install_cluster_gate() (/,/^)/p' -e '/^start_managed_vpn() {/,/^}/p' /e2e/installer-cluster.sh)
    install_cluster_gate
    systemctl start netaro-awg-gate.service
    # A manager can check in before AWG is ready to accept the first client.
    start_managed_vpn
    cluster_compose up -d --no-build vpn
    panel_path=$(admin panel-path)
    NETARO_TEST_PANEL_PATH="${panel_path%/}" NETARO_TEST_MANAGED_PROFILE=1 /e2e/panel.test -test.run '^TestManagedVPNClientProfile$' -test.v -test.timeout=50s
    probe_vpn
    if [[ ${NETARO_TEST_PROTECTION:-0} == 1 ]]; then probe_vpn restricted.conf; fi
    kill "$master_pid"
    wait "$master_pid" || true
    trap - EXIT
    printf 'Master stopped before reboot\n'
    ;;
  managed-rebooted)
    if master_healthy; then exit 1; fi
    test "$(docker inspect -f '{{.State.Running}}' netaro)" = true
    for ((attempt=0; attempt<35; attempt++)); do
      [ "$(docker inspect -f '{{.State.Health.Status}}' amnezia-awg2)" != healthy ] || break
      sleep 1
    done
    test "$(docker inspect -f '{{.State.Health.Status}}' amnezia-awg2)" = healthy
    done_time=$(systemctl show netaro-awg-gate.service -p ExecMainExitTimestampMonotonic --value)
    docker_time=$(systemctl show docker.service -p ExecMainStartTimestampMonotonic --value)
    (( done_time > 0 && done_time < docker_time ))
    docker exec amnezia-awg2 sh -ec '
      test "$(stat -c %a /run/netaro/awg0.conf)" = 600
      test "$(stat -f -c %T /run/netaro)" = tmpfs
      test ! -e /opt/amnezia/awg/awg0.conf
    '
    test ! -e data/awg-ingress.nft
    probe_vpn
    if [[ ${NETARO_TEST_PROTECTION:-0} == 1 ]]; then probe_vpn restricted.conf; fi
    printf 'VPN handshake and traffic verified after reboot with the master offline\n'
    ;;
  managed-bad-rules)
    # Stop the agent during injection and let Docker start it on the next boot.
    cluster_compose stop vpn
    docker update --restart always netaro >/dev/null
    sqlite3 data/node.sqlite \
      "UPDATE documents SET value=CAST(json_set(value, '$.Rules', 'table inet { malformed') AS BLOB) WHERE name='managed-vpn';"
    ;;
  managed-refused)
    # Docker retries the container entrypoint. None of those attempts may
    # create the interface or mark the VPN ready.
    for ((attempt=0; attempt<30; attempt++)); do
      # A restart resets State.ExitCode. Read the exit event from this boot instead.
      if docker logs amnezia-awg2 2>&1 | grep -F 'apply managed VPN startup firewall' >/dev/null &&
        docker events --since "$(awk '/^btime / {print $2}' /proc/stat)" --until "$(date +%s)" \
          --filter container=amnezia-awg2 --filter event=die --format '{{.Actor.Attributes.exitCode}}' | grep -Fx 1; then
        break
      fi
      sleep 1
    done
    test "$(docker inspect -f '{{.State.Running}}' netaro)" = true
    docker logs amnezia-awg2 2>&1 | grep -F 'apply managed VPN startup firewall'
    test "$(docker inspect -f '{{.State.Health.Status}}' amnezia-awg2)" != healthy
    if ((attempt == 30)); then
      echo "Did not observe AWG exit code 1 after the firewall error" >&2
      exit 1
    fi
    nft list table inet netaro_awg_start | grep -F "udp dport $NETARO_AWG_PORT drop"
    printf 'Malformed SQLite rules prevented VPN startup after reboot\n'
    cluster_compose stop vpn awg
    docker network create --label netaro.source.container=amnezia-awg2 zz-awgr-out-cleanup >/dev/null
    docker network create --label netaro.source.container=another-vpn zz-awgr-out-unrelated >/dev/null
    ip -4 address add 198.18.0.1/32 dev lo label lo:awgr
    ip -4 address add 198.18.0.2/32 dev lo label lo:control
    cluster_compose run --rm --no-deps -T vpn netaro cluster cleanup-node --data /data/cluster --node-db /data/node.sqlite
    tables=$(nft list tables)
    if grep -Fq 'table inet netaro_awg_start' <<<"$tables"; then
      printf 'The host ingress guard remained after removing the stopped VPN\n' >&2
      exit 1
    fi
    printf 'Host ingress guard removed with the VPN stopped\n'
    networks=$(docker network ls --format '{{.Name}}')
    if grep -Fxq 'zz-awgr-out-cleanup' <<<"$networks"; then
      printf 'The stopped VPN left its outgoing Docker network\n' >&2
      exit 1
    fi
    grep -Fxq 'zz-awgr-out-unrelated' <<<"$networks"
    addresses=$(ip -4 -o address show dev lo)
    if grep -Fq '198.18.0.1/32' <<<"$addresses"; then
      printf 'The stopped VPN left its labeled host address\n' >&2
      exit 1
    fi
    grep -Fq '198.18.0.2/32' <<<"$addresses"
    printf 'Outgoing Docker network and labeled host address removed with the VPN stopped\n'
    ;;
  *) exit 2 ;;
esac
