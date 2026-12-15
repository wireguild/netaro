#!/bin/bash

set -euo pipefail

check_script="${1:-$(dirname "$0")/start.sh}"
check_dir=$(mktemp -d)
trap 'rm -rf "$check_dir"' EXIT
mkdir "$check_dir/bin"
sed -e 's|^readonly CONF="/run/netaro/[$]IFACE\.conf"$|readonly CONF="'"$check_dir"'/awg0.conf"|' \
  -e "s|^readonly READY=/run/amneziawg-ready$|readonly READY=\"$check_dir/ready\"|" \
  "$check_script" >"$check_dir/start.sh"
cat >"$check_dir/bin/netaro" <<'STUB'
#!/bin/bash
[[ "$*" == "cluster prepare-vpn --data /data/cluster --node-db /data/node.sqlite" ]] || exit 1
printf 'prepare-vpn\n' >>"$START_LOG"
[[ ${PREPARE_FAIL:-0} != 1 ]]
STUB
cat >"$check_dir/bin/awg-quick" <<'STUB'
#!/bin/bash
[[ $1 == up ]] || exit 1
printf 'awg-up\n' >>"$START_LOG"
if [[ ${START_FAIL:-0} == 1 ]]; then exit 17; fi
STUB
cat >"$check_dir/bin/iptables" <<'STUB'
#!/bin/bash
printf 'iptables\n' >>"$START_LOG"
if [[ $1 == -t && $2 == nat ]]; then printf '%s\n' "$*" >>"$START_LOG"; fi
if [[ ${IPTABLES_FAIL:-0} == 1 ]]; then exit 23; fi
STUB
cat >"$check_dir/bin/tail" <<'STUB'
#!/bin/bash
printf 'keepalive\n' >>"$START_LOG"
STUB
cat >"$check_dir/bin/ip" <<'STUB'
#!/bin/bash
case "$*" in
  '-4 route show default') printf 'default via 192.0.2.1 dev eth0\n' ;;
  '-o -4 addr show dev awg0')
    if [[ -n ${START_ADDR-10.8.1.0/24} ]]; then
      printf '3: awg0    inet %s scope global awg0\n' "${START_ADDR-10.8.1.0/24}"
    fi ;;
  *) exit 1 ;;
esac
STUB
chmod +x "$check_dir/bin/"*
export PATH="$check_dir/bin:$PATH" START_LOG="$check_dir/log"
: >"$START_LOG"
if START_FAIL=1 bash "$check_dir/start.sh"; then
  echo 'broken interface startup reported success' >&2
  exit 1
else
  code=$?
  test "$code" -eq 17
fi
test "$(cat "$START_LOG")" = $'prepare-vpn\nawg-up'
touch "$check_dir/ready" # A restart must clear the previous run's readiness.
if IPTABLES_FAIL=1 bash "$check_dir/start.sh"; then
  echo 'broken firewall startup reported success' >&2
  exit 1
else
  code=$?
  test "$code" -eq 23
fi
test ! -e "$check_dir/ready"
if grep -qx 'keepalive' "$START_LOG"; then
  echo 'container kept running after firewall startup failed' >&2
  exit 1
fi
: >"$START_LOG"
START_FAIL=0 bash "$check_dir/start.sh"
grep -qx 'iptables' "$START_LOG"
grep -qx 'keepalive' "$START_LOG"
test -f "$check_dir/ready"

: >"$START_LOG"
if START_ADDR='' bash "$check_dir/start.sh"; then
  echo 'container reported success without an IPv4 address' >&2
  exit 1
fi
test "$(cat "$START_LOG")" = $'prepare-vpn\nawg-up'

: >"$START_LOG"
START_ADDR=10.77.0.1/24 bash "$check_dir/start.sh"
grep -Fxq -- '-t nat -A POSTROUTING -s 10.77.0.1/24 -o eth0 -j MASQUERADE' "$START_LOG"

: >"$START_LOG"
touch "$check_dir/ready"
if PREPARE_FAIL=1 bash "$check_dir/start.sh"; then
  echo 'container started despite an error preparing SQLite configuration and rules' >&2
  exit 1
fi
test ! -f "$check_dir/ready"
test "$(cat "$START_LOG")" = prepare-vpn
