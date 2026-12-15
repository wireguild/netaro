#!/bin/bash
# Start the managed AmneziaWG server.
set -e -o pipefail

readonly IFACE=awg0
readonly CONF="/run/netaro/$IFACE.conf"
readonly READY=/run/amneziawg-ready
rm -f -- "$READY"
echo "Container startup"

netaro cluster prepare-vpn --data /data/cluster --node-db /data/node.sqlite
awg-quick up "$CONF" || exit $?

# Use the IPv4 address that awg-quick assigned to the interface.
SUBNET=$(ip -o -4 addr show dev "$IFACE" | awk '$3 == "inet" && !found { print $4; found = 1 }')
if [ -z "$SUBNET" ]; then
  echo "The AmneziaWG interface has no IPv4 address" >&2
  exit 1
fi

iptables -A INPUT -i "$IFACE" -j ACCEPT
iptables -A FORWARD -i "$IFACE" -j ACCEPT
iptables -A OUTPUT -o "$IFACE" -j ACCEPT
# Find the primary network by its default route. With extra exit networks (zz-awgr-out-K),
# Docker can rename the interface on restart. Assuming eth0 or eth1 could bypass NAT for direct traffic.
WAN=$(ip -4 route show default 2>/dev/null | awk '!found {for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); found = 1; break}}') || WAN=
OUTS="eth0 eth1"
if [ -n "$WAN" ]; then case " $OUTS " in *" $WAN "*) ;; *) OUTS="$OUTS $WAN" ;; esac; fi
for o in $OUTS; do
  iptables -A FORWARD -i "$IFACE" -o "$o" -s "$SUBNET" -j ACCEPT
done
iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT
for o in $OUTS; do
  iptables -t nat -A POSTROUTING -s "$SUBNET" -o "$o" -j MASQUERADE
done

: > "$READY"
exec tail -f /dev/null
