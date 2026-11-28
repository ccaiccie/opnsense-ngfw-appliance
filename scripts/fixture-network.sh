#!/usr/bin/env bash
# Intentionally operate exclusively on the appliance VM's dedicated bridges.
set -euo pipefail
attach() {
  local ns=$1 rootdev=$2 br=$3 addr=$4 gw=$5
  ip link show "$br" >/dev/null
  if ip netns list | grep -qE "^$ns( |$)"; then
    echo "Namespace already exists: $ns" >&2
    return 2
  fi
  ip netns add "$ns"
  ip link add "$rootdev" type veth peer name eth0 netns "$ns"
  ip link set "$rootdev" master "$br"
  ip link set "$rootdev" up
  ip -n "$ns" addr add "$addr" dev eth0
  ip -n "$ns" link set lo up
  ip -n "$ns" link set eth0 up
  ip -n "$ns" route add default via "$gw"
}
attach ngfw-client ngfw-client-v ngfw-lan 10.77.10.100/24 10.77.10.1
attach ngfw-origin ngfw-origin-v ngfw-wan 192.0.2.20/24 192.0.2.1
