#!/usr/bin/env bash
# Isolated preview only. This never assigns routes or addresses to the host.
set -euo pipefail
[[ $EUID == 0 && $(hostname -s) == ngfw-build ]]
readonly n=ngfw-internet mac=00:15:5d:5f:29:04 bridge=ngfw-wan v=ngfweg-root
readonly cfg=/etc/ngfw/egress/rules.nft hook=/usr/local/libexec/ngfw/egress-lease.py
for i in $(seq 1 25); do
  if [[ -e /sys/class/net/$bridge/brif/ngfw-wan0 ]]; then break; fi
  sleep 1
done
test -e /sys/class/net/$bridge/brif/ngfw-wan0
test -z "$(ip -4 route show default)"
for port in /sys/class/net/"$bridge"/brif/*; do
  case ${port##*/} in ngfw-wan0|ngfw-origin-v|ngfweg-root) ;; *) exit 6;; esac
done
if [[ -e /run/netns/$n ]]; then
  ip -n "$n" -o link show wanoutside | grep -Fq "$mac"
  [[ -e /sys/class/net/$bridge/brif/$v ]]
  ip netns exec "$n" nft list chain inet egress_guard forward | grep -q 'policy drop'
else
  d=$(ip -j link | python3 -c 'import sys,json; print(next((p["ifname"] for p in json.load(sys.stdin) if p.get("address")=="00:15:5d:5f:29:04"),""))')
  [[ -n "$d" && ! -e /sys/class/net/"$d"/master ]]
  [[ -z $(ip -4 -o addr show dev "$d" scope global) ]]
  ip netns add "$n"
  ip link add "$v" type veth peer name waninside
  ip link set waninside netns "$n"
  ip -n "$n" link set lo up
  ip netns exec "$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=1
  ip netns exec "$n" sysctl -qw net.ipv6.conf.default.disable_ipv6=1
  ip -n "$n" address add 192.0.2.254/24 dev waninside
  ip -n "$n" link set waninside up
  ip netns exec "$n" nft -c -f "$cfg"
  ip netns exec "$n" nft -f "$cfg"
  ip netns exec "$n" sysctl -qw net.ipv4.ip_forward=1
  ip link set "$v" master "$bridge"
  ip link set "$v" up
  ip link set dev "$d" down
  ip link set dev "$d" netns "$n"
  ip -n "$n" link set dev "$d" name wanoutside
  ip netns exec "$n" sysctl -qw net.ipv6.conf.wanoutside.disable_ipv6=1
fi
ip -n "$n" link set dev wanoutside up
exec ip netns exec "$n" /usr/bin/busybox udhcpc -i wanoutside -s "$hook" -f -n -t 7 -T 2
