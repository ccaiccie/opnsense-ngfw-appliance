#!/usr/bin/env bash
set -Eeuo pipefail
umask 077
readonly state=/run/ngfw-ipv6-pd origin=ngfw-origin client=ngfw-client
readonly target=2001:db8:0:77::20 delegated=2001:db8:100::/56
readonly cfg="$(cd "$(dirname "$0")/../config/ipv6" && pwd)"
fail() { echo "IPv6 PD: $*" >&2; exit 1; }

guard() {
    python3 -I - <<'PY'
import json, pathlib, subprocess
def ip(*args): return json.loads(subprocess.check_output(["ip", "-j", *args]))
def check(ok, msg):
    if not ok: raise SystemExit(f"Isolation check failed: {msg}")
for side, ns, peer, addr in [
    ("wan", "ngfw-origin", "ngfw-origin-v", "192.0.2.20"),
    ("lan", "ngfw-client", "ngfw-client-v", "10.77.10.100"),
]:
    br=f"ngfw-{side}"
    tap=f"{br}0"
    p=pathlib.Path(f"/sys/class/net/{br}")
    check((p/"bridge").is_dir() and not (p/"master").is_symlink(), f"{br} is not a standalone bridge")
    check({i.name for i in (p/"brif").iterdir()} == {tap,peer}, f"unexpected ports on {br}")
    flags=pathlib.Path(f"/sys/class/net/{tap}/tun_flags")
    check(flags.exists() and int(flags.read_text(),0) & 2, f"{tap} is not TAP mode")
    local=ip("-d","link","show","dev",peer)[0]
    veth=ip("-n",ns,"-d","link","show","dev","eth0")[0]
    check(local["linkinfo"]["info_kind"] == veth["linkinfo"]["info_kind"] == "veth", f"{peer} is not a veth pair")
    check(local["ifindex"] == veth["link_index"] and veth["ifindex"] == local["link_index"], f"{peer} peer mismatch")
    check({i["ifname"] for i in ip("-n",ns,"link","show")} == {"lo","eth0"}, f"unexpected interfaces in {ns}")
    info=ip("-n",ns,"-4","addr","show","dev","eth0")[0]["addr_info"]
    check(any(i["local"] == addr for i in info), f"unexpected {ns} IPv4 address")
for fam in ("-4","-6"):
    check(not any(i.get("scope")=="global" for link in ip(fam,"addr","show","dev","ngfw-wan") for i in link.get("addr_info",[])), "root WAN has a global address")
print("Isolation check: exact expected TAP/veth links on both bridges")
PY
}
process_id() {
    local pid
    [[ -f $state/$1.pid ]] || return 1
    read -r pid < "$state/$1.pid"
    [[ $pid =~ ^[1-9][0-9]*$ && -r /proc/$pid/cmdline ]] || return 1
    [[ $(stat -Lc %i "/proc/$pid/ns/net") == "$(stat -Lc %i "/run/netns/$origin")" ]] || return 1
    [[ $(basename "$(head -z -n1 "/proc/$pid/cmdline" | tr -d '\0')") == "$2" ]] || return 1
    printf '%s\n' "$pid"
}
restore() {
    local pid
    pid=$(process_id kea kea-dhcp6) && kill "$pid" || true
    pid=$(process_id radvd radvd) && kill "$pid" || true
    [[ ! -f $state/route-added ]] || ip -n "$origin" -6 route del "$delegated" via "$(cat "$state/next-hop")" dev eth0 || true
    [[ ! -f $state/address-added ]] || ip -n "$origin" -6 addr del "$target/64" dev eth0 || true
    [[ ! -f $state/origin-forwarding ]] || ip netns exec "$origin" sysctl -q -w "net.ipv6.conf.all.forwarding=$(cat "$state/origin-forwarding")" || true
    [[ ! -f $state/client-ra ]] || ip netns exec "$client" sysctl -q -w "net.ipv6.conf.eth0.accept_ra=$(cat "$state/client-ra")" || true
    [[ ! -f $state/root-wan-ra ]] || sysctl -q -w "net.ipv6.conf.ngfw-wan.accept_ra=$(cat "$state/root-wan-ra")" || true
    touch "$state/stopped"
}
deps() {
    local b
    for b in ip sysctl python3 kea-dhcp6 radvd tcpdump timeout ping ss; do
        command -v "$b" >/dev/null || fail "Missing dependency: $b"
    done
}
start() {
    local next=$1 ns
    python3 -I - "$next" <<'PY'
from ipaddress import IPv6Address
import sys
value=IPv6Address(sys.argv[1])
if not value.is_link_local or value.scope_id is not None:
    raise SystemExit("Use the observed OPNsense WAN link-local address, without %interface")
PY
    for ns in "$origin" "$client"; do
        [[ -z $(ip -n "$ns" -6 route show default) ]] || fail "$ns already has an IPv6 default"
    done
    [[ -z $(ip -n "$origin" -6 route show exact "$delegated") ]] || fail "Return route already exists"
    [[ -z $(ip netns exec "$origin" ss -H -lun 'sport = :547') ]] || fail "An upstream DHCPv6 server already exists"
    mkdir -m 0700 "$state" || fail "Preserve/archive the evidence in $state before a fresh run"
    trap 'restore' ERR
    trap 'restore; exit 130' INT TERM
    printf '%s\n' "$next" > "$state/next-hop"
    sysctl -n net.ipv6.conf.ngfw-wan.accept_ra > "$state/root-wan-ra"
    ip netns exec "$origin" sysctl -n net.ipv6.conf.all.forwarding > "$state/origin-forwarding"
    ip netns exec "$client" sysctl -n net.ipv6.conf.eth0.accept_ra > "$state/client-ra"
    sysctl -q -w net.ipv6.conf.ngfw-wan.accept_ra=0
    ip netns exec "$origin" sysctl -q -w net.ipv6.conf.all.forwarding=1
    ip netns exec "$client" sysctl -q -w net.ipv6.conf.eth0.accept_ra=2
    ip -n "$origin" -6 addr add "$target/64" dev eth0
    touch "$state/address-added"
    ip -n "$origin" -6 route add "$delegated" via "$next" dev eth0
    touch "$state/route-added"
    ip netns exec "$origin" env KEA_PIDFILE_DIR="$state" kea-dhcp6 -t "$cfg/kea-dhcp6.json"
    ip netns exec "$origin" radvd -c -C "$cfg/radvd.conf"
    nohup ip netns exec "$origin" env KEA_PIDFILE_DIR="$state" kea-dhcp6 -c "$cfg/kea-dhcp6.json" \
        9>&- </dev/null >"$state/kea.log" 2>&1 &
    echo "$!" >"$state/kea.pid"
    nohup ip netns exec "$origin" radvd -n -m stderr -C "$cfg/radvd.conf" -p "$state/radvd-native.pid" \
        9>&- </dev/null >"$state/radvd.log" 2>&1 &
    echo "$!" >"$state/radvd.pid"
    sleep 2
    if ! process_id kea kea-dhcp6 >/dev/null || ! process_id radvd radvd >/dev/null; then
        tail -n 12 "$state/"*.log >&2
        restore
        fail "Fixture service failed to start"
    fi
    trap - ERR INT TERM
    echo "Fixture running; after configuring OPNsense, run verify. Logs: $state"
}
verify() {
    local rc=0 reach=0
    [[ ! -e $state/stopped ]] || fail "Fixture is stopped"
    process_id kea kea-dhcp6 >/dev/null || fail "Kea is not running in $origin"
    process_id radvd radvd >/dev/null || fail "radvd is not running in $origin"
    ip -n "$client" -j -6 addr show dev eth0 > "$state/client-address.json"
    ip -n "$client" -j -6 route show default > "$state/client-default.json"
    ip -n "$client" -j -6 route get "$target" > "$state/client-path.json" || true
    ip -n "$origin" -j link show dev eth0 > "$state/origin-link.json"
    timeout -s INT 27 tcpdump -i ngfw-wan0 -p -l -enn -t 'icmp6 && ip6[40] == 134' \
      > "$state/wan-ra.txt" 2>"$state/tcpdump.log" || rc=$?
    [[ $rc == 0 || $rc == 124 ]] || fail "WAN RA capture failed; see tcpdump.log"
    ip netns exec "$client" ping -6 -I eth0 -c 3 -W 2 "$target" || reach=$?
    ip -n "$client" -j -6 neigh show dev eth0 > "$state/client-neighbors.json"
    python3 -I "$cfg/verify_evidence.py" "$state"
    [[ $reach == 0 ]] || fail "Client could not reach the IPv6 upstream fixture"
    echo "PASS: /56 lease, LAN /64 and RA route, IPv6 upstream reachability, and bounded WAN RA capture"
}
[[ $EUID == 0 ]] || fail "Run as root inside the dedicated Linux appliance VM"
[[ $# -ge 1 ]] || fail "usage: $0 start FIREWALL_WAN_LINK_LOCAL | verify | stop"
exec 9>/run/ngfw-ipv6-pd.lock
flock -n 9 || fail "Another IPv6 fixture command is running"
case "$1" in
    start) [[ $# == 2 ]] || fail "Supply firewall WAN link-local address"; deps; guard; start "$2" ;;
    verify) [[ $# == 1 ]] || fail "verify takes no extra arguments"; deps; guard; verify ;;
    stop) [[ $# == 1 ]] || fail "stop takes no extra arguments"; [[ -d $state ]] || fail "No fixture state"; [[ ! -e $state/stopped ]] || exit 0; restore ;;
    *) fail "Unknown action: $1" ;;
esac
