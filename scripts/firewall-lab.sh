#!/usr/bin/env bash
# Run inside a dedicated Linux VM. This does not attach to any existing iface.
set -euo pipefail
lab=/run/ngfw
disk=/var/lib/ngfw/opnsense.qcow2
test -f "$disk"
install -d -m 0700 "$lab"
exec 9>"$lab/lock"
flock -n 9
setup() {
  br=$1 tap=$2
  ip link show "$br" >/dev/null 2>&1 || ip link add "$br" type bridge
  [[ $(ip -d -j link show "$br") == *'"info_kind":"bridge"'* ]]
  ip link set "$br" up
  ip link show "$tap" >/dev/null 2>&1 || ip tuntap add dev "$tap" mode tap
  ip link set "$tap" master "$br"
  ip link set "$tap" up
}
setup ngfw-wan ngfw-wan0
setup ngfw-lan ngfw-lan0
ip address replace 10.77.10.2/24 dev ngfw-lan
if [[ -c /dev/kvm && -r /dev/kvm && -w /dev/kvm ]]; then
  cpu=(-accel kvm -cpu host)
elif [[ ${NGFW_ALLOW_TCG:-0} == 1 ]]; then
  cpu=(-accel tcg -cpu max)
else
  printf 'KVM required; NGFW_ALLOW_TCG=1 is for disposable smoke testing only.\n' >&2
  exit 1
fi
exec qemu-system-x86_64 "${cpu[@]}" -nodefaults -machine q35 -m 3072 -smp 2 \
  -display none -monitor none -serial "unix:$lab/console.sock,server=on,wait=off" \
  -drive "file=$disk,if=virtio,format=qcow2,cache=none" \
  -netdev tap,id=wan,ifname=ngfw-wan0,script=no,downscript=no \
  -device virtio-net-pci,netdev=wan,mac=52:54:00:77:10:01 \
  -netdev tap,id=lan,ifname=ngfw-lan0,script=no,downscript=no \
  -device virtio-net-pci,netdev=lan,mac=52:54:00:77:10:02
