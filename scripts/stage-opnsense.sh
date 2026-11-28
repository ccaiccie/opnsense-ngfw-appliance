#!/usr/bin/env bash
set -euo pipefail
umask 077
out=${1:?usage: stage-opnsense.sh OUTPUT-DIR}
mkdir -p -- "$out"
cd -- "$out"
test ! -e opnsense.qcow2
tmp=$(mktemp -d ./stage.XXXXXXXX)
trap 'rm -rf -- "$tmp"' EXIT
image=OPNsense-26.7-nano-amd64.img.bz2
expected=28d5e2f37e40d87468a924e3006ef10e2ddc6de485b85333d9e3958c84d0cb9d
curl --proto '=https' --tlsv1.2 -fsSL --retry 2 --max-time 900 -o "$tmp/$image" "https://pkg.opnsense.org/releases/mirror/$image"
printf '%s  %s\n' "$expected" "$tmp/$image" | sha256sum -c -
bzip2 -dc -- "$tmp/$image" > "$tmp/base.raw"
qemu-img convert -f raw -O qcow2 "$tmp/base.raw" "$tmp/disk.qcow2"
qemu-img resize -f qcow2 "$tmp/disk.qcow2" 12G
qemu-img check -f qcow2 "$tmp/disk.qcow2"
mv -n -- "$tmp/disk.qcow2" opnsense.qcow2
