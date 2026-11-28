#!/usr/bin/env bash
# Builds a file. It does not write to a USB drive or a system disk.
set -euo pipefail
[[ $# == 4 ]] || { echo 'Usage: compose-installer-iso.sh UBUNTU-SERVER-ISO VERIFIED-SHA256 PAYLOAD-DIR OUTPUT-ISO' >&2; exit 2; }
base=$(realpath -- "$1")
checksum=$2
payload=$(realpath -- "$3")
output=$(realpath -m -- "$4")
repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
[[ $checksum =~ ^[[:xdigit:]]{64}$ && -f $base && -d $payload ]]
[[ $output == *.iso && $output != "$base" && ! -e $output && ! -L $output ]]
test -f "$payload/SHA256SUMS" && test -f "$payload/install-payload.sh"
if find "$payload" -type l -print -quit | grep -q .; then
  echo 'Payload must not contain symbolic links.' >&2; exit 2
fi
printf '%s  %s\n' "$checksum" "$base" | sha256sum -c -
(cd -- "$payload" && sha256sum --strict -c SHA256SUMS)
tmp=$(mktemp -d -- "$(dirname -- "$output")/.ngfw-iso.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
xorriso -abort_on FAILURE -indev "$base" -outdev "$tmp/installer.iso" \
  -iso_level 3 -boot_image any replay \
  -map "$repo/installer/autoinstall.yaml" /autoinstall.yaml \
  -map "$payload" /ngfw
xorriso -indev "$tmp/installer.iso" -report_el_torito plain -report_system_area plain
mv -n -- "$tmp/installer.iso" "$output"
sha256sum -- "$output"
