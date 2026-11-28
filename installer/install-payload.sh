#!/usr/bin/env bash
# Called by Subiquity after interactive storage confirmation and Ubuntu install.
# No disk selection, partitioning, or formatting is performed by this hook.
set -euo pipefail
[[ $# == 2 ]] || exit 2
target=$(realpath -- "$1")
payload=$(realpath -- "$2")
[[ $EUID == 0 && $target == /target && $payload == /cdrom/ngfw ]]
mountpoint -q "$target"
mountpoint -q /cdrom
test -f "$target/etc/os-release"
test -x "$target/bin/bash"
test -f "$payload/SHA256SUMS"
test -f "$payload/runtime/opnsense.qcow2"
test -f "$payload/runtime/firstboot.sh"
test -f "$payload/runtime/config/management/app.py"
test -f "$payload/apt/ngfw-repo.gpg"
test -f "$payload/apt/dists/noble/InRelease"
test -f "$payload/apt/install-package-list.txt"
test -f "$payload/oci/librenms.tar"
(cd -- "$payload" && sha256sum --strict -c SHA256SUMS)
if find "$payload" -type l -print -quit | grep -q .; then
  echo 'Unexpected symbolic link in installer payload.' >&2
  exit 3
fi
install -d -m 0750 "$target/var/lib/ngfw"
install -d -m 0755 "$target/opt/ngfw/runtime" "$target/opt/ngfw/offline" "$target/opt/ngfw/oci"
cp -a -- "$payload/apt/." "$target/opt/ngfw/offline/"
cp -a -- "$payload/oci/." "$target/opt/ngfw/oci/"
install -m 0640 "$payload/runtime/opnsense.qcow2" "$target/var/lib/ngfw/opnsense.qcow2"
install -m 0755 "$payload/runtime/firstboot.sh" "$target/opt/ngfw/runtime/"
if [[ -d "$payload/runtime/config" ]]; then
  cp -a -- "$payload/runtime/config" "$target/opt/ngfw/runtime/config"
fi
curtin in-target --target="$target" -- bash -eu -c '
  readarray -t packages < /opt/ngfw/offline/install-package-list.txt
  if ! (( ${#packages[@]} )); then exit 3; fi
  for package in "${packages[@]}"; do [[ $package =~ ^[a-z0-9][a-z0-9+.-]+(=[A-Za-z0-9:~+._-]+)?$ ]] || exit 3; done
  sourcefile=/opt/ngfw/offline/sources.list
  printf "%s\n" "deb [signed-by=/opt/ngfw/offline/ngfw-repo.gpg] file:/opt/ngfw/offline noble main" > "$sourcefile"
  declare -a opts=(-o "Dir::Etc::sourcelist=$sourcefile" -o "Dir::Etc::sourceparts=-" -o "APT::Update::Error-Mode=any")
  export DEBIAN_FRONTEND=noninteractive
  policy=/usr/sbin/policy-rc.d
  policy_backup=$(mktemp -d /var/tmp/ngfw-policy.XXXXXXXX)
  restore_policy() {
    if [[ -e "$policy_backup/original" || -L "$policy_backup/original" ]]; then
      mv -fT -- "$policy_backup/original" "$policy"
    else
      rm -f -- "$policy"
    fi
    rmdir -- "$policy_backup"
  }
  if [[ -e "$policy" || -L "$policy" ]]; then
    cp -a -- "$policy" "$policy_backup/original"
  fi
  trap restore_policy EXIT
  printf "%s\n" "#!/bin/sh" "exit 101" > "$policy_backup/deny"
  chmod 0755 "$policy_backup/deny"
  mv -fT -- "$policy_backup/deny" "$policy"
  apt-get "${opts[@]}" update
  apt-get "${opts[@]}" install -y --no-install-recommends "${packages[@]}"
  test -z "$(dpkg --audit)"
  # Keep vendor-default listeners offline until local enrollment installs
  # and validates our restricted bindings and credentials.
  systemctl --root=/ mask alloy.service docker.service docker.socket grafana-server.service \
    loki.service prometheus.service prometheus-node-exporter.service squid.service \
    zeek.service nfdump.service nfdump@default.service
  # Prevent installer networking from becoming appliance networking by default.
  # A later role-assignment workflow must opt in from the local console.
  systemctl --root=/ mask systemd-networkd.service systemd-networkd.socket \
    systemd-networkd-wait-online.service NetworkManager.service ssh.service ssh.socket
  printf "%s\n" pending-local-enrollment > /var/lib/ngfw/firstboot.state
'
