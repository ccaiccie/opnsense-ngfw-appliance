#!/usr/bin/env bash
set -euo pipefail
[[ $(id -u) == 0 ]] || { echo 'Run inside the dedicated build VM with sudo' >&2; exit 2; }
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 ]] || { echo 'Expected Ubuntu 24.04' >&2; exit 2; }
proxy=${NGFW_BUILD_PROXY:-}
options=()
if [[ -n "$proxy" ]]; then
  options=(-o "Acquire::http::Proxy=$proxy" -o "Acquire::https::Proxy=$proxy")
  export HTTPS_PROXY="$proxy" HTTP_PROXY="$proxy"
fi
export DEBIAN_FRONTEND=noninteractive
policy_created=0
restore_policy() { if ((policy_created)); then rm -f /usr/sbin/policy-rc.d; fi; }
trap restore_policy EXIT
if [[ ! -e /usr/sbin/policy-rc.d ]]; then
  printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
  chmod 0755 /usr/sbin/policy-rc.d
  policy_created=1
fi
apt-get "${options[@]}" -o Acquire::Retries=2 update
apt-get "${options[@]}" -o Acquire::Retries=2 -y --no-install-recommends install \
  ca-certificates curl gnupg qemu-system-x86 qemu-utils \
  socat nfdump prometheus prometheus-node-exporter squid-openssl tcpdump \
  docker.io docker-compose-v2 python3-yaml snmp psmisc dnsutils
install -d -m 0755 /etc/apt/keyrings
curl --proto '=https' --tlsv1.2 -fsSL https://apt.grafana.com/gpg-full.key -o /etc/apt/keyrings/grafana.asc
curl --proto '=https' --tlsv1.2 -fsSL https://downloadcontent.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/Release.key -o /etc/apt/keyrings/zeek.asc
printf '%s\n' 'deb [signed-by=/etc/apt/keyrings/grafana.asc] https://apt.grafana.com stable main' > /etc/apt/sources.list.d/ngfw-grafana.list
printf '%s\n' 'deb [signed-by=/etc/apt/keyrings/zeek.asc] https://downloadcontent.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/ /' > /etc/apt/sources.list.d/ngfw-zeek.list
apt-get "${options[@]}" -o Acquire::Retries=2 update
apt-get "${options[@]}" -o Acquire::Retries=2 -y --no-install-recommends install grafana loki alloy zeek-8.0
dpkg-query -W qemu-system-x86 qemu-utils squid-openssl nfdump prometheus prometheus-node-exporter grafana loki alloy zeek-8.0 docker.io docker-compose-v2
