#!/usr/bin/env bash
# Dedicated appliance VM only. Do not run on an existing monitoring server.
set -euo pipefail
repo=$(cd -- "$(dirname -- "$0")/.." && pwd)
c=$repo/config
[[ $(hostname -s) == ngfw-build ]] || { echo 'Expected dedicated ngfw-build VM' >&2; exit 2; }
[[ $(id -u) == 0 ]] || { echo 'Run with sudo in the build guest' >&2; exit 2; }
ip -4 -br address show ngfw-lan | grep -Fq '10.77.10.2/24'
command -v loki alloy promtool >/dev/null
for u in ngfw-sensor ngfw-flow; do
  id "$u" >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$u"
done
install -d -m 0750 -o ngfw-sensor -g ngfw-sensor /var/log/ngfw-zeek
setfacl -m u:alloy:rx,d:u:alloy:rx /var/log/ngfw-zeek
install -d -m 0750 -o root -g grafana /var/lib/ngfw-grafana
if [[ ! -f /var/lib/ngfw-grafana/admin-password ]]; then
  (umask 077; openssl rand -hex 24 > /var/lib/ngfw-grafana/admin-password)
  chgrp grafana /var/lib/ngfw-grafana/admin-password
  chmod 0640 /var/lib/ngfw-grafana/admin-password
fi
install -d -m 0755 /var/lib/grafana/ngfw-dashboards
install -m 0644 "$c"/grafana/ngfw-*.json /var/lib/grafana/ngfw-dashboards/
install -m 0644 "$c/grafana/dashboards.yml" /etc/grafana/provisioning/dashboards/ngfw.yml
install -m 0644 "$c/grafana/ngfw-datasources.yml" /etc/grafana/provisioning/datasources/ngfw.yml
install -m 0644 "$c/grafana/grafana-lab.ini" /etc/grafana/grafana.ini
install -m 0644 "$c/prometheus/prometheus.yml" /etc/prometheus/prometheus.yml
printf 'ARGS="--web.listen-address=127.0.0.1:9090 --storage.tsdb.retention.time=7d --storage.tsdb.retention.size=3GB"\n' > /etc/default/prometheus
printf 'ARGS="--web.listen-address=127.0.0.1:9100"\n' > /etc/default/prometheus-node-exporter
install -m 0644 "$c/loki/config.yml" /etc/loki/config.yml
install -d -m 0755 /etc/systemd/system/loki.service.d
printf '[Service]\nStateDirectory=loki\nStateDirectoryMode=0750\n' > /etc/systemd/system/loki.service.d/ngfw-state.conf
install -m 0644 "$c/alloy/config.alloy" /etc/alloy/config.alloy
install -d -m 0755 /etc/ngfw/zeek
install -m 0644 "$c/zeek/ngfw.zeek" /etc/ngfw/zeek/ngfw.zeek
install -m 0644 "$c/ngfw-zeek.service" "$c/ngfw-flow.service" /etc/systemd/system/
promtool check config /etc/prometheus/prometheus.yml
loki -config.file=/etc/loki/config.yml -verify-config
alloy validate /etc/alloy/config.alloy
systemctl daemon-reload
systemctl restart prometheus-node-exporter prometheus loki grafana-server alloy ngfw-flow ngfw-zeek
for uri in http://127.0.0.1:3100/ready http://127.0.0.1:9090/-/ready http://127.0.0.1:3000/api/health; do
  for n in $(seq 1 600); do curl -fsS "$uri" && break; [[ $n -lt 600 ]] || exit 3; sleep 1; done
  printf '\n'
done
systemctl is-active prometheus-node-exporter prometheus loki grafana-server alloy ngfw-flow ngfw-zeek
