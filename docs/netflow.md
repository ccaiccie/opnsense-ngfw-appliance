# NetFlow proof

In OPNsense open Reporting > NetFlow. Select the LAN observation point first and leave egress-only disabled to see the original client source before outbound NAT. Select v9 and the isolated collector address, 10.77.10.2:2055. Do not enable export to a public destination. If you also observe WAN, keep the pre- and post-NAT perspectives separate to avoid counting the same traffic twice.

On the lab collector run nfcapd with a storage directory and start a controlled connection from a client through the firewall. Verify template receipt, wait for a capture rotation, and decode the file with nfdump. Filter by one exact client/fixture tuple and verify the address, ports, and counters. Packet arrival alone does not prove a successful decode. This design uses nfdump for flows, LibreNMS for SNMPv3, and Prometheus for service metrics.

## Graph the decoded flows locally

The preview uses nfcapd's 60-second rotations in `/var/lib/ngfw-flow` (UTC). Run the bridge as the collector user, `ngfw-flow`, with the supplied systemd sandbox. It reads completed rotations only, sends to Loki on loopback and checkpoints after successful ingestion. It starts with up to one hour of available captures. IPs and ports are in the record body, not Loki stream labels; keep Loki private and configure retention for the raw captures and for Loki separately.

```sh
sudo install -d -m 0755 /opt/ngfw
sudo install -m 0755 scripts/netflow-to-loki.py /opt/ngfw/netflow-to-loki.py
sudo install -m 0644 config/netflow/ngfw-flow-loki.{service,timer} /etc/systemd/system/
sudo install -m 0644 config/grafana/ngfw-netflow.json /var/lib/grafana/ngfw-dashboards/
sudo systemctl daemon-reload
sudo systemctl enable --now ngfw-flow-loki.timer
sudo systemctl start ngfw-flow-loki.service
journalctl -u ngfw-flow-loki.service -n 15
```

Open **NGFW → NetFlow Explorer** in Grafana. Compare exported bytes, exported records, top source/destination addresses and a decoded record. The graph timestamp is the collector rotation (original flow times are also stored). Export may arrive long after the connection, and each direction can have its own record. If the bridge reports a rotation over its safe record limit, review the pending file and volume before adjusting the limit. A partial batch retry can resubmit records, so this is a preview collector rather than an exactly-once accounting pipeline.

Preview verification: all five queries returned data through the authenticated Grafana data-source API. The controlled HTTP record `10.77.10.100 → 192.0.2.20:80` matched the nfdump decode: 364 bytes, 5 packets.
