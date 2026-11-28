# Suricata application protocol visibility

The preview uses OPNsense's native Suricata in **PCAP live mode (IDS)** on LAN. It reads a copy of traffic and does not decide whether packets pass or drop. Keep this scoped to a network that you manage. The dashboard shows Suricata's EVE `app_proto`, not a branded application or an encrypted URL path.

## Enable on a dedicated OPNsense lab

1. In **Services → Intrusion Detection → Administration**, select **Enabled**, **PCAP live mode (IDS)**, and **LAN**. Set Home networks to the appropriate lab LAN (the preview uses `10.77.10.0/24`). Do not select an IPS mode for this visibility test.
2. Save a private configuration backup. On OPNsense 26.7, the generated Suricata configuration includes `/usr/local/etc/suricata/conf.d/*.yaml`. Install [90-ngfw-eve.yaml](../config/suricata/90-ngfw-eve.yaml) there. Its `outputs` section **replaces** the generated output list: it reproduces the lab defaults for local EVE and statistics, adds alert syslog, and sends flow JSON under the `suricata-app` tag. Do not copy it over an installation with customized outputs without merging and validating them first. Payload capture is not enabled.
3. Regenerate the native service configuration and validate it before restarting Suricata:

```sh
configctl template reload OPNsense/IDS
configctl ids install rules
install -d -m 0750 /var/log/suricata
suricata -T -c /usr/local/etc/suricata/suricata.yaml -l /var/log/suricata
configctl ids restart
configctl ids status
```

4. Under **System → Settings → Logging → Targets**, send the relevant Suricata events to an authorized private syslog collector (the lab uses RFC5424/TCP on `10.77.10.2:1514`). The lab catch-all system target forwards both `suricata` and `suricata-app`. Allow only the authorized appliance to reach the collector. Preserve the program name as `app` in Loki. Keep the data behind authenticated Grafana.
5. From a lab endpoint, request a harmless HTTP page, an HTTPS page, and a DNS query on the monitored network. Confirm the requests still succeed. Flow records can appear after timeout, not when a browser first opens a page. In **NGFW → Overview**, check **Suricata application protocols / 5 min** and expand an EVE flow to validate the endpoint IPs, ports, and protocol. Unclassified or failed detections are still possible. Alerts and IPS enforcement require separate tests.

To remove the extra logging, remove only this override, regenerate the template, and restart Suricata. Disable IDS in the OPNsense settings if you want to return to the pre-test sensor state.

## Verified in the preview

Native Suricata 8.0.6 ran with `--pcap=vtnet1` (the firewall LAN). Plain HTTP and HTTPS returned 200 from the isolated fixture. Grafana returned EVE flow records for client `10.77.10.100` to fixture `192.0.2.20`, with `app_proto=http` on port 80 and `app_proto=tls` on port 443. Both appeared as series in the application protocol chart and Suricata appeared in the unified timeline. No IPS or threat-signature blocking was tested.

References: [OPNsense IDS/IPS](https://docs.opnsense.org/manual/ips.html) and [Suricata EVE flow format](https://docs.suricata.io/en/suricata-8.0.3/output/eve/eve-json-format.html#event-type-flow).
