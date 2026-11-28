# Isolated appliance validation: 2026-11-28

These observations are from the real, nested OPNsense/Ubuntu fixture on the build VM. Addresses below are from the isolated lab. This does not certify the Dell, an ISP link, production bandwidth, or the USB installer.

| Feature | Observed |
| --- | --- |
| Native and unified management | The native firewall and authenticated unified console loaded from the authorized review computer. An unauthorized source was denied. OPNsense rejected an unrelated referrer, and the console separately rejected a wrong username and required the temporary administrator's password change. The live ACL adapter is not yet in service. |
| Routed traffic and Zeek | Client 10.77.10.100 reached 192.0.2.20:80. Zeek parsed HTTP GET /docs/ and the 200 response and kept the original source. Matching Zeek records were retrieved from Loki. |
| HTTPS URL filtering | The same private HTTPS origin returned 200 for /docs/, 403 for /uploads/, then 200 for /docs/ via the explicit proxy. A Squid denial was retrieved from Loki. The origin remained certificate-verified, and the lab client used only the public lab CA. Direct browsing bypass was not part of this test. |
| OPNsense syslog | Native RFC5424/TCP syslog arrived in Loki. Filterlog records were also retrievable. Unbound DNS query/block events and Suricata EVE alerts require their own generated proof. |
| NetFlow v9 | The firewall sent v9 to the isolated collector. The collector decoded 10.77.10.100:45986 to 192.0.2.20:80, TCP, 5 packets, 364 bytes. Egress-only on the LAN initially showed responses, not the original-client forward record. Capturing both directions on only the LAN yielded the forward record. This fixture is routed, not a NAT comparison. |
| Observability | Prometheus and Loki health endpoints replied. Grafana served the overview plus the Traffic & Applications, Policy & Threats, and Collector Health dashboards, with light preferences verified for both org and account. A provisioned panel is not proof of its input. |
| Pending | Live management ACL apply and rollback, scoped DNS/Suricata events, LibreNMS SNMPv3 polling and event feed, IPv6 DHCPv6-PD/SLAAC, desktop RDP/VRF test, clean offline USB install and Dell validation. |

No real-network traffic, credentials, certificate keys, or raw event logs are included here.
