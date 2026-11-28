# Acceptance gates

Record the build ID, versions, exact test time (UTC), evidence, and outcome. A synthetic fixture does not pass a live validation gate.

| Gate | Expected evidence |
| --- | --- |
| Clean boot | Fresh single disk starts Ubuntu and the internal OPNsense guest, with no supplemental disk or credentials |
| Management | Native OPNsense UI and authenticated Grafana/LibreNMS work from management only; WAN GUI is inaccessible |
| Routing | Real client routes through the firewall to an isolated WAN fixture; deny, allow, rollback with fresh connections |
| DNS filtering | Client asks Unbound for two names; one resolves, one is blocked, matching DNS report |
| HTTPS filtering | Same local HTTPS host: /docs 200, /uploads 403 with block page, /docs 200; cert validates with lab CA and fails without it |
| App/protocol visibility | Traffic for DNS, HTTP and TLS appears in Zeek JSON with original client identity and observed protocol when available |
| IDS/IPS | Locally owned harmless marker traffic passes with an alert in IDS and is dropped under a deliberate test IPS rule; later rollback |
| Logging | Real firewall, Unbound, Squid, Suricata, and Zeek records visible in Grafana with isolated telemetry; safe retention and disk alerts |
| Metrics | Prometheus targets are up and measured traffic changes counters without relying on synthetic samples |
| LibreNMS | Firewall registered by SNMPv3 authPriv; interface counters and polling status update |
| NetFlow | UDP captures show template and flowset; collector decodes complete tuple from a client test on pre-NAT LAN ingress |
| Restore | Image boots on a second clean VM; first boot generates fresh credentials; firewall continues if logging services fail |
| Hardware | Verify target Dell boot mode, NIC/link, WAN/LAN selection by MAC, KVM, offloads, throughput, and console rollback separately |
