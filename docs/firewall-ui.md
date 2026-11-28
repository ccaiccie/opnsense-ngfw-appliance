# GUI configuration checklist

Use the serial console to assign vtnet0 (WAN) and vtnet1 (LAN) by their recorded MAC addresses. For the isolated lab only, use test WAN 192.0.2.1/24 and lab LAN 10.77.10.1/24. The collector is 10.77.10.2, and the synthetic client is 10.77.10.100. The isolated origin at 192.0.2.20 is not on your real network. Reassign NICs when migrating a configuration to different hardware.

1. **System / Settings / Administration:** keep HTTPS and restrict management to the management/LAN side. Change the vendor default administrator credentials before adding any uplink. Back up the pre-change XML and store it privately.
2. **Interfaces / Settings:** disable hardware offloads as required for the tested Suricata capture mode. Verify virtual NIC compatibility before switching from IDS to inline mode.
3. **Services / Unbound DNS:** enable the resolver and reporting. In the test zone add an allowed domain and a blocked domain using the GUI blocklist; exercise both from the synthetic client.
4. **Services / Intrusion Detection:** begin with passive alerts; add the local, harmless validation rule and inspect the EVE record. To validate IPS, enable a supported inline mode, change the test rule action to drop, establish a fresh connection, and verify the browser/CLI failure and EVE disposition. Restore pass and retest. Turn on EVE syslog output.
5. **System / Settings / Logging / Targets:** use the protected collector address and configured syslog transport. Test firewall/filterlog, DNS, and Suricata separately. A Suricata EVE record is not a firewall rule log.
6. **Reporting / NetFlow:** follow the [exporter guide](https://docs.opnsense.org/manual/how-tos/netflow_exporter.html) and prove decode using [the test plan](netflow.md).
7. **SNMP:** install the os-net-snmp plugin from the signed package repository. Design for SNMPv3 authPriv, scoped to the collector address via firewall policy. Validate a live walk before adding the device in LibreNMS.

These are configuration steps, not claims that each feature has passed a live test. Do not attach physical interfaces to the lab.
