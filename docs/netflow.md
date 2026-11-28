# NetFlow proof

In OPNsense open Reporting > NetFlow. Select the LAN observation point first and leave egress-only disabled to see the original client source before outbound NAT. Select v9 and the isolated collector address, 10.77.10.2:2055. Do not enable export to a public destination. If you also observe WAN, keep the pre- and post-NAT perspectives separate to avoid counting the same traffic twice.

On the lab collector run nfcapd with a storage directory and start a controlled connection from a client through the firewall. Verify template receipt, wait for a capture rotation, and decode the file with nfdump. Filter by one exact client/fixture tuple and verify the address, ports, and counters. Packet arrival alone does not prove a successful decode. This design uses nfdump for flows, LibreNMS for SNMPv3, and Prometheus for service metrics.
