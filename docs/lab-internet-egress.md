# Internet egress for the isolated Hyper-V preview

The Ubuntu desktop's data interface keeps its only IPv4 default via OPNsense. RDP stays on its separate management VRF. The preview routes WAN traffic through a dedicated Linux namespace and Hyper-V's existing internal **Default Switch** NAT. It does not bridge the firewall's WAN or LAN to the physical management network and does not set an IPv4 default route on the Linux appliance host.

```text
Desktop data0 → OPNsense LAN → OPNsense WAN/NAT
    → private preview gateway 192.0.2.254 → guarded Linux namespace
    → Hyper-V Default Switch NAT → public Internet
```

For this preview, configure the OPNsense WAN gateway to `192.0.2.254` and keep automatic outbound NAT. The gateway owns a dedicated NIC identified by its exact MAC; it obtains its dynamic address and host-side gateway with DHCP entirely inside the egress namespace. [Microsoft Hyper-V NAT](https://learn.microsoft.com/windows-server/virtualization/hyper-v/setup-nat-network) and [OPNsense outbound NAT](https://docs.opnsense.org/manual/nat.html) explain the separate layers.

The [namespace rules](../config/egress/lab-egress.nft) accept outbound IPv4 DNS, HTTP, HTTPS and ICMP echo from the firewall WAN address only; they reject private and other special-use destinations and all unsolicited forwarded traffic. There is no DNAT or inbound port mapping. The preview path does not provide public IPv6 or DHCPv6 prefix delegation. It is not a production WAN configuration.

The live preview passed DNS and TLS-validated HTTPS 200 from the real Ubuntu desktop via OPNsense. The separate private-destination check incremented the namespace drop counter. The local fixture still responded. A boot-time unit is enabled, but an appliance reboot has not been used to exercise it while the desktop is in use.
