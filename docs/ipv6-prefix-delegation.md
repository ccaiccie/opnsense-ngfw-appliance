# IPv6 prefix delegation in the isolated OPNsense lab

Current status: the fixture configuration and evidence-checker tests do not prove a live lease or packet path. Run the validation below and keep the outputs before calling DHCPv6-PD working on this build. The fixture is not an ISP or production test.

| Link or role | Lab value |
|---|---|
| Inner OPNsense WAN | `vtnet0` (MAC `52:54:00:77:10:01`), `ngfw-wan` |
| Fixture ISP / IPv6 test origin | `ngfw-origin`, `eth0`, `2001:db8:0:77::20/64` |
| Kea IA_PD pool | One `2001:db8:100::/56` lease |
| Inner OPNsense LAN | `vtnet1` (MAC `52:54:00:77:10:02`), `ngfw-lan` |
| Tracked LAN prefix ID | `2a` (hexadecimal), selecting `2001:db8:100:2a::/64` |
| Client | `ngfw-client`, SLAAC address and RA-learned default |

All globally scoped-looking addresses come from the IPv6 documentation range `2001:db8::/32`. Do not route them beyond the lab. The outer VM's management interface or external virtual switch is not an ISP uplink: never attach it to either bridge. The fixture refuses to start if either bridge has unexpected ports, including any physical or management NIC.

## 1. Prepare the simulated ISP

Use a dedicated Linux appliance VM with the QEMU firewall and the two existing namespaces from `scripts/fixture-network.sh`. The fixture requires IPv6 enabled, Python 3, iproute2, sysctl, flock, Kea DHCPv6, radvd, tcpdump and ping. On Ubuntu the relevant packages include `kea-dhcp6-server`, `radvd`, `tcpdump` and `iputils-ping`. Prevent the host-wide Kea and radvd services from starting when provisioning those packages; this fixture runs its own processes exclusively inside `ngfw-origin`. Keep the native appliance WebGUI management path separate.

In OPNsense, confirm IPv6 isn't disabled under **Interfaces → Settings**, then set WAN IPv6 Configuration Type to **DHCPv6**. In its DHCPv6 client settings, turn on **Request prefix only** and **Send prefix hint**, select **Prefix delegation size /56**, and leave rapid commit off for a four-message capture. Don't redesign IPv4 or change the management vNIC. The client can wait on the isolated WAN while the mock server is prepared. In the OPNsense console, run `ifconfig vtnet0`; use the observed `fe80::` **WAN** address, omitting its `%vtnet0` suffix:

```sh
sudo bash scripts/ipv6-pd-lab.sh start '<actual WAN fe80:: address>'
```

Kea supplies the `/56` via DHCPv6 IA_PD. The upstream radvd sends the default-router advertisement only: DHCPv6 does not supply the default route. The fixture's Linux return route points the delegated `/56` back to the observed WAN link-local next hop; the fixture doesn't attempt to install routes based on arbitrary client-supplied data. The defined prefix isn't assigned on-link to the WAN. If changing the WAN's link-local address or DUID, stop and start with fresh state.

## 2. Put one delegated /64 on LAN

1. In **Interfaces → LAN**, set IPv6 Configuration Type to **Identity association**, Parent interface **WAN**, Assign prefix ID **2a**. Save and apply. A /56 leaves eight bits between /56 and /64, so 2a (hex) selects exactly `2001:db8:100:2a::/64`.
2. In **Services → Router Advertisements**, add one enabled entry for **LAN**, mode **Unmanaged** for SLAAC. Leave the router lifetime nonzero and use the dynamic interface prefix. Do not enable OPNsense advertisements on WAN. Disable any other RA service on this LAN so there is only one sender. This uses Identity Association with explicit radvd, not Track Interface's legacy automatic RA behavior.
3. In the isolated lab policy, permit the test client to send IPv6 ICMP echo to **2001:db8:0:77::20** on the LAN ingress policy, with established replies accepted. Don't widen live network rules. Required IPv6 neighbor discovery, router discovery, and DHCPv6 traffic must be permitted by the appliance's IPv6 control-plane rules; don't add a blanket WAN-to-LAN allow. No NAT66 is needed for the routed PD block.

## 3. Check each layer separately

If the client hasn't received an RA, wait for the configured LAN advertisement interval or run `sudo ip netns exec ngfw-client rdisc6 -1 eth0` (optional `ndisc6` package) to solicit one. Then run:

```sh
sudo bash scripts/ipv6-pd-lab.sh verify
```

- **Lease:** Kea's latest record for the exact prefix is an active IA_PD /56 lease with a future expiration. WAN's own global address is not required in this prefix-only test. For wire proof separately, capture DHCPv6 and confirm Solicit, Advertise, Request and Reply with IA_PD and the delegated prefix in the Reply.
- **LAN SLAAC and routes:** the client has a usable address inside the expected /64, an RA-learned default via the firewall's LAN link-local/MAC, and a lookup for the test origin selects that source/router. In the firewall itself, check `ifconfig vtnet1` for the /64 and `netstat -rn -f inet6` for the upstream RA-learned default. DHCPv6-PD alone doesn't prove these.
- **Forwarding:** the Linux client pings the documentation-only IPv6 origin through the firewall. If this fails with both addresses present, check firewall IPv6 policy and the upstream return route before changing RA/DHCPv6. This is not a real Internet test.
- **No firewall-originated WAN advertisements:** the bounded capture must see at least two RAs and accept only the fixture ISP's MAC as sender. A firewall or unexpected WAN RA fails validation. This samples the isolated WAN link only; it does not prove the absence of RAs on a separate external network. Exact bridge member checks show that network is not attached.

Additional captures, only on lab TAPs (use separate sessions while bringing up DHCPv6 and the client; captures can contain device identifiers):

```sh
sudo tcpdump -p -ni ngfw-wan0 -evv 'udp port 546 or udp port 547'
sudo tcpdump -p -ni ngfw-lan0 -evv 'icmp6 && ip6[40] == 134'
sudo ip -n ngfw-origin -6 route show exact 2001:db8:100::/56
```

## Stop / restore

Disable the lab LAN RA entry and restore the original WAN/LAN IPv6 settings in OPNsense before stopping if returning the VM to IPv4-only operation. Leave the bridges disconnected from the external network. Run `sudo bash scripts/ipv6-pd-lab.sh stop`. It stops the fixture's recorded processes and restores its selected addresses/routes/sysctls; it doesn't flush client routes or alter other services. Previously advertised addresses/routes can remain until they expire. The private evidence directory is `/run/ngfw-ipv6-pd`; archive it out of the source checkout before a new run. If the lab continues, keep all logs/captures and root-owned run state out of Git.

### Offline source checks

```sh
bash -n scripts/ipv6-pd-lab.sh
python3 -m json.tool config/ipv6/kea-dhcp6.json >/dev/null
python3 -B -m unittest discover -s config/ipv6 -p 'test_*.py' -v
```

Sources: [OPNsense interface settings](https://docs.opnsense.org/manual/interfaces.html), [OPNsense IPv6 behavior](https://docs.opnsense.org/manual/ipv6.html), [OPNsense Router Advertisements](https://docs.opnsense.org/manual/radvd.html), [Kea DHCPv6 prefix delegation pools](https://kea.readthedocs.io/en/kea-3.0.0/arm/dhcp6-srv.html#subnet-and-prefix-delegation-pools).
