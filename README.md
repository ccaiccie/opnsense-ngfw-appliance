# OPNsense NGFW Appliance

A single-disk x86-64 appliance design: Ubuntu hosts an internal OPNsense VM and the open-source inspection, logging, and monitoring services. One physical box and one image does not mean one operating system. OPNsense keeps its own native web GUI. This is a lab build, not a supported distribution or production firewall release.

## Traffic and telemetry

```mermaid
flowchart LR
  C[Managed client] --> L[LAN bridge]
  L --> F[OPNsense: pf, NAT, Unbound, Suricata]
  F --> W[WAN bridge]
  W --> U[Upstream]
  L -. copied packet visibility .-> Z[Zeek]
  C -. explicit proxy .-> S[Squid URL policy]
  F -- syslog and EVE --> A[Alloy]
  Z -- JSON logs --> A
  S -- access logs --> A
  A --> O[Loki]
  O --> G[Grafana]
  P[Prometheus: health and performance] --> G
  N[LibreNMS: SNMPv3 polling] -. queries .-> F
  F -- NetFlow v9, pre-NAT LAN ingress --> D[nfdump collector]
```

Squid is an explicit proxy, not a transparent interceptor. The test policy must also deny direct web egress from the managed endpoint if proxy use is mandatory. Only managed test clients trust the lab CA, and only the test HTTPS destination is decrypted. Zeek reports observed protocols and traffic metadata; it does not replace commercial App-ID, decrypt arbitrary HTTPS, or guarantee classification of all encrypted apps. Suricata is signature-based IDS/IPS, not URL categorization. Unbound blocks domains, not URL paths. LibreNMS device polling, Prometheus metrics, Loki logs, and NetFlow are distinct feeds.

## Zeek: where to find it

The [bootstrap script](scripts/bootstrap-linux.sh) installs upstream Zeek 8.0 packages. The [sensor service](config/ngfw-zeek.service) loads the [local Zeek policy](config/zeek/ngfw.zeek) and listens on the inner firewall LAN tap. Its JSON logs are local under /var/log/ngfw-zeek; Alloy forwards them to the Grafana Zeek panel. Zeek does not appear in the OPNsense web menu.

## Status

The repository starts as a reproducible prototype. A valid disk container is not proof that the firewall boots, routes, blocks, logs, polls, or can boot a particular Dell. See [acceptance](docs/acceptance.md). Do not connect the WAN or install to bare metal until the appropriate gates pass.

## Installer USB

See [bootable USB installer design](docs/usb-installer.md). The ISO must pass an offline install and cold boot from the selected disk before release.

## Stage the firewall in a disposable Linux VM

Use a dedicated x86-64 Linux VM, not a production system. The staging script uses Python 3, curl, sha256sum, bzip2 and qemu-img. The QEMU service requires an independently verified staged disk, iproute2, QEMU, and KVM for normal operation. No upstream connectivity is configured by the example.

```sh
./scripts/stage-opnsense.sh ./state
sudo install -d -m 0750 /var/lib/ngfw
sudo install -m 0640 ./state/opnsense.qcow2 /var/lib/ngfw/opnsense.qcow2
```

The stage script pins the upstream compressed SHA-256 from the [OPNsense release notes](https://docs.opnsense.org/releases/CE_26.7.html), validates the QCOW2, then resizes the virtual disk before first boot. The installed software still needs patching before exposure.

## Sources

- [OPNsense IPS](https://docs.opnsense.org/manual/ips.html), [NetFlow](https://docs.opnsense.org/manual/netflow.html), [configuration backups and interface reassignment](https://docs.opnsense.org/manual/backups.html)
- [Zeek passive traffic monitoring](https://docs.zeek.org/en/current/about/monitoring.html)
- [Loki/Alloy log pipeline](https://grafana.com/docs/loki/latest/setup/install/) and [LibreNMS Docker](https://docs.librenms.org/Installation/Docker/)
