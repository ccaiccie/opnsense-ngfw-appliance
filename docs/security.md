# Network and credential boundaries

- The Hyper-V test uses a new internal management switch and no default, physical, or Internet-facing switch. The inner WAN is a Linux bridge with no physical interface attached. Use a local synthetic WAN endpoint for enforcement tests.
- Hardware onboarding must require the operator to bind distinct WAN/LAN ports by detected MAC. Until then, fail closed and leave physical forwarding disabled. Keep a directly attached keyboard/monitor for rollback.
- The lab keeps Loki and Prometheus on loopback and uses explicit management access for Grafana. Do not expose GUI, NetFlow, SNMP, syslog, or the Squid port to WAN.
- OPNsense EVE can be forwarded by its syslog target. Preserve event time, firewall name, interface and rule/signature ID. Avoid usernames, paths, and source addresses as Loki index labels; filter those as event fields instead.
- Create unique first-boot passwords and a fresh per-install CA, if TLS inspection is enabled. Do not store reusable lab credentials, host SSH keys, database secrets, TLS private keys, packet captures, or log archives in Git. Export a scrubbed disk separately from the validation VM.
- TLS inspection is opt-in. Do not inspect unmanaged or pinned applications. Test HTTP/3 and other direct egress routes separately. Disable spoofed DNS paths when DNS filtering is mandatory.
