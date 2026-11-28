# Unified management console

The console organizes proposed settings for Management Access, OPNsense routing and DHCPv6-PD, firewall, Unbound, Suricata, Squid, Zeek, observability, LibreNMS and NetFlow. It includes fixed live HTTP health probes for available web backends. Saving or restoring a candidate does not call native APIs, reload a service, or change firewall state. A separately installed Linux lab adapter can explicitly apply **management ingress only**; all other sections remain proposals.

From the project root, as a dedicated unprivileged user, choose a private directory outside this checkout:

```sh
python3 -m management.app --state-dir "$HOME/.ngfw-management" --init --username admin
python3 -m management.app --state-dir "$HOME/.ngfw-management"
```

Visit http://127.0.0.1:8744/ from that host. Stdlib only (Python 3.10+). The console binds only to IPv4 loopback. Do not add wildcard binding, public ingress, or an automatic apply route. For a separately controlled TLS pass-through, use a locally supplied certificate and key with `--cert`, `--key`, and (if required) exact `--presentation-host NAME:PORT`. The console accepts only that Host (or the local Host), does not trust forwarded headers, and only marks cookies Secure when it has its own TLS. Gate any non-loopback path by source and interface. State stores a salted PBKDF2 verifier and candidate/audit history; protect the directory and never put keys, passwords or device credentials in candidate fields or notes. Sessions are in-memory and expire after 30 minutes.

`--init` is an offline/local provisioning step, not a service invocation. Choose a unique, strong, per-installation bootstrap password at the hidden prompt. No shared password or username is implicit. The first authenticated session is restricted to password change and sign-out. Set a different password (16–256 characters and at least eight distinct characters), confirm it, and sign in again. A successful change atomically replaces the verifier and invalidates every prior session; the requirement remains cleared after restart.

To upgrade a former password-only installation, stop the old service and run the following as the same unprivileged console service account, against its **existing** protected state directory. It preserves the PBKDF2 salt and hash without asking for or printing any password. It refuses already migrated or malformed records and starts no listener. Restart the updated console only after the installer finishes; the selected username is `admin`, with the same per-installation bootstrap password until the operator changes it:

```sh
python3 -B -m management.app --state-dir "$HOME/.ngfw-management" --migrate-verifier --username admin
```

At startup the operator may add links using `--portal-opnsense https://firewall.example.test/`, `--portal-grafana https://grafana.example.test/`, and `--portal-librenms https://monitoring.example.test/`. These are fixed browser shortcuts to separately authorized HTTPS consoles, never server-side probes or editable candidate settings. The links open in new tabs and do not carry this console's credentials. Leave an unavailable service unset; LibreNMS is not evidence of verified SNMP polling.

Health probes neither use user-entered addresses nor follow redirects. OPNsense's fixed lab HTTPS probe requires `--opnsense-pin` with a SHA-256 leaf fingerprint previously verified through the trusted console. This verifies the TLS peer before it sends the HTTP request; do not derive the pin from an untrusted connection. Grafana, Loki, Prometheus and LibreNMS probes use fixed loopback addresses and check HTTP status only. Healthy is not evidence that every data feed works. Use native OPNsense GUI to inspect/apply firewall/DNS/IPS; Grafana Explore to confirm telemetry; LibreNMS to verify actual SNMP polling; service-specific workflows for the other settings.

On Ubuntu, opt into fixed, read-only systemd status probes with `--local-units`. These report whether the Squid, Zeek, Alloy and NetFlow units are active; they do not verify traffic or change any service.

## Management-access candidate contract (schema 1)

`GET /export/<revision>` requires login and returns JSON with integer `schema_version: 1`, boolean `applied: false`, integer `revision`, previous revision `parent` (null for initial revision), UTC timestamp `created`, audit `note`, and typed object `profile`. The access field is:

```json
{
  "management_rules": [
    {"interface": "labreview0", "source": "192.0.2.10/32"},
    {"interface": "labmgmt0", "source": "2001:db8::10/128"}
  ]
}
```

Interpret each row as a conjunction: interface AND source CIDR must match; rows are a union. A host address is normalized to /32 or /128; there is no wildcard interface, any-source CIDR, or implicit network fallback. Other paths default deny management in the candidate. IPv4 and IPv6 overlap checks are per-interface and per-family; the same CIDR on different interfaces is intentionally a separate row. `profile.lan_default` is independent transit policy. This export does NOT retain or describe live rescue-plane rules.

## Optional live adapter: rescue-console handoff

Default off. The adapter is restricted to the isolated Ubuntu appliance **preview NIC `labreview0`**. It rejects unknown interfaces, `labmgmt0`, data-plane bridges, ambiguous or overlapping sources, non-reserved ports, and extra RPC fields. It never changes OPNsense/PF, routes, forwarding settings, interfaces, or other nftables tables. Its managed interface permits IPv4 DHCP replies, minimal IPv6 neighbor discovery, and explicitly matched source+interface TCP management traffic. Other input on that interface and any forwarding to or from it are denied. A previous TCP session cannot bypass a newly restrictive input rule through conntrack: every inbound packet is checked.

1. From the protected Hyper-V/serial console, confirm a separate working authenticated rescue path. Copy the reviewed Python package into a **root-owned, non-writable** install tree at `/opt/ngfw-management/management`; never run a root service from a GUI user's checkout or from a GUI-writable parent. Review the service template `management/ngfw-management-adapter.service`. Use a dedicated non-root GUI user and group for UNIX socket access. The socket checks Linux peer UID in addition to filesystem mode.
2. Create the root-owned configuration directory `/etc/ngfw-management` and `adapter.json`. Set the actual UID/GID of your dedicated account/group. Example form (documentation-only source addresses; use your verified lab sources):

   ```json
   {
     "client_uid": 1800,
     "socket_gid": 1800,
     "interfaces": ["labreview0"],
     "tcp_ports": [8744, 13000, 18443, 18444],
     "baseline": [{"interface": "labreview0", "source": "192.0.2.27/32"}]
   }
   ```

   Start only from the rescue console after checking the actual NIC and listener ports. Starting installs the confirmed policy or configured baseline in dedicated table `inet ngfw_management`. Before handoff, keep the existing `ngfw_review` guard and any relay's source restriction. Accepts by this table cannot override a later drop in another table, and the TCP relay may still reject newly allowed clients. Adjust that separate guard/relay only in a controlled manual handoff from rescue after checking positive and negative paths. Never flush the ruleset.
3. Launch the unprivileged GUI with `--apply-adapter`. Save a candidate, review the canonical rule rows, acknowledge the rescue prerequisite, then choose **Apply revision as a trial**. Saving and exporting continue to do no live writes. Apply validates a fixed JSON shape and runs `nft -c -f -` followed by one atomic batch for the dedicated table; the [nftables reference](https://netfilter.org/projects/nftables/manpage.html) documents idempotent table creation.
4. Before confirmation, test the **actual** endpoint from a new allowed connection (each intended IP family) and a deliberately excluded source. Do not rely on a still-open dashboard or on whether the preview loaded earlier. When you are satisfied, use the protected root console to run `python3 -B -m management.apply_adapter issue-code` from `/opt/ngfw-management`; type the one-time code into the authenticated GUI on a fresh allowed path. The GUI cannot issue the code and the loopback app behind a relay does not attest the remote peer. A 90-second trial restores the confirmed policy on timeout, explicit rollback, or normal daemon stop; restart reapplies the persisted confirmed baseline after a crash. A rollback failure is surfaced as a recovery error and retried. Do not disable the rescue path.
5. Confirmed revisions persist independently of the browser's candidate history. A later change requires another trial. To back out mid-trial from the root console, use `python3 -B -m management.apply_adapter rollback`; to restore a historical applied policy after confirmation, stage its saved rules as a new candidate and run a new controlled trial. Restoring a candidate alone does not alter live policy.

The tests cover the GUI's HTTP controls and adapter policy generation/validation/state machine with a fake runner. They do not invoke nft, enable a guest listener, or verify kernel ingress filtering. Before using the adapter, run a separate lab acceptance test of real IPv4/IPv6 rules, timeout, restart recovery, existing TCP removal, and preservation of rescue access.

## Configuration, telemetry and Grafana

Start at the authenticated appliance console. **Configuration** shows candidate
profiles, management ingress actions and native OPNsense shortcuts. **Telemetry
& logs** provides read-only LAN throughput and received log counts, plus deep
links to Overview, Policy & Threats, Traffic & Applications, Zeek Logs, NetFlow
Explorer and Collector Health. Browsing raw log entries or changing firewall
configuration retains the corresponding native sign-in.

Enable inline summaries with the console's `--telemetry` flag. It needs the
existing localhost Prometheus (9090) and Loki (3100) listeners on the same
machine. Its fixed allowlisted queries cover the last 12 completed five-minute
intervals and are cached for 60 seconds. A collector error says unavailable;
no returned samples are not shown as zero. Raw log messages, backend label
values and query controls are not exposed through the console, and no collector
port, Grafana anonymous access, iframe embedding or extra credential is needed.
Set `--portal-grafana https://grafana.example.test:13000/` to match the
browser-reachable HTTPS Grafana base URL (include a configured Grafana subpath,
if any). The deep-link UIDs must match the provisioned dashboards. To verify:
log in to the console, open Telemetry & logs, confirm a recent traffic sample
and a newly collected log event with a completed interval, then open Policy &
Threats and verify the underlying records after Grafana sign-in.

The native OPNsense Reporting menu is an optional separate integration.
OPNsense documents module-provided
[Menu.xml and ACL files](https://docs.opnsense.org/development/examples/helloworld.html#plugin-to-the-menu-system).
Its [Core menu source](https://github.com/opnsense/core/blob/master/src/opnsense/mvc/app/models/OPNsense/Core/Menu/Menu.xml)
includes the Reporting node and external HTTPS link syntax. If a reverse link
is desired, use a version-matched packaged module registered under Reporting
with a minimal privilege-scoped local page linking to the appliance telemetry
URL. Test separately on the target OPNsense version and with a non-admin
before installing. Do not hand-edit Core XML, bypass either portal's
authentication, or depend on a cross-origin iframe. No reverse link is
installed by this change.

## Management audit logs

The console emits one JSON event per line to stdout (the service journal under
systemd). The fixed `ngfw-management-audit.v1` schema has `schema`, an RFC 3339
UTC `timestamp`, `actor` (configured local username, or `system`/`rescue` for
adapter-generated recovery events), `revision` (integer, or null for password
rotation), `action`, and `result`. Collect the console and optional adapter
units separately in Alloy and send their journals to Loki. Filter in Grafana
on `schema` before using the action/result fields; do not add revision or actor
as high-cardinality stream labels.

| Action | Result | Meaning |
| --- | --- | --- |
| `candidate.save`, `candidate.restore` | `draft` | Candidate saved to the revision database; nothing applied |
| `management.trial.start` | `pending` | Adapter installed a temporary management policy |
| `management.trial.confirm` | `applied` | Adapter persisted the confirmed policy |
| `management.trial.rollback` | `rolled_back` | Adapter restored the previous confirmed policy; revision identifies the cancelled trial |
| `management.trial.rollback` | `rollback_error` | Adapter recovery failed; investigate via the protected rescue console |
| `auth.password.rotate` | `changed` | New verifier stored and sessions revoked |

Events omit passwords, session and CSRF tokens, confirmation codes, notes,
request bodies, URLs and IPs. Free-form audit notes stay in the local
revision database. Journal delivery is best effort, not a durable or
tamper-proof audit trail. These events do not substitute for the native
firewall, DNS, inspection, proxy and flow logs.
