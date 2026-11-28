# Grafana: NGFW monitoring

Grafana is the viewing layer. Prometheus scrapes metrics, Loki stores logs sent by Alloy, and a NetFlow collector decodes flow exports. Grafana does not inspect packets or receive NetFlow datagrams directly.

## Start here

1. In Grafana, open **Dashboards → NGFW**. Start with **Collector Health**, select **Last 1 hour**, and check that the expected Prometheus scrape targets show **Up**. Use a longer time range on a quiet network.
2. Open **Traffic & Applications** for LAN interface receive/transmit rates and Zeek HTTP/TLS metadata. Zeek observes traffic visible to its sensor; TLS metadata does not imply HTTPS decryption or reveal encrypted URL paths. This is observed protocol metadata, not vendor-style App-ID classification or enforcement.
3. Open **Policy & Threats** to see OPNsense firewall decisions, Unbound DNS messages, Suricata security events, and Squid proxy decisions. A firewall rule must log for its decisions to be visible. Proxy decisions only cover requests sent through the proxy. DNS logs show the names the resolver sees, not HTTPS paths. Suricata notifications do not establish that an event was blocked; inspect the message and configured IDS/IPS mode.
4. Return to **Collector Health** to correlate symptoms with scrape durations, available disk space, and how recently Loki saw events. A source with no records isn't proof of zero traffic or a healthy collector.

| Dashboard | Repository file | Data sources |
| --- | --- | --- |
| Overview | [ngfw-dashboard.json](../config/grafana/ngfw-dashboard.json) | Prometheus, Loki |
| Traffic & Applications | [ngfw-traffic-applications.json](../config/grafana/ngfw-traffic-applications.json) | Prometheus, Loki |
| Zeek Logs | [ngfw-zeek-logs.json](../config/grafana/ngfw-zeek-logs.json) | Loki |
| Policy & Threats | [ngfw-policy-threats.json](../config/grafana/ngfw-policy-threats.json) | Loki |
| Collector Health | [ngfw-collector-health.json](../config/grafana/ngfw-collector-health.json) | Prometheus, Loki |
| NetFlow Explorer | [ngfw-netflow.json](../config/grafana/ngfw-netflow.json) | Loki |

The dashboards use the existing provisioned data source UIDs `ngfw_prom` and `ngfw_loki`. The existing file provider reads `/var/lib/grafana/ngfw-dashboards` and displays the JSON files in **NGFW**. Put the JSON files beside the existing dashboard on the Grafana host (or in the build source mapped to that provider path); keep the repository JSON as the source of truth. See [Grafana file provisioning](https://grafana.com/docs/grafana/latest/administration/provisioning/).

The appliance default belongs in Grafana server configuration: `[users]` → `default_theme = light`. If an existing account still shows dark mode, choose **Light** in its **Profile → Preferences**. A saved preference can override the server default; the theme is not determined by the dashboard JSON. See [Grafana configuration](https://grafana.com/docs/grafana/latest/setup-grafana/configure-grafana/#default_theme) and [preference precedence](https://grafana.com/docs/grafana/latest/administration/organization-preferences/).

## Verify live telemetry, one feed at a time

In **Explore**, select the provisioned Loki data source, use the table to run one query at a time, and compare returned timestamps with the action taken. Use an authorized lab endpoint and harmless traffic. Start with a narrow time window to make each event easy to find.

| Feed | Explore query | What to check |
| --- | --- | --- |
| Zeek HTTP | `{job="zeek",filename=~".*/http[.]log"}` | Request a known lab plaintext HTTP page through the observed link. Find the matching event. |
| Zeek TLS | `{job="zeek",filename=~".*/ssl[.]log"}` | Open a permitted HTTPS site from that same endpoint. Find TLS connection metadata, not the URL path. |
| OPNsense firewall | `{job="opnsense",app="filterlog"}` | Generate traffic matching an existing logged pass or block rule. Verify action, time, and interface. |
| Unbound | `{job="opnsense",app="unbound"}` | Query the lab resolver and confirm the expected message type is enabled. Query logging need not be enabled by default. |
| Suricata application flows | `{job="opnsense",app="suricata-app"} \| json kind="event_type" \| __error__="" \| kind="flow"` | Find the protocol and endpoints on a real [passive LAN flow](suricata-visibility.md). This is not an alert or an IPS drop. |
| Suricata alerts | `{job="opnsense",app="suricata"}` | Match an authorized, harmless lab test rule or correlate an existing event with the Suricata interface. A status message is not an alert. |
| Squid | `{job="squid"}` | Browse through the configured lab proxy. Compare allowed and denied requests against existing proxy policy. |

If a Zeek filename query is empty, try `{job="zeek"}` and expand the stream labels to confirm `filename` and which files actually exist. If one OPNsense application is missing, check `{job="opnsense"}`, the firewall's local logs, and the forwarded syslog application label before changing the dashboard. If all sources are absent, check Alloy reception and Loki ingestion. In Prometheus Explore, start with `up{job=~"prometheus|appliance|loki"}`: zero means a failed scrape, while no series calls for checking the exporter and scrape configuration.

## Feeds not assumed to be live

- **LibreNMS:** Its dashboard and device polling are separate from the optional Loki event view `{job="librenms"}`. Verify monitoring in LibreNMS and separately forward an event before declaring this panel live.
- **Unified-console audit:** The optional Loki view `{job="console"}` only shows forwarded events. A local audit record is not evidence of Grafana delivery. Do not forward credentials, session tokens, or sensitive request bodies.

The event-count charts show log lines in rolling five-minute windows, not distinct clients, malicious incidents, sessions, or unique requests. Missing streams remain empty rather than displaying synthetic series.
