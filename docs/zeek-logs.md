# Zeek logs in Grafana

Open **Dashboards → NGFW → NGFW | Zeek Logs**. Start with **Last 2 hours**. All views use Zeek records from Loki, not a NetFlow export or a packet capture.

- **Sankey:** Choose **Log type** to refresh Sankey, Counts and Raw Zeek records together. Source IP is on the left and destination IP on the right. The 20 highest-count directional pairs for the selected type and time window are shown. Thicker links mean more records, not more bytes. **conn** counts connections; **dns**, **ssl**, and **http** count their respective events, not unique connections. Hover on a link for its count. The native **Counts** chart shows the same ranked pairs without a plugin.
- **DNS queries:** Read the query name, type, response code and answers alongside the client and resolver. Answers can be empty. Encrypted DNS and cached responses can limit visibility.
- **TLS handshakes:** Look for server name (SNI), TLS version, cipher and whether the handshake was established. SNI can be absent. Encrypted URL paths are not shown.
- **HTTP requests:** Read method, host, URI and response status on traffic the sensor can see in plaintext.
- **Connection details:** Read the source and destination IPs/ports, the detected service, connection state and bytes in both directions. Match **Zeek UID** across records from the same connection. Correlate DNS and web requests by client IP and time because they usually use different connections.
- **Raw Zeek records:** Select the log type at the top to inspect the original JSON, including optional fields and any record the parsed views filtered out. The four parsed tables remain visible for side-by-side analysis.

The Sankey requires the [NetSage Sankey panel from the Grafana plugin catalog](https://grafana.com/grafana/plugins/netsage-sankey-panel/). Use a catalog-signed package and keep normal Grafana signature and authentication checks enabled. If the plugin is missing, use **Counts**. For busy appliances, shorten the dashboard range: the count query groups real connection records by their endpoint pair at query time.

The preview used the signed NetSage 1.1.4 release. It rendered 20 actual weighted links in Chrome. Keep the numeric field when shaping the Loki data; a name-based inclusion filter can discard it when the browser changes the field display name. Without that field the plugin leaves the panel blank even though the Loki query returns records.

The log tables retain only the displayed fields from each Loki Line frame. They parse the original JSON rather than treating periods in Zeek fields such as `id.orig_h` as nested objects. The ranking uses explicit LogQL aliases for those literal keys. Network telemetry can include names and URIs with sensitive information; treat data exported from the panels as internal.
