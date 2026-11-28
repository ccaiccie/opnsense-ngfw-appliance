"""Read-only, fixed local telemetry queries and bounded, server-rendered charts."""
import http.client
import json
import math
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from html import escape
from urllib.parse import urlencode

STEP = 300
WINDOW = 3600
BODY_LIMIT = 1024 * 1024
DASHBOARDS = (
    ("ngfw-appliance", "Appliance overview", "Traffic, policy decisions and ingestion in one dashboard."),
    ("ngfw-policy-threats", "Policy & threats", "Firewall pass/block, Unbound DNS, Squid decisions and Suricata alerts."),
    ("ngfw-traffic-applications", "Traffic & applications", "LAN throughput and observed application traffic; not App-ID enforcement."),
    ("ngfw-zeek-logs", "Zeek logs", "DNS, TLS, HTTP and connection records."),
    ("ngfw-netflow", "NetFlow Explorer", "Decoded flows, transport volume and busiest endpoints."),
    ("ngfw-collector-health", "Collector health", "Metrics scrape status, log intake, disk and integration readiness."),
)
SOURCES = (
    ("opnsense/filterlog", "Firewall"),
    ("opnsense/unbound", "Unbound DNS"),
    ("opnsense/suricata", "Suricata alerts stream"),
    ("opnsense/suricata-app", "Suricata passive protocol stream"),
    ("squid", "Squid proxy"),
    ("zeek", "Zeek"),
    ("netflow", "NetFlow"),
    ("console", "Management audit"),
    ("librenms", "LibreNMS event feed"),
)
SELECT = (
    ('sum(count_over_time({job="opnsense",app=~"filterlog|unbound|suricata|suricata-app"}[5m])) by (job,app)'),
    ('sum(count_over_time({job=~"squid|zeek|netflow|console|librenms"}[5m])) by (job)'),
)
PROM = {
    "LAN receive": '8 * sum(rate(node_network_receive_bytes_total{job="appliance",device="ngfw-lan0"}[5m]))',
    "LAN transmit": '8 * sum(rate(node_network_transmit_bytes_total{job="appliance",device="ngfw-lan0"}[5m]))',
}


def matrix(kind, query, end):
    port, path = {"prom": (9090, "/api/v1/query_range"), "loki": (3100, "/loki/api/v1/query_range")}[kind]
    start = end-WINDOW+STEP
    params = {"query":query, "start":start, "end":end, "step":STEP}
    if kind == "prom":
        params["timeout"] = "2s"
    else:
        params.update(start=str(start*10**9), end=str(end*10**9))
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.5)
    try:
        conn.request("GET", path+"?"+urlencode(params), headers={"Accept":"application/json"})
        reply = conn.getresponse()
        if reply.status != 200:
            return None
        raw = reply.read(BODY_LIMIT+1)
        if len(raw) > BODY_LIMIT:
            return None
        root = json.loads(raw)
        data = root["data"]
        series = data["result"]
        if root["status"] != "success" or data["resultType"] != "matrix" or not isinstance(series, list) or len(series) > 32:
            return None
        clean = {}
        for item in series:
            labels = item["metric"]
            job, app = labels.get("job",""), labels.get("app","")
            key = f"{job}/{app}" if job == "opnsense" else job
            if (kind == "loki" and key not in dict(SOURCES)) or (kind == "prom" and key != ""):
                continue
            if key in clean or len(item["values"]) > 12:
                return None
            points = {}
            for stamp, value in item["values"]:
                value = float(value)
                if stamp in range(start,end+1,STEP) and math.isfinite(value) and 0 <= value < 1e18:
                    points[int(stamp)] = value
            clean[key] = points
        return clean
    except (OSError, http.client.HTTPException, KeyError, TypeError, ValueError, AttributeError, OverflowError):
        return None
    finally:
        conn.close()


def snapshot():
    end = int(time.time())//STEP*STEP
    with ThreadPoolExecutor(max_workers=4) as pool:
        metrics = {name:pool.submit(matrix,"prom",query,end) for name,query in PROM.items()}
        logs = [pool.submit(matrix,"loki",query,end) for query in SELECT]
        log_rows = {}
        for names, future in zip((SOURCES[:4],SOURCES[4:]),logs):
            result = future.result()
            log_rows.update({key:None if result is None else result.get(key,{}) for key, _ in names})
        values = {}
        for name, future in metrics.items():
            result = future.result()
            values[name] = None if result is None else result.get("",{})
        return end, values, log_rows


def chart(label, points, end, unit):
    if points is None:
        body = "<p>Collector query unavailable.</p>"
    elif not points:
        body = "<p>No samples in this window.</p>"
    else:
        peak = max(points.values()) or 1
        bar = "".join(f'<rect x="{i*10+1}" y="{y:.2f}" width="7" height="{40-y:.2f}"/>'
                      for i, stamp in enumerate(range(end-WINDOW+STEP,end+1,STEP)) if stamp in points
                      for y in [40-max(1,min(40,40*points[stamp]/peak))])
        latest = max(points)
        when = datetime.fromtimestamp(latest,timezone.utc).strftime("%H:%M UTC")
        body = (f'<p><strong>{points[latest]:,.1f} {unit}</strong> <small>Latest sample: {when} · max {max(points.values()):,.1f}</small></p>'
                f'<svg viewBox="0 0 120 42" role="img" aria-label="Trend over one hour; missing samples are blank">{bar}</svg>')
    return f'<article class="card trend"><h3>{escape(label)}</h3>{body}</article>'


def dashboard_links(grafana_origin):
    if not grafana_origin:
        return '<p>Grafana links are not configured. Raw records require the authenticated Grafana portal.</p>'
    links = "".join(f'<li><a href="{escape(grafana_origin)}/d/{uid}" target="_blank" rel="noopener noreferrer">{title}</a><br>{detail}</li>'
                    for uid,title,detail in DASHBOARDS)
    return f'<p>Open raw records and detailed panels in Grafana using its own sign-in.</p><ul class="shortcuts">{links}</ul>'
