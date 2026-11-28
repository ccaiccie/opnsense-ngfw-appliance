"""Run with python -m management.app from the repository root."""
from __future__ import annotations

import argparse
import getpass
import hashlib
import hmac
import html
import http.client
import ipaddress
import json
import os
import re
import secrets
import ssl
import stat
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .model import Candidates, Conflict, SECTIONS, parse_profile
from .apply_adapter import rpc
from .audit import emit as audit
from .telemetry import SOURCES, chart, dashboard_links, snapshot

PROBES = (
    ("OPNsense HTTPS", "10.77.10.1", 443, "/", {200, 301, 302, 303}),
    ("Grafana", "127.0.0.1", 3000, "/api/health", {200}),
    ("Loki", "127.0.0.1", 3100, "/ready", {200}),
    ("Prometheus", "127.0.0.1", 9090, "/-/ready", {200}),
    ("LibreNMS web", "127.0.0.1", 8080, "/", {200, 301, 302, 303}),
)
MAX_POST = 65536
TTL = 1800
ASSET = Path(__file__).with_name("style.css")
PORTALS = (("opnsense", "OPNsense"), ("grafana", "Grafana"), ("librenms", "LibreNMS"))
UNITS = (
    ("Suricata / Unbound", None),
    ("Squid proxy", "squid.service"),
    ("Zeek sensor", "ngfw-zeek.service"),
    ("Alloy log shipper", "alloy.service"),
    ("NetFlow collector", "ngfw-flow.service"),
)


def escape(value):
    return html.escape(str(value), quote=True)


def derive(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)


def protect(path, data):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out:
        json.dump(data, out)


def valid_username(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9_.-]{0,31}", value, re.ASCII):
        raise ValueError("Username must start with a lowercase letter and contain up to 32 lowercase letters, digits, dots, dashes or underscores.")
    return value


def read_verifier(path, *, legacy=False):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or (os.name == "posix" and info.st_mode & 0o077) or info.st_size > 1024:
        raise ValueError("Expected a private, regular verifier file.")
    data = json.loads(path.read_text(encoding="utf-8"))
    expected = {"salt", "verifier"} if legacy else {"username", "salt", "verifier", "must_change_password"}
    if not isinstance(data, dict) or set(data) != expected:
        raise ValueError("Expected a password-only legacy verifier." if legacy else "No valid username-bound verifier. If upgrading, stop the old console and use --migrate-verifier --username NAME.")
    if not isinstance(data["salt"], str) or not re.fullmatch(r"[0-9a-f]{32}", data["salt"]) or not isinstance(data["verifier"], str) or not re.fullmatch(r"[0-9a-f]{64}", data["verifier"]):
        raise ValueError("Invalid PBKDF2 verifier record.")
    if not legacy:
        valid_username(data["username"])
        if type(data["must_change_password"]) is not bool:
            raise ValueError("Invalid password change policy.")
    return data


def migrate_verifier(path, username):
    username = valid_username(username)
    data = read_verifier(path, legacy=True)
    replace_verifier(path, {"username": username, "must_change_password": True, **data})


def replace_verifier(path, data):
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", prefix=".verifier-", dir=path.parent, delete=False) as out:
        staged = Path(out.name)
        try:
            json.dump(data, out)
            out.flush()
            os.fsync(out.fileno())
        except BaseException:
            out.close()
            staged.unlink(missing_ok=True)
            raise
    try:
        os.replace(staged, path)
    finally:
        staged.unlink(missing_ok=True)


def portal_url(value):
    if not value or len(value) > 500 or any(ord(c) < 33 or ord(c) > 126 for c in value) or "\\" in value or "?" in value or "#" in value:
        raise ValueError("Use a plain HTTPS URL without spaces, query, or fragment.")
    url = urlsplit(value)
    if url.scheme != "https" or not url.hostname or url.username is not None or url.password is not None or "%" in url.netloc or (url.port is not None and url.port < 1):
        raise ValueError("Use an HTTPS host and optional port/path, with no embedded credentials.")
    host = url.hostname
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or ":" in host or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in host.rstrip(".").split(".")):
            raise ValueError("Invalid portal hostname.")
    if not re.fullmatch(r"/[A-Za-z0-9._~/-]*", url.path or "/") or any(s in (".","..") for s in url.path.split("/")):
        raise ValueError("Use an ordinary HTTPS path without escapes or dot segments.")
    return value


def health_probe(item, pin):
    name, host, port, path, good = item
    conn = None
    try:
        if host == "10.77.10.1":
            if not pin:
                return {"name": name, "state": "Not configured", "detail": "Provide verified lab certificate SHA-256 to enable this probe."}
            # Certificate pin is verified before any HTTP bytes are sent.
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
            conn = http.client.HTTPSConnection(host, port, timeout=1.5, context=ctx)
            conn.connect()
            peer = conn.sock.getpeercert(binary_form=True)
            if not hmac.compare_digest(hashlib.sha256(peer).hexdigest(), pin):
                return {"name": name, "state": "Unverified", "detail": "Certificate fingerprint mismatch."}
        else:
            conn = http.client.HTTPConnection(host, port, timeout=1.5)
        conn.request("GET", path, headers={"Connection": "close"})
        r = conn.getresponse()
        return {"name": name, "state": "Responding" if r.status in good else "Not ready", "detail": f"HTTP {r.status}. No redirects followed."}
    except (OSError, http.client.HTTPException):
        return {"name": name, "state": "Unavailable", "detail": "Probe did not get an HTTP response."}
    finally:
        if conn:
            conn.close()


def unit_probe(item):
    name, unit = item
    if unit is None:
        return {"name": name, "state": "Native GUI", "detail": "These services run inside OPNsense; host systemd cannot inspect them."}
    try:
        output = subprocess.run(
            ["/usr/bin/systemctl", "--no-pager", "is-active", unit],
            check=False, capture_output=True, text=True, timeout=1.5,
        ).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        output = ""
    observed = output if output in {"active", "inactive", "failed", "unknown", "activating", "deactivating", "reloading"} else "unknown"
    return {"name": name, "state": observed.capitalize(), "detail": "Local systemd state only; not a traffic or data-flow test."}


class Console:
    def __init__(self, state, password_verifier, pin="", tls=False, public_host="", local_units=False, adapter_socket=None, *, username, portals=None, auth_path=None, must_change_password=False, telemetry=False):
        self.db = Candidates(state)
        self.verifier = password_verifier
        self.username = valid_username(username)
        self.auth_path = auth_path
        self.must_change_password = must_change_password
        self.portals = {k: portal_url(v) for k, v in (portals or {}).items() if k in dict(PORTALS)}
        self.telemetry = telemetry
        self.telemetry_lock = threading.Lock()
        self.telemetry_cache = None
        self.pin = pin
        self.tls = tls
        self.public_host = public_host
        self.local_units = local_units
        self.adapter_socket = adapter_socket
        self.lock = threading.RLock()
        self.health_lock = threading.Lock()
        self.sessions = {}
        self.cached_health = []
        self.checked_at = 0
        self.attempts = []

    def session(self, token, create=False, admin=False):
        with self.lock:
            now = time.monotonic()
            self.sessions = {k: v for k, v in self.sessions.items() if v["until"] > now}
            if create:
                if len(self.sessions) >= 256:
                    # No unbounded growth; evict the oldest unauthenticated session first.
                    victim = min(self.sessions, key=lambda k: (self.sessions[k]["admin"], self.sessions[k]["until"]))
                    self.sessions.pop(victim)
                token = secrets.token_urlsafe(32)
                self.sessions[token] = {"csrf": secrets.token_urlsafe(32), "admin": admin,
                                        "restricted": admin and self.must_change_password,
                                        "until": now + (TTL if admin else 300)}
            return token, self.sessions.get(token)

    def verify(self, username, password):
        with self.lock:
            now = time.monotonic()
            self.attempts = [t for t in self.attempts if t > now - 60]
            if len(self.attempts) >= 8:
                return None
            self.attempts.append(now)
        salt, expected = self.verifier
        user_ok = hmac.compare_digest(username.encode(), self.username.encode())
        pass_ok = len(password) <= 256 and hmac.compare_digest(derive(password, salt), expected)
        return user_ok and pass_ok

    def change_password(self, token, password):
        with self.lock:
            _, session = self.session(token)
            if not session or not session["admin"] or not self.must_change_password or self.auth_path is None:
                raise ValueError("Reauthenticate before changing the password.")
            if not 16 <= len(password) <= 256 or len(set(password)) < 8:
                raise ValueError("Use at least 16 characters with at least eight distinct characters.")
            old_salt, old_hash = self.verifier
            if hmac.compare_digest(derive(password, old_salt), old_hash):
                raise ValueError("Choose a different password.")
            salt = secrets.token_bytes(16)
            verifier = derive(password, salt)
            replace_verifier(self.auth_path, {"username":self.username, "salt":salt.hex(),
                             "verifier":verifier.hex(), "must_change_password":False})
            self.verifier = (salt, verifier)
            self.must_change_password = False
            self.sessions.clear()
            self.attempts.clear()
            audit("auth.password.rotate", "changed", self.username)

    def telemetry_snapshot(self):
        with self.telemetry_lock:
            now = time.monotonic()
            if self.telemetry_cache is None or now >= self.telemetry_cache[0]:
                self.telemetry_cache = (now + 60, snapshot())
            return self.telemetry_cache[1]

    def health(self):
        with self.health_lock:
            if time.monotonic() - self.checked_at > 12 or not self.cached_health:
                with ThreadPoolExecutor(max_workers=len(PROBES)+len(UNITS)) as pool:
                    checks = [pool.submit(health_probe, probe, self.pin) for probe in PROBES]
                    if self.local_units:
                        checks.extend(pool.submit(unit_probe, item) for item in UNITS)
                    self.cached_health = [check.result() for check in checks]
                self.checked_at = time.monotonic()
            return self.cached_health


def control(key, label, kind, value, hint, raw):
    if kind == "rules":
        options = '<datalist id="interfaces"><option value="labmgmt0"><option value="labreview0"><option value="lan"><option value="opt1"><option value="wg0"></datalist>'
        rows = list(value)
        rows.extend([{}] * min(3, 32-len(rows)))
        for_css = ""
        for idx, row in enumerate(rows):
            name, source = escape(row.get("interface", "")), escape(row.get("source", ""))
            for_css += f'<div class="rule-row"><input aria-label="Ingress interface {idx+1}" name="mgmt_interface" list="interfaces" placeholder="e.g. labmgmt0" value="{name}" maxlength="32"><input aria-label="Allowed source {idx+1}" name="mgmt_source" placeholder="e.g. 192.0.2.10/32 or 2001:db8::5/128" value="{source}" maxlength="70"></div>'
        return f'<fieldset><legend>{escape(label)}</legend>{options}<div class="rule-label"><span>Ingress interface</span><span>IPv4 / IPv6 source or CIDR</span></div>{for_css}<small>{escape(hint)} Save to add another set of blank rows. Clear both inputs to delete a row.</small></fieldset>'
    label = escape(label)
    kind_tuple = isinstance(kind, tuple)
    if kind_tuple:
        field = "<select id=\"{}\" name=\"{}\">{}</select>".format(key, key, "".join(f'<option{" selected" if value == opt else ""}>{escape(opt)}</option>' for opt in kind))
    elif kind == "bool":
        checked = " checked" if value else ""
        field = f'<input type="checkbox" id="{key}" name="{key}"{checked}>'
    elif kind in ("aliases", "domains", "paths", "interfaces", "lines"):
        if raw is not None:
            display = raw
        elif kind == "aliases":
            display = "\n".join(f"{n}={cidr}" for n, cidr in value.items())
        elif kind == "lines":
            display = "\n".join(f"{v:x}" for v in value)
        else:
            display = "\n".join(value)
        field = f'<textarea id="{key}" name="{key}" rows="3" maxlength="21000" spellcheck="false">{escape(display)}</textarea>'
    else:
        field = f'<input id="{key}" name="{key}" value="{escape(value)}" maxlength="128">'
    return f'<div class="field"><label for="{key}">{label}</label>{field}<small>{escape(hint)}</small></div>'


def html_page(title, content):
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} · NGFW Console</title><link rel="stylesheet" href="/style.css">
</head><body>{content}</body></html>"""


def portals_panel(portals):
    cards = []
    for slug, title in PORTALS:
        href = portals.get(slug)
        if href:
            action = f'<a href="{escape(href)}" target="_blank" rel="noopener noreferrer">Open {title} ↗</a><small>Uses its own login.</small>'
        else:
            detail = "SNMP polling is not verified." if slug == "librenms" else "No approved HTTPS shortcut configured."
            action = f"<span>Unavailable</span><small>{detail}</small>"
        cards.append(f"<article><strong>{title}</strong>{action}</article>")
    return '<section class="card" id="portals"><h2>Portals</h2><p>Open an approved native console in a new tab.</p><div class="health">'+"".join(cards)+"</div></section>"


def native_config_panel(portals):
    url = portals.get("opnsense")
    routes = (("Static routes", "/ui/routes"), ("Firewall aliases", "/ui/firewall/alias"),
              ("Firewall live decisions", "/ui/diagnostics/firewall/log"),
              ("Unbound report", "/ui/unbound/overview"), ("Traffic report", "/ui/diagnostics/traffic"))
    if url:
        parsed = urlsplit(url)
        base = f"{parsed.scheme}://{parsed.netloc}"
        links = "".join(f'<li><a target="_blank" rel="noopener noreferrer" href="{escape(base+path)}">{label}</a></li>'
                        for label,path in routes)
        content = f'<ul class="shortcuts">{links}</ul>'
    else:
        content = '<p>Native links are unavailable until the OPNsense portal is configured.</p>'
    return '<section class="card"><h2>Native OPNsense</h2><p>Configure live interface, routing, firewall, DNS and IPS settings in OPNsense with its own sign-in. The form below is a candidate, not an OPNsense read-back.</p>'+content+'</section>'


def apply_panel(app, csrf, revision):
    if app.adapter_socket is None:
        return '<section class="card"><h2>Live management access</h2><p>Apply adapter not configured. All changes remain candidates.</p></section>'
    try:
        state = rpc(app.adapter_socket, {"op": "status"})
    except (OSError, ValueError):
        return '<section class="card"><h2>Live management access</h2><p>Apply adapter unavailable. No live state verified.</p></section>'
    top = f'<p>Adapter state: <strong>{escape(state["state"])}</strong>. {escape(state["note"])}</p>'
    base = f'<p>Managed ingress: {escape(", ".join(state["managed_interfaces"]))}. TCP ports: {escape(", ".join(map(str,state["ports"])))}. Confirmed revision: {escape(state["confirmed_revision"] if state["confirmed_revision"] is not None else "local baseline")}.</p>'
    selected = state.get("pending_revision", revision)
    fields = f'<input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="revision" value="{escape(selected)}">'
    if "pending_revision" in state:
        actions = f"""<p>Candidate {escape(state['pending_revision'])} is in trial. About {escape(state['seconds_remaining'])} seconds remained at page load. Verify access on a second connection and get a one-time code from the protected root console.</p>
<form method="post" action="/confirm-access">{fields}<label for="confirm-code">Rescue confirmation code</label><input id="confirm-code" name="code" type="password" required autocomplete="off" maxlength="24">
<button>Confirm management trial</button></form>
<form method="post" action="/rollback-access">{fields}<button>Roll back management trial now</button></form>"""
    else:
        actions = f"""<p>This changes management ingress only, not transit. Keep console rescue available. The mandatory 90-second trial restores the last confirmed policy unless separately confirmed.</p>
<form method="post" action="/apply-access">{fields}<label><input type="checkbox" name="ack" required> I have a separate authenticated rescue console and intend to trial this saved revision.</label><button>Apply revision {revision} as a trial</button></form>"""
    return '<section class="card"><h2>Live management access</h2>'+top+base+actions+"</section>"


class Handler(BaseHTTPRequestHandler):
    server_version = "NGFW-Console"
    protocol_version = "HTTP/1.0"

    @property
    def app(self):
        return self.server.console

    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def log_message(self, *args):
        # Do not log login requests, cookie values or candidate contents.
        pass

    def send(self, code, body="", mime="text/html; charset=utf-8", cookies=None, location=None):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        # Same-origin navigational POSTs must not be given an opaque/null Origin.
        self.send_header("Referrer-Policy", "same-origin")
        if cookies is not None:
            self.send_header("Set-Cookie", cookies)
        if location:
            self.send_header("Location", location)
        self.end_headers()
        self.wfile.write(data)

    def cookie(self, value, seconds=TTL):
        return f'ngfw_session={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={seconds}'+("; Secure" if self.app.tls else "")

    def who(self):
        jars = SimpleCookie()
        try:
            jars.load(self.headers.get("Cookie", ""))
        except CookieError:
            return "", None
        raw = jars.get("ngfw_session")
        return self.app.session(raw.value if raw else "")

    def host_ok(self):
        host = self.headers.get("Host", "")
        port = self.server.server_port
        return len(self.headers.get_all("Host") or []) == 1 and host in {f"localhost:{port}", f"127.0.0.1:{port}", self.app.public_host} and bool(host)

    def login(self, note="", code=200):
        token, session = self.who()
        if not session or session["admin"]:
            token, session = self.app.session("", create=True)
        page = html_page("Sign in", f"""<main class="login"><div class="brand">NGFW / APPLIANCE</div>
<h1>Management console</h1><p>Sign in to review the lab and stage a configuration candidate.</p>
<p class="error" role="alert">{escape(note)}</p><form action="/login" method="post">
<input type="hidden" name="csrf" value="{session['csrf']}">
<label for="username">Username</label><input name="username" id="username" maxlength="32" autocomplete="username" autocapitalize="none" required>
<label for="password">Console password</label><input type="password" name="password" id="password" maxlength="256" autocomplete="current-password" required>
<button type="submit">Sign in</button></form></main>""")
        self.send(code, page, cookies=self.cookie(token, seconds=300))

    def rotation(self, session, note="", code=200):
        csrf = escape(session["csrf"])
        page = html_page("Change password", f"""<main class="login"><div class="brand">NGFW / APPLIANCE</div>
<h1>Change your password</h1><p>Set a new password before opening the console. You will sign in again after the change.</p>
<p class="error" role="alert">{escape(note)}</p><form action="/change-password" method="post">
<input type="hidden" name="csrf" value="{csrf}">
<label for="new-password">New password</label><input type="password" name="new_password" id="new-password" minlength="16" maxlength="256" autocomplete="new-password" required>
<label for="repeat-password">Repeat new password</label><input type="password" name="repeat_password" id="repeat-password" minlength="16" maxlength="256" autocomplete="new-password" required>
<small>Use at least 16 characters with at least eight distinct characters.</small><button>Change password</button></form>
<form action="/logout" method="post"><input type="hidden" name="csrf" value="{csrf}"><button class="quiet">Sign out</button></form></main>""")
        self.send(code, page)

    def dashboard(self, session, rev=None, raw=None, errors=None, status=200, notice=""):
        head = self.app.db.head()
        row = head if rev is None else self.app.db.get(rev)
        if row is None:
            return self.send(404, "Candidate not found.", "text/plain")
        p = row["profile"].copy()
        raw = raw or {}
        for key, arr in raw.items():
            if key in p and key != "management_rules":
                p[key] = arr[0] if arr else ""
        if raw:
            for _,_,_, fields in SECTIONS:
                for key,_,kind,_,_ in fields:
                    if kind == "bool":
                        p[key] = raw.get(key, [""])[0] == "on"
            p["management_rules"] = [{"interface": a, "source": b} for a, b in zip(raw.get("mgmt_interface", []), raw.get("mgmt_source", []))]
        csrf = escape(session["csrf"])
        nav = '<a href="/" aria-current="page">Configuration</a><a href="/telemetry">Telemetry &amp; logs</a><a href="#portals">Portals</a>'+"".join(f'<a href="#{slug}">{escape(label)}</a>' for slug, label, _, _ in SECTIONS)
        health = "".join(f'<article><strong>{escape(r["name"])}</strong><span>{escape(r["state"])}</span><small>{escape(r["detail"])}</small></article>' for r in self.app.health())
        errmap = dict(errors or [])
        if errmap:
            summary = '<ul class="error" role="alert">'+"".join(f"<li>{escape(msg)}</li>" for msg in errmap.values())+"</ul>"
        else:
            summary = ""
        fieldset = "".join(f'<section class="card" id="{slug}"><h2>{escape(label)}</h2><p>{escape(desc)}</p>'+ "".join(control(key, title, kind, p[key], tip, raw.get(key,[None])[0]) for key,title,kind,_,tip in items)+"</section>" for slug,label,desc,items in SECTIONS)
        preview = "".join(f'<tr><td>{escape(r["interface"])}</td><td>{escape(r["source"])}</td><td>Allow management</td></tr>' for r in row["profile"]["management_rules"])
        preview += '<tr><td>Any other</td><td>Any other</td><td>Deny management</td></tr>'
        history = "".join(f'<li><a href="/revision/{item["revision"]}">Revision {item["revision"]}</a> <time>{escape(item["created"])}</time> {escape(item["note"])}</li>' for item in self.app.db.history())
        scalar = lambda key, default="": escape(raw.get(key, [default])[0])
        form = f"""<form method="post" action="/save"><input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="parent" value="{head['revision']}">{fieldset}
<section class="card"><label for="note">Audit note (required)</label><input id="note" name="note" maxlength="240" value="{scalar('note')}" required>
<button>Save candidate</button></section></form>"""
        if row["revision"] != head["revision"]:
            form = f"""<form method="post" action="/restore"><input type="hidden" name="csrf" value="{csrf}">
<input type="hidden" name="parent" value="{head['revision']}"><input type="hidden" name="source_revision" value="{row['revision']}">
<label for="note">Reason for restoring as a new candidate</label><input id="note" name="note" maxlength="240" required>
<button>Restore candidate only</button></form>"""
        body = f"""<header><div><div class="brand">NGFW / APPLIANCE</div><h1>Management console</h1></div>
<form method="post" action="/logout"><input type="hidden" name="csrf" value="{csrf}"><button class="quiet">Sign out</button></form></header>
<div class="layout"><nav aria-label="Feature sections">{nav}</nav><main>
<section class="launch card"><div class="kicker">LAB CONFIGURATION · REVISION {row['revision']}</div>
<h2>Review before applying</h2><p>Saving a candidate never changes a backend. The optional adapter reports its own management-only apply state. Use native configuration and rollback workflows for all other settings.</p><p>{escape(notice)}</p>
<a href="/export/{row['revision']}">Export this candidate (JSON)</a> · <a href="/">Latest candidate</a></section>
{portals_panel(self.app.portals)}
{native_config_panel(self.app.portals)}
<section class="health" aria-label="HTTP endpoint health">{health}</section>
<details class="card"><summary>Candidate access preview and rollback safety</summary><table><thead><tr><th>Ingress</th><th>Allowed source</th><th>Policy</th></tr></thead><tbody>{preview}</tbody></table><p>Default deny is a proposal, not evidence of applied access. Keep a separate, authenticated hypervisor/serial console and an existing management session. Back up the real policy, verify the management path from a second session, and use the native rollback if access fails. Restoring a candidate does not restore any backend.</p></details>
{apply_panel(self.app, csrf, row["revision"])}
{summary}{form}<section class="card"><h2>Candidate audit history</h2><ul>{history}</ul></section>
</main></div>"""
        self.send(status, html_page("Overview", body))

    def telemetry_page(self, session):
        csrf = escape(session["csrf"])
        if self.app.telemetry:
            end, metrics, logs = self.app.telemetry_snapshot()
            traffic = "".join(chart(label, points, end, "bit/s") for label, points in metrics.items())
            activity = "".join(chart(label, logs.get(key), end, "records / 5 min") for key,label in SOURCES)
            panels = (f'<h2>LAN throughput</h2><div class="trend-grid">{traffic}</div>'
                      '<h2>Log activity by source</h2><p>These are received records, not attack or block counts. Missing samples can mean quiet traffic or missing ingestion; they are not plotted as zero.</p>'
                      f'<div class="trend-grid">{activity}</div>')
        else:
            panels = '<section class="card"><h2>Inline charts disabled</h2><p>Enable the console’s local telemetry reader to show Prometheus and Loki activity here.</p></section>'
        grafana = self.app.portals.get("grafana")
        base = grafana.split("/d/",1)[0].rstrip("/") if grafana else None
        body = f"""<header><div><div class="brand">NGFW / APPLIANCE</div><h1>Telemetry &amp; logs</h1></div>
<form method="post" action="/logout"><input type="hidden" name="csrf" value="{csrf}"><button class="quiet">Sign out</button></form></header>
<div class="layout"><nav aria-label="Console sections"><a href="/">Configuration</a><a href="/telemetry" aria-current="page">Telemetry &amp; logs</a><a href="#grafana">Grafana dashboards</a></nav><main>
<section class="card launch"><div class="kicker">Read-only · Last hour</div><h2>Traffic and security activity</h2>
<p>Prometheus measures interfaces. Loki counts collected events. The inline summaries do not require Grafana credentials or change Grafana access. <a href="/telemetry">Refresh</a></p></section>
{panels}<section class="card" id="grafana"><h2>Grafana dashboards</h2>{dashboard_links(base)}</section></main></div>"""
        self.send(200, html_page("Telemetry & logs", body))

    def do_GET(self):
        if not self.host_ok():
            return self.send(421, "Unexpected Host.", "text/plain")
        if self.path == "/style.css":
            return self.send(200, ASSET.read_text(encoding="utf-8"), "text/css")
        if self.path not in ("/", "/telemetry") and not re.fullmatch(r"/(?:export|revision)/[0-9]{1,8}", self.path):
            return self.send(404)
        _, session = self.who()
        if not session or not session["admin"]:
            return self.login()
        if session["restricted"]:
            return self.rotation(session, code=200 if self.path == "/" else 403)
        if self.path == "/telemetry":
            return self.telemetry_page(session)
        if self.path.startswith("/export/"):
            row = self.app.db.get(int(self.path.rsplit("/", 1)[1]))
            if not row:
                return self.send(404)
            doc = {"schema_version": 1, "applied": False, **row}
            return self.send(200, json.dumps(doc, indent=2), "application/json")
        revision = int(self.path.rsplit("/", 1)[1]) if self.path.startswith("/revision/") else None
        self.dashboard(session, rev=revision)

    def do_POST(self):
        if not self.host_ok():
            return self.send(421, "Unexpected Host.", "text/plain")
        if self.path not in ("/login", "/logout", "/change-password", "/save", "/restore", "/apply-access", "/confirm-access", "/rollback-access"):
            return self.send(404)
        length = self.headers.get("Content-Length", "")
        if self.headers.get("Transfer-Encoding") or len(self.headers.get_all("Content-Length") or []) != 1 or self.headers.get_content_type() != "application/x-www-form-urlencoded" or not re.fullmatch(r"[0-9]{1,6}", length) or not 0 < int(length) <= MAX_POST:
            return self.send(400, "Invalid form encoding or length.", "text/plain")
        try:
            form = parse_qs(self.rfile.read(int(length)).decode("utf-8"), keep_blank_values=True, max_num_fields=128, errors="strict")
        except (ValueError, TimeoutError):
            return self.send(400, "Invalid form.", "text/plain")
        origin = self.headers.get("Origin")
        if origin and origin != ("https://" if self.app.tls else "http://")+self.headers["Host"]:
            return self.send(403, "Origin check failed.", "text/plain")
        token, session = self.who()
        one = lambda k, default="": form.get(k, [default])[0] if len(form.get(k,[default])) == 1 else default
        if not session or not hmac.compare_digest(session["csrf"].encode(), one("csrf").encode()):
            note = "This form is out of date. Please enter your details again below."
            if self.path in ("/login", "/change-password"):
                if session and session["restricted"]:
                    return self.rotation(session, note, 403)
                if not session or not session["admin"]:
                    return self.login(note, 403)
            return self.send(403, "Session or CSRF verification failed.", "text/plain")
        if self.path == "/login":
            with self.app.lock:
                valid = self.app.verify(one("username"), one("password"))
                if valid:
                    self.app.sessions.pop(token, None)
                    new_token, _ = self.app.session("", create=True, admin=True)
            if not valid:
                return self.login("Too many attempts. Wait one minute." if valid is None else "Incorrect username or password.", 429 if valid is None else 401)
            return self.send(303, cookies=self.cookie(new_token), location="/")
        if not session["admin"]:
            return self.send(403, "Authentication required.", "text/plain")
        if self.path == "/logout":
            with self.app.lock:
                self.app.sessions.pop(token, None)
            return self.send(303, cookies=self.cookie("", seconds=0), location="/")
        if session["restricted"]:
            if self.path != "/change-password":
                return self.rotation(session, code=403)
            password = one("new_password")
            if not hmac.compare_digest(password.encode(), one("repeat_password").encode()):
                return self.rotation(session, "Passwords do not match.", 422)
            try:
                self.app.change_password(token, password)
            except ValueError as err:
                return self.rotation(session, str(err), 422)
            except OSError:
                return self.rotation(session, "Could not save the new password. Check the appliance console.", 503)
            return self.send(303, cookies=self.cookie("", seconds=0), location="/")
        if self.path == "/change-password":
            return self.send(403, "Password change is not required for this session.", "text/plain")
        if self.path in ("/apply-access", "/confirm-access", "/rollback-access"):
            if self.app.adapter_socket is None:
                return self.send(503, "Apply adapter is not configured.", "text/plain")
            value = one("revision")
            if not re.fullmatch(r"[0-9]{1,8}", value) or not self.app.db.get(int(value)):
                return self.send(400, "Unknown revision.", "text/plain")
            revision = int(value)
            if self.path == "/apply-access":
                if one("ack") != "on":
                    return self.dashboard(session, rev=revision, errors=[("access","Acknowledge rescue access before applying.")], status=422)
                row = self.app.db.get(revision)
                request = {"op":"apply", "revision":revision, "rules":row["profile"]["management_rules"]}
            elif self.path == "/confirm-access":
                request = {"op":"confirm", "revision":revision, "code":one("code")}
            else:
                request = {"op":"rollback", "revision":revision}
            try:
                result = rpc(self.app.adapter_socket, request)
            except OSError:
                return self.dashboard(session, rev=revision, errors=[("access","Apply adapter unavailable. Check the rescue console.")], status=503)
            except ValueError as err:
                return self.dashboard(session, rev=revision, errors=[("access",str(err))], status=422)
            action, expected, outcome = {
                "apply": ("start", "pending", "pending"),
                "confirm": ("confirm", "applied", "applied"),
                "rollback": ("rollback", "rolled-back", "rolled_back"),
            }[request["op"]]
            revision_matches = result.get({"apply":"pending_revision", "confirm":"confirmed_revision"}.get(request["op"])) == revision
            if result.get("state") == expected and (request["op"] == "rollback" or revision_matches):
                audit(f"management.trial.{action}", outcome, self.app.username, revision)
            return self.send(303, location=f"/revision/{revision}")
        note = one("note").strip()
        if not (1 <= len(note) <= 240) or not note.isprintable():
            return self.dashboard(session, raw=form if self.path=="/save" else None, errors=[("note","Provide an audit note (1–240 printable characters).")], status=422)
        if not re.fullmatch(r"[0-9]{1,8}", one("parent")):
            return self.send(400, "Invalid parent revision.", "text/plain")
        parent = int(one("parent"))
        if self.path == "/restore":
            source = one("source_revision")
            row = self.app.db.get(int(source)) if re.fullmatch(r"[0-9]{1,8}", source) else None
            if not row:
                return self.send(404)
            profile = row["profile"]
            note = f"Restored candidate {source}: {note}"
        else:
            profile, errors = parse_profile(form)
            if errors:
                return self.dashboard(session, raw=form, errors=errors, status=422)
        try:
            revision = self.app.db.save(parent, profile, note)
        except Conflict as error:
            return self.dashboard(session, errors=[("revision", str(error))], status=409)
        audit("candidate.restore" if self.path == "/restore" else "candidate.save", "draft", self.app.username, revision)
        self.send(303, location=f"/revision/{revision}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--state-dir", required=True, type=Path, help="Private state directory outside the source checkout.")
    ap.add_argument("--port", default=8744, type=int)
    setup = ap.add_mutually_exclusive_group()
    setup.add_argument("--init", action="store_true", help="Prompt for a one-install bootstrap password; does not start a listener.")
    setup.add_argument("--migrate-verifier", action="store_true", help="Bind a legacy password verifier to a chosen username and require rotation; stop the old service first.")
    ap.add_argument("--username", help="Explicit local account name, required for --init and --migrate-verifier.")
    ap.add_argument("--opnsense-pin", default="", help="SHA-256 fingerprint of the verified lab certificate, without colons.")
    ap.add_argument("--cert", type=Path, help="Optional locally supplied TLS certificate.")
    ap.add_argument("--key", type=Path)
    ap.add_argument("--presentation-host", default="", help="Explicit HTTPS host:port accepted for a management-only TLS pass-through.")
    ap.add_argument("--local-units", action="store_true", help="Read status for fixed Ubuntu service names; never changes them.")
    ap.add_argument("--apply-adapter", action="store_true", help="Use the separately installed Linux management-only trial adapter.")
    ap.add_argument("--telemetry", action="store_true", help="Read fixed hour summaries from colocated Prometheus and Loki.")
    for slug, name in PORTALS:
        ap.add_argument(f"--portal-{slug}", type=portal_url, help=f"Operator-approved HTTPS shortcut for {name}.")
    args = ap.parse_args()
    if (args.cert is None) != (args.key is None):
        ap.error("provide both --cert and --key")
    if args.presentation_host:
        if not args.cert or not re.fullmatch(r"[A-Za-z0-9.-]+:[0-9]{1,5}", args.presentation_host):
            ap.error("--presentation-host requires TLS and an explicit hostname:port")
    pin = args.opnsense_pin.casefold()
    if pin and not re.fullmatch(r"[0-9a-f]{64}", pin):
        ap.error("invalid OPNsense pin")
    if not 1024 <= args.port <= 65535:
        ap.error("port must be 1024–65535")
    os.umask(0o077)
    state = args.state_dir.resolve()
    if state.is_relative_to(Path(__file__).resolve().parent.parent):
        ap.error("place the state directory outside this source checkout")
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if os.name == "posix" and state.stat().st_mode & 0o077:
        ap.error("state directory must not be accessible to group/other (chmod 700)")
    auth = state / "password-verifier.json"
    if args.init or args.migrate_verifier:
        try:
            valid_username(args.username)
        except ValueError as err:
            ap.error(str(err))
    elif args.username is not None:
        ap.error("--username belongs to offline --init or --migrate-verifier only")
    if args.migrate_verifier:
        try:
            migrate_verifier(auth, args.username)
        except (OSError, ValueError) as err:
            ap.error(f"Migration refused: {err}")
        print("Legacy password verifier preserved. Username bound; password rotation required at next login. No listener started.")
        return
    if args.init:
        if auth.exists():
            ap.error("verifier already exists; initialization does not replace it")
        password = getpass.getpass("Set a console-only password (at least 16 characters): ")
        if not 16 <= len(password) <= 256 or password != getpass.getpass("Repeat password: "):
            ap.error("password length or confirmation failed")
        salt = secrets.token_bytes(16)
        protect(auth, {"username":args.username, "salt":salt.hex(), "verifier":derive(password, salt).hex(), "must_change_password":True})
        print("Console credential initialized. No network listener started.")
        return
    if not auth.is_file():
        ap.error("use --init first")
    try:
        cred = read_verifier(auth)
    except (OSError, ValueError) as err:
        ap.error(str(err))
    portals = {key: getattr(args, "portal_"+key) for key, _ in PORTALS if getattr(args, "portal_"+key)}
    console = Console(state/"candidates.sqlite", (bytes.fromhex(cred["salt"]), bytes.fromhex(cred["verifier"])), pin, bool(args.cert), args.presentation_host, args.local_units, Path("/run/ngfw-management/apply.sock") if args.apply_adapter else None, username=cred["username"], portals=portals, auth_path=auth, must_change_password=cred["must_change_password"], telemetry=args.telemetry)
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    srv.console = console
    if args.cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(args.cert, args.key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    print(f"Management console: {'https' if args.cert else 'http'}://127.0.0.1:{args.port}/ (candidate-only)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()


if __name__ == "__main__":
    main()
