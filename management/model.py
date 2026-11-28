"""Candidate model. This module performs no live service actions."""
from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

# UI field key, label, type, default, help.
SECTIONS = (
    ("management", "Management access", "Define who may reach the management plane. This is separate from transit policy.", (
        ("management_rules", "Ingress interface and source allowlist", "rules", "", "One interface and one IPv4/IPv6 CIDR per row. A blank list represents default deny, not allow all."),
    )),
    ("routing", "Routing & IPv6 delegation", "Plan the appliance's addressing and routing settings.", (
        ("lan_network", "LAN IPv4 network", "ipv4net", "10.77.10.0/24", "An IPv4 network, not an interface address."),
        ("pd_enabled", "Request IPv6 prefix delegation", "bool", False, "A candidate setting; the upstream must actually delegate the subnet."),
        ("pd_hint", "IPv6 prefix length hint", "prefix", 56, "Accepts /48 through /64. The requested length is not a guarantee."),
        ("pd_lans", "Delegated LAN interface IDs", "lines", "", "One hexadecimal ID per line; check collisions against the requested prefix length."),
    )),
    ("firewall", "Firewall", "Plan the default policy and aliases without touching OPNsense.", (
        ("lan_default", "Default transit policy", ("deny", "allow"), "deny", "This does not set management access."),
        ("aliases", "Proposed network aliases", "aliases", "", "One NAME=address-or-CIDR per line."),
    )),
    ("dns", "Unbound DNS", "Stage DNS domain policy.", (
        ("dns_block", "Blocked domains", "domains", "", "One DNS domain per line. DNS cannot filter URL paths."),
    )),
    ("ips", "Suricata IPS", "Record inspection posture and interfaces.", (
        ("ips_mode", "Inspection mode", ("disabled", "ids", "ips"), "ids", "IDS detects; IPS can drop. Check interface support before applying."),
        ("ips_interfaces", "Inspection interfaces", "interfaces", "lan", "One interface per line."),
    )),
    ("proxy", "Squid URL policy", "Review the explicit proxy policy independently of DNS and IPS.", (
        ("proxy_mode", "Proxy inspection mode", ("hostname-only", "managed-client-tls"), "hostname-only", "Inspect TLS only for consenting, managed clients."),
        ("proxy_block", "Blocked path prefixes", "paths", "/uploads", "One exact prefix per line; no executable expressions."),
    )),
    ("zeek", "Zeek sensor", "Stage capture and log retention settings.", (
        ("zeek_if", "Sensor interface", "interface", "ngfw-lan0", "Capture on the pre-NAT side to retain client identity."),
        ("zeek_days", "Retention days", "days", 7, "Retention recommendation; not a running policy."),
    )),
    ("telemetry", "Grafana, Loki & Prometheus", "Stage retention and scrape settings. Local endpoint health is shown above.", (
        ("log_days", "Loki retention days", "days", 7, "Review disk limits separately."),
        ("scrape_seconds", "Prometheus scrape interval (seconds)", "seconds", 15, "5–3600 seconds."),
    )),
    ("librenms", "LibreNMS", "Stage device monitoring. SNMPv3 keys remain in LibreNMS, not here.", (
        ("poll_seconds", "Polling interval (seconds)", "seconds", 300, "5–3600 seconds; validate against poller capacity."),
    )),
    ("netflow", "NetFlow", "Stage the exporter and collector parameters.", (
        ("flow_format", "Flow format", ("v9", "ipfix"), "v9", "Confirm the selected format on both exporter and collector before applying."),
        ("flow_collector", "Private collector address", "private_ip", "10.77.10.2", "RFC1918 IPv4, IPv6 ULA, or loopback."),
        ("flow_port", "UDP collector port", "port", 2055, "1–65535."),
    )),
)
FIELDS = {key: (kind, default) for _, _, _, items in SECTIONS for key, _, kind, default, _ in items}
IFNAME = re.compile(r"[a-zA-Z][a-zA-Z0-9_.:-]{0,31}\Z", re.ASCII)
ALIAS = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,31}\Z", re.ASCII)
DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z", re.ASCII)
PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128")]


def lines(value: str) -> list[str]:
    result = [v.strip() for v in value.splitlines() if v.strip()]
    if len(result) > 64 or any(len(v) > 300 for v in result):
        raise ValueError("Use up to 64 rows of 300 characters each.")
    if len(set(result)) != len(result):
        raise ValueError("Remove duplicate rows.")
    return result


def interface(value: str) -> str:
    if not IFNAME.fullmatch(value):
        raise ValueError("Enter a single interface ID, such as lan, opt1 or labreview0.")
    return value


def validate_rule_rows(entries):
    result = []
    seen = {}
    if len(entries) > 32:
        raise ValueError("Allow up to 32 management rows.")
    for name, source in entries:
        if not (name or source):
            continue
        name = interface(name)
        if "%" in source:
            raise ValueError("Choose the ingress interface separately; a source CIDR cannot contain an IPv6 zone ID.")
        net = ipaddress.ip_network(source, strict=True)
        multicast = ipaddress.ip_network("224.0.0.0/4" if net.version == 4 else "ff00::/8")
        if net.prefixlen == 0 or net.overlaps(multicast) or net.network_address.is_unspecified:
            raise ValueError("Use a specific unicast management source, never any, unspecified or multicast.")
        if net.version == 6 and (net.overlaps(ipaddress.ip_network("::ffff:0:0/96"))):
            raise ValueError("Enter IPv4-mapped management sources as ordinary IPv4 CIDRs.")
        key = (name, net.version)
        if any(net.overlaps(x) for x in seen.setdefault(key, [])):
            raise ValueError(f"Remove overlapping or duplicate sources on {name}, IPv{net.version}.")
        seen[key].append(net)
        result.append({"interface": name, "source": str(net)})
    return result


def parse_field(kind, raw):
    if len(raw) > 21000 or "\0" in raw:
        raise ValueError("Invalid field size.")
    if isinstance(kind, tuple):
        if raw not in kind:
            raise ValueError("Choose one of the listed options.")
        return raw
    if kind == "bool":
        if raw not in ("on", ""):
            raise ValueError("Invalid checkbox.")
        return raw == "on"
    if kind == "ipv4net":
        return str(ipaddress.IPv4Network(raw))
    if kind == "interface":
        return interface(raw)
    if kind == "private_ip":
        addr = ipaddress.ip_address(raw)
        if not any(addr.version == n.version and addr in n for n in PRIVATE):
            raise ValueError("Use RFC1918, ULA or a loopback address.")
        return str(addr)
    if kind in ("days", "seconds", "port", "prefix"):
        lower, upper = {"days": (1, 365), "seconds": (5, 3600), "port": (1, 65535), "prefix": (48, 64)}[kind]
        raw = raw.removeprefix("/") if kind == "prefix" else raw
        if not re.fullmatch(r"[0-9]{1,5}", raw) or not lower <= int(raw) <= upper:
            raise ValueError(f"Enter a number between {lower} and {upper}.")
        return int(raw)
    values = lines(raw)
    if kind == "domains":
        lower = [v.lower().rstrip(".") for v in values]
        if any(len(v) > 253 or not DOMAIN.fullmatch(v) for v in lower) or len(set(lower)) != len(lower):
            raise ValueError("Use unique DNS domains, without URL attributes or wildcards.")
        return lower
    if kind == "paths":
        if any(not re.fullmatch(r"/[A-Za-z0-9._~/-]*", v) or v == "/" or ".." in v.split("/") or "//" in v for v in values):
            raise ValueError("Use a specific URL path like /uploads, without escapes, query or dot segments.")
        return values
    if kind == "aliases":
        result = {}
        for value in values:
            name, _, net = value.partition("=")
            if not ALIAS.fullmatch(name) or any(key.casefold() == name.casefold() for key in result):
                raise ValueError("Use unique NAME=address-or-CIDR entries.")
            result[name] = str(ipaddress.ip_network(net))
        return result
    if kind == "interfaces":
        return [interface(v) for v in values]
    if kind == "lines":
        if any(not re.fullmatch(r"[0-9a-fA-F]{1,4}", v) for v in values):
            raise ValueError("Use hexadecimal IDs between 0 and ffff.")
        return [int(v, 16) for v in values]
    raise ValueError("Unsupported field.")


def parse_profile(post):
    profile, errors = {}, []
    for key, (kind, _) in FIELDS.items():
        try:
            if kind == "rules":
                names, sources = post.get("mgmt_interface", []), post.get("mgmt_source", [])
                if len(names) != len(sources):
                    raise ValueError("Every management source requires an ingress interface.")
                profile[key] = validate_rule_rows([(n.strip(), s.strip()) for n, s in zip(names, sources)])
            else:
                values = post.get(key, [""])
                if len(values) != 1:
                    raise ValueError("Duplicate field.")
                profile[key] = parse_field(kind, values[0] if kind in ("lines", "aliases", "domains", "paths", "interfaces") else values[0].strip())
        except ValueError as err:
            errors.append((key, str(err)))
    if "pd_hint" in profile and "pd_lans" in profile:
        ids = profile["pd_lans"]
        if len(set(ids)) != len(ids) or any(v >= 2**(64-profile["pd_hint"]) for v in ids):
            errors.append(("pd_lans", "LAN IDs must be unique and fit the chosen prefix hint. A /64 permits only ID 0."))
        if profile.get("pd_enabled") and not ids:
            errors.append(("pd_lans", "Provide at least one LAN ID for a delegation candidate."))
    if profile.get("ips_mode") in ("ids", "ips") and not profile.get("ips_interfaces"):
        errors.append(("ips_interfaces", "Select at least one inspection interface."))
    return profile, errors


def default_profile():
    return {key: ([] if kind == "rules" else parse_field(kind, "on" if default is True else "" if default is False else str(default))) for key, (kind, default) in FIELDS.items()}


class Conflict(ValueError):
    pass


class Candidates:
    def __init__(self, path: Path):
        self.path = path
        with closing(self.connect()) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS candidates(revision INTEGER PRIMARY KEY, parent INTEGER, created TEXT NOT NULL, note TEXT NOT NULL, profile TEXT NOT NULL)")
            db.execute("INSERT OR IGNORE INTO candidates VALUES (0,NULL,?,?,?)",
                       (self.now(), "Initial proposal. Nothing applied.", json.dumps(default_profile(), sort_keys=True)))

    def connect(self):
        db = sqlite3.connect(self.path, timeout=4)
        db.row_factory = sqlite3.Row
        return db

    @staticmethod
    def now():
        return datetime.now(timezone.utc).isoformat(timespec="seconds")

    @staticmethod
    def unpack(row):
        if row is None:
            return None
        data = dict(row)
        data["profile"] = json.loads(data["profile"])
        return data

    def head(self):
        with closing(self.connect()) as db:
            return self.unpack(db.execute("SELECT * FROM candidates ORDER BY revision DESC LIMIT 1").fetchone())

    def get(self, revision):
        with closing(self.connect()) as db:
            return self.unpack(db.execute("SELECT * FROM candidates WHERE revision=?", (revision,)).fetchone())

    def history(self):
        with closing(self.connect()) as db:
            return [dict(row) for row in db.execute("SELECT revision,parent,created,note FROM candidates ORDER BY revision DESC LIMIT 30")]

    def save(self, parent, profile, note):
        with closing(self.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            head = db.execute("SELECT max(revision) FROM candidates").fetchone()[0]
            if head != parent:
                raise Conflict("A newer candidate already exists. Reload and review it before saving.")
            if head >= 4096:
                raise Conflict("Candidate history is full; archive it before adding more.")
            db.execute("INSERT INTO candidates VALUES (?,?,?,?,?)",
                       (head + 1, parent, self.now(), note, json.dumps(profile, sort_keys=True)))
            return head + 1
