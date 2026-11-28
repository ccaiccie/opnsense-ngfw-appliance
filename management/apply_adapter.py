"""Optional Linux root service. Only this module can change the dedicated nft table."""
from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import socketserver
import stat
import struct
import subprocess
import threading
from pathlib import Path
from time import monotonic

from .audit import emit as audit
from .model import interface, validate_rule_rows

TABLE = "ngfw_management"
ROOT_CONFIG = Path("/etc/ngfw-management/adapter.json")
RUN_DIR = Path("/run/ngfw-management")
STATE_DIR = Path("/var/lib/ngfw-management")
SOCKET = RUN_DIR / "apply.sock"
LIMIT = 8192
TRIAL_SECONDS = 90
RESCUE = frozenset(("lo", "labmgmt0", "ngfw-lan", "ngfw-wan"))
PREVIEW = frozenset(("labreview0",))
RESERVED_PORTS = frozenset((8744, 13000, 18443, 18444))


def validate_policy(rules, managed):
    if not isinstance(rules, list) or len(rules) > 32:
        raise ValueError("Invalid or oversized rule array.")
    pairs = []
    for r in rules:
        if type(r) is not dict or set(r) != {"interface", "source"}:
            raise ValueError("Every rule requires exactly interface and source.")
        name, source = r["interface"], r["source"]
        if type(name) is not str or type(source) is not str or name not in managed or not source or "%" in source or len(source) > 70:
            raise ValueError("Source or ingress interface is not allowed by the root adapter.")
        pairs.append((name, source))
    return validate_rule_rows(pairs)


def root_options(settings):
    if not isinstance(settings, dict) or set(settings) != {"client_uid", "socket_gid", "interfaces", "tcp_ports", "baseline"}:
        raise ValueError("Invalid root adapter configuration schema.")
    if any(type(settings[k]) is not int or settings[k] <= 0 for k in ("client_uid", "socket_gid")):
        raise ValueError("Configure a dedicated non-root GUI UID and socket group.")
    interfaces, ports = settings["interfaces"], settings["tcp_ports"]
    if not isinstance(interfaces, list) or not interfaces or any(type(n) is not str or interface(n) not in PREVIEW or n in RESCUE for n in interfaces) or len(set(interfaces)) != len(interfaces):
        raise ValueError("This lab adapter only manages labreview0; rescue and data interfaces are forbidden.")
    if not isinstance(ports, list) or not ports or any(type(n) is not int or n not in RESERVED_PORTS for n in ports) or len(set(ports)) != len(ports):
        raise ValueError("Ports must be a subset of 8744, 13000, 18443, 18444.")
    return settings["client_uid"], settings["socket_gid"], tuple(interfaces), tuple(sorted(ports)), validate_policy(settings["baseline"], interfaces)


def nft_policy(interfaces, ports, rules):
    rules = validate_policy(rules, interfaces)
    iface_set = "{ " + ", ".join(f'"{interface(n)}"' for n in interfaces) + " }"
    port_set = "{ " + ", ".join(str(p) for p in ports) + " }"
    parts = [
        f"add table inet {TABLE}",
        f"delete table inet {TABLE}",
        f"add table inet {TABLE}",
        f"add chain inet {TABLE} input {{ type filter hook input priority -110; policy accept; }}",
        f"add chain inet {TABLE} forward {{ type filter hook forward priority -110; policy accept; }}",
        f"add rule inet {TABLE} input iifname {iface_set} ip protocol udp udp sport 67 udp dport 68 accept",
        # IPv6 neighbor discovery is link-local and needs no router advertisements.
        f"add rule inet {TABLE} input iifname {iface_set} ip6 hoplimit 255 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept",
    ]
    for r in rules:
        family = "ip" if ipaddress.ip_network(r["source"]).version == 4 else "ip6"
        parts.append(f'add rule inet {TABLE} input iifname "{r["interface"]}" {family} saddr {r["source"]} tcp dport {port_set} counter accept')
    parts += [
        f"add rule inet {TABLE} input iifname {iface_set} counter drop",
        f"add rule inet {TABLE} forward iifname {iface_set} counter drop",
        f"add rule inet {TABLE} forward oifname {iface_set} counter drop",
    ]
    return "\n".join(parts) + "\n"


class Nft:
    def __call__(self, policy, check):
        cmd = ["/usr/sbin/nft"] + (["-c"] if check else []) + ["-f", "-"]
        result = subprocess.run(cmd, input=policy, text=True, capture_output=True, timeout=5, check=False,
                                env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"})
        if result.returncode:
            raise RuntimeError("Dedicated management policy was rejected by nft.")


class Adapter:
    def __init__(self, interfaces, ports, baseline, runner, save, confirmed=None, trial_seconds=TRIAL_SECONDS, timer=threading.Timer):
        self.interfaces = interfaces
        self.ports = ports
        self.runner = runner
        self.save = save
        self.timer = timer
        self.trial_seconds = trial_seconds
        self.lock = threading.RLock()
        self.confirmed = confirmed if confirmed is not None else (None, validate_policy(baseline, interfaces))
        self.pending = None
        self.last = "applied"
        self.last_note = "Confirmed management allowlist loaded."
        self.generation = 0
        self.clock = monotonic
        self.install(self.confirmed[1])

    def install(self, rules):
        script = nft_policy(self.interfaces, self.ports, rules)
        self.runner(script, True)
        self.runner(script, False)

    def status(self):
        r = {"state": self.last, "note": self.last_note, "confirmed_revision": self.confirmed[0],
             "managed_interfaces": list(self.interfaces), "ports": list(self.ports)}
        if self.pending is not None:
            r["pending_revision"] = self.pending["revision"]
            r["seconds_remaining"] = max(0, round(self.pending["deadline"] - self.clock()))
        return r

    def rollback(self, why, generation=None, audit_actor=None):
        with self.lock:
            if not self.pending or (generation is not None and self.pending["generation"] != generation):
                return self.status()
            revision = self.pending["revision"]
            try:
                self.install(self.confirmed[1])
            except Exception:
                self.last = "rollback-error"
                self.last_note = "Automatic recovery did not finish. Use the protected rescue console."
                if generation is not None:
                    t = self.timer(5, lambda: self.timer_rollback(generation))
                    t.daemon = True
                    t.start()
                audit("management.trial.rollback", "rollback_error", audit_actor or "system", revision)
                raise
            self.pending = None
            self.last = "rolled-back"
            self.last_note = why
            if audit_actor is not None:
                audit("management.trial.rollback", "rolled_back", audit_actor, revision)
            return self.status()

    def timer_rollback(self, generation):
        try:
            self.rollback("Trial expired; restored the previous confirmed policy.", generation, "system")
        except Exception:
            # rollback emits a fixed-schema failure event and schedules a retry.
            pass

    def dispatch(self, req, rescue=False):
        if not isinstance(req, dict) or type(req.get("op")) is not str:
            raise ValueError("Invalid request.")
        op = req["op"]
        with self.lock:
            if op == "status" and set(req) == {"op"}:
                return self.status()
            if op == "apply" and set(req) == {"op", "revision", "rules"}:
                revision = req["revision"]
                if type(revision) is not int or not 0 <= revision <= 4096:
                    raise ValueError("Invalid candidate revision.")
                if self.pending:
                    raise ValueError("Confirm or roll back the existing trial first.")
                rules = validate_policy(req["rules"], self.interfaces)
                self.generation += 1
                generation = self.generation
                self.install(rules)
                self.pending = {"rules": rules, "revision": revision, "deadline": self.clock()+self.trial_seconds,
                                "generation": generation, "code": None}
                self.last = "pending"
                self.last_note = "Trial active. Independently verify access; then obtain a code from the rescue console."
                t = self.timer(self.trial_seconds, lambda: self.timer_rollback(generation))
                t.daemon = True
                t.start()
                return self.status()
            if op == "issue-code" and set(req) == {"op"} and rescue:
                if not self.pending or self.clock() >= self.pending["deadline"]:
                    raise ValueError("No active trial.")
                code = secrets.token_hex(12)
                self.pending["code"] = code
                return {"code": code, **self.status()}
            if op == "confirm" and set(req) == {"op", "code", "revision"}:
                code = req["code"]
                if not self.pending or self.clock() >= self.pending["deadline"] or self.last != "pending":
                    raise ValueError("No active trial.")
                if type(req["revision"]) is not int or req["revision"] != self.pending["revision"]:
                    raise ValueError("Trial revision changed; reload before confirming.")
                if type(code) is not str or not re.fullmatch(r"[a-f0-9]{24}", code) or self.pending["code"] is None or not hmac.compare_digest(self.pending["code"], code):
                    raise ValueError("A one-time code from the separate rescue console is required.")
                new = self.pending["revision"], self.pending["rules"]
                self.save(new)
                self.confirmed = new
                self.pending = None
                self.last = "applied"
                self.last_note = "Trial confirmed from a rescue-issued code."
                return self.status()
            if op == "rollback" and (set(req) == {"op", "revision"} or (rescue and set(req) == {"op"})):
                if not rescue and (not self.pending or type(req["revision"]) is not int or req["revision"] != self.pending["revision"]):
                    raise ValueError("Trial revision changed; reload before requesting rollback.")
                return self.rollback("Trial cancelled; restored the previous confirmed policy.",
                                     audit_actor="rescue" if rescue else None)
            raise ValueError("Operation or request fields are not allowed.")


def strict_object(items):
    obj = {}
    for key, value in items:
        if key in obj:
            raise ValueError("Duplicate JSON key.")
        obj[key] = value
    return obj


def receive_line(stream):
    line = stream.readline(LIMIT+1)
    if not line or len(line) > LIMIT or not line.endswith(b"\n"):
        raise ValueError("Invalid or oversized frame.")
    return json.loads(line.decode("utf-8"), object_pairs_hook=strict_object)


def rpc(path, payload):
    data = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    if len(data) > LIMIT:
        raise ValueError("Request is too large.")
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(13)
        client.connect(str(path))
        client.sendall(data)
        with client.makefile("rb") as stream:
            reply = receive_line(stream)
    if not isinstance(reply, dict) or type(reply.get("ok")) is not bool:
        raise ValueError("Unexpected adapter reply.")
    if not reply["ok"]:
        raise ValueError(reply.get("error", "Adapter rejected the request."))
    return reply["result"]


def protected_dir(dir):
    info = dir.lstat()
    if info.st_uid != 0 or not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o022:
        raise RuntimeError(f"Expected non-writable, root-owned directory {dir}.")


def read_root_json(path):
    fd = os.open(path, os.O_NOFOLLOW | os.O_RDONLY)
    with os.fdopen(fd, "rb") as f:
        info = os.fstat(f.fileno())
        if info.st_uid != 0 or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or info.st_size > LIMIT:
            raise RuntimeError(f"Expected restricted root-owned configuration file {path}.")
        return json.load(f, object_pairs_hook=strict_object)


def persist(path, value):
    tmp = path.with_name(path.name+".new")
    fd = os.open(tmp, os.O_CREAT | os.O_TRUNC | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            json.dump({"revision": value[0], "rules": value[1]}, out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, path)
        dirfd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        tmp.unlink(missing_ok=True)


def serve():
    if os.getuid() != 0 or not hasattr(socket, "SO_PEERCRED"):
        raise RuntimeError("Linux root service required.")
    os.umask(0o077)
    for directory in (ROOT_CONFIG.parent, STATE_DIR, RUN_DIR):
        protected_dir(directory)
    uid, gid, interfaces, ports, baseline = root_options(read_root_json(ROOT_CONFIG))
    for name in interfaces:
        socket.if_nametoindex(name)
    path = STATE_DIR / "confirmed.json"
    confirmed = None
    if path.exists():
        old = read_root_json(path)
        revision = old["revision"]
        if type(revision) is not int or not 0 <= revision <= 4096:
            raise RuntimeError("Invalid confirmed revision.")
        confirmed = revision, validate_policy(old["rules"], interfaces)
    adapter = Adapter(interfaces, ports, baseline, Nft(), lambda state: persist(path, state), confirmed)

    class Handler(socketserver.StreamRequestHandler):
        timeout = 3
        def handle(self):
            size = struct.calcsize("=iii")
            _, peer, _ = struct.unpack("=iii", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, size))
            if peer not in (uid, 0):
                return
            try:
                req = receive_line(self.rfile)
                result = adapter.dispatch(req, rescue=peer == 0)
                reply = {"ok": True, "result": result}
            except ValueError as err:
                reply = {"ok": False, "error": str(err)}
            except (OSError, RuntimeError, subprocess.SubprocessError):
                reply = {"ok": False, "error": "Adapter operation failed; inspect from the rescue console."}
            try:
                self.wfile.write((json.dumps(reply) + "\n").encode())
            except (OSError, TimeoutError):
                pass

    if SOCKET.exists():
        info = SOCKET.lstat()
        if info.st_uid != 0 or not stat.S_ISSOCK(info.st_mode):
            raise RuntimeError("Refusing to replace an unexpected socket path.")
        SOCKET.unlink()
    with socketserver.UnixStreamServer(str(SOCKET), Handler) as server:
        os.chown(SOCKET, 0, gid)
        os.chmod(SOCKET, 0o660)
        def stop(*_):
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, stop)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            adapter.rollback("Adapter stopped; restored previous confirmed policy.", audit_actor="system")
        finally:
            SOCKET.unlink(missing_ok=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", choices=("serve", "status", "issue-code", "rollback"))
    args = ap.parse_args()
    if args.mode == "serve":
        serve()
    else:
        print(json.dumps(rpc(SOCKET, {"op":args.mode}), indent=2))


if __name__ == "__main__":
    main()
