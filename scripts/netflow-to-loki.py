#!/usr/bin/env python3
"""Publish completed nfcapd rotations to local Loki; no address labels."""
import datetime as dt
import ipaddress
import json
import os
import re
import subprocess
import time
import urllib.request
from pathlib import Path

CAPTURES = Path("/var/lib/ngfw-flow")
STATE = Path("/var/lib/ngfw-flow-loki/checkpoint")
NAME = re.compile(r"nfcapd\.(20\d{10})")
PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
MAX_RECORDS = 10000
DECODER = json.JSONDecoder()


def records(text):
    # nfdump 1.7.3 emits comma-separated objects without the array wrapper.
    if text.strip() == "No matching flows":
        return
    index = 0
    while index < len(text):
        if text[index] in " \r\t\n,[]":
            index += 1
            continue
        record, index = DECODER.raw_decode(text, index)
        if record.get("type") == "FLOW":
            yield record


def payload(record):
    def address(prefix):
        value = record.get(prefix + "4_addr") or record.get(prefix + "6_addr")
        return str(ipaddress.ip_address(value)) if value else "unknown"
    proto = int(record["proto"])
    return {
        "src": address("src"), "dst": address("dst"),
        "src_port": int(record.get("src_port", 0)), "dst_port": int(record.get("dst_port", 0)),
        "bytes": int(record["in_bytes"]), "packets": int(record["in_packets"]),
        "transport": PROTOCOLS.get(proto, "Other"), "protocol_number": proto,
        "first_seen_utc": record.get("first"), "last_seen_utc": record.get("last"),
        "input_ifindex": record.get("input_snmp"), "output_ifindex": record.get("output_snmp"),
    }


def push(lines):
    data = json.dumps({"streams": [{"stream": {"job": "netflow", "collector": "nfcapd"}, "values": lines}]}).encode()
    req = urllib.request.Request("http://127.0.0.1:3100/loki/api/v1/push", data,
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as res:
        if res.status != 204:
            raise RuntimeError(f"Unexpected Loki ingestion response: {res.status}")


def main():
    last = STATE.read_text().strip() if STATE.exists() else ""
    cutoff = time.time() - 3600
    for path in sorted(CAPTURES.iterdir()):
        match = NAME.fullmatch(path.name)
        if not match or path.name <= last or not path.is_file():
            continue
        stamp = dt.datetime.strptime(match[1], "%Y%m%d%H%M").replace(tzinfo=dt.timezone.utc)
        if stamp.timestamp() < cutoff:
            continue
        result = subprocess.run(["/usr/bin/nfdump", "-q", "-r", str(path), "-c", str(MAX_RECORDS + 1), "-o", "json"],
                                text=True, check=True, capture_output=True, timeout=20)
        values = [payload(row) for row in records(result.stdout)]
        if len(values) > MAX_RECORDS:
            raise RuntimeError(f"{path.name} exceeds {MAX_RECORDS} records; stopped without advancing checkpoint")
        ns = int(stamp.timestamp()) * 10**9
        for offset in range(0, len(values), 500):
            lines = [[str(ns + i), json.dumps(values[i], separators=(",", ":"))]
                     for i in range(offset, min(offset + 500, len(values)))]
            push(lines)
        temp = STATE.with_suffix(".tmp")
        temp.write_text(path.name + "\n")
        os.replace(temp, STATE)
        if values:
            print(f"{path.name}: published {len(values)} records", flush=True)


if __name__ == "__main__":
    main()
