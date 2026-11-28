"""Validate local lab evidence without any network or service mutation."""
import csv
from ipaddress import IPv6Address, IPv6Network
import json
from pathlib import Path
import re
import sys
import time

PREFIX = IPv6Network("2001:db8:100::/56")
LAN = IPv6Network("2001:db8:100:2a::/64")
TARGET = IPv6Address("2001:db8:0:77::20")
FIREWALL_LAN_MAC = "52:54:00:77:10:02"


def require(predicate, message):
    if not predicate:
        raise ValueError(message)


def verify(state, now=None):
    now = time.time() if now is None else now

    def read(name):
        return json.loads((state / name).read_text())

    with (state / "leases6.csv").open(newline="") as file:
        rows = [
            row for row in csv.DictReader(file)
            if row.get("address") and IPv6Address(row["address"]) == PREFIX.network_address
            and row.get("lease_type") == "2" and row.get("prefix_len") == "56"
        ]
    require(rows, f"No Kea IA_PD lease found for {PREFIX}")
    latest = rows[-1]
    require(
        latest.get("state") == "0" and int(latest["expire"]) > now
        and int(latest["valid_lifetime"]) > 0,
        f"No current active Kea IA_PD lease for {PREFIX}",
    )

    addrs = [
        IPv6Address(i["local"]) for link in read("client-address.json")
        for i in link.get("addr_info", [])
        if i.get("family") == "inet6" and i.get("prefixlen") == 64
        and "tentative" not in i.get("flags", []) and not i.get("tentative")
        and "dadfailed" not in i.get("flags", []) and not i.get("dadfailed")
        and i.get("scope") == "global"
    ]
    lan_addrs = {addr for addr in addrs if addr in LAN}
    require(lan_addrs, f"Client has no usable address in delegated LAN {LAN}")

    defaults = read("client-default.json")
    good = [
        r for r in defaults if r.get("dst") == "default" and r.get("dev") == "eth0"
        and r.get("protocol") == "ra" and r.get("gateway")
        and IPv6Address(r["gateway"]).is_link_local
    ]
    require(len(defaults) == len(good) == 1, "Expected one RA-learned client default via eth0")
    gateway = IPv6Address(good[0]["gateway"])
    neighbors = read("client-neighbors.json")
    require(
        any(IPv6Address(n["dst"]) == gateway and n.get("lladdr", "").lower() == FIREWALL_LAN_MAC
            for n in neighbors), "Client default gateway did not resolve to the lab firewall LAN MAC",
    )

    paths = read("client-path.json")
    require(bool(paths), f"No client route to upstream target {TARGET}")
    path = paths[0]
    source = path.get("prefsrc") or path.get("src")
    require(
        path.get("dev") == "eth0" and path.get("gateway") and IPv6Address(path["gateway"]) == gateway
        and source is not None and IPv6Address(source) in lan_addrs,
        "Client did not select its delegated address and firewall default for this target",
    )

    origin_mac = read("origin-link.json")[0]["address"].lower()
    captures = (state / "wan-ra.txt").read_text()
    ras = re.findall(
        r"(?im)^\s*((?:[0-9a-f]{2}:){5}[0-9a-f]{2})\s*>[^\n]*router advertisement",
        captures,
    )
    require(len(ras) >= 2, "WAN RA capture is inconclusive: fewer than two decoded RAs")
    require(
        {mac.lower() for mac in ras} == {origin_mac},
        "Unexpected WAN RA source; stop and check the WAN/LAN assignments and isolation",
    )
    return [f"Kea IA_PD {PREFIX}", f"Client /64 source {source} via {gateway}",
            f"WAN RA sample: {len(ras)} packets, only upstream fixture MAC {origin_mac}"]


if __name__ == "__main__":
    try:
        print(*verify(Path(sys.argv[1])), sep="\n")
    except (IndexError, KeyError, OSError, ValueError, TypeError) as error:
        raise SystemExit(f"IPv6 evidence not verified: {error}") from None
