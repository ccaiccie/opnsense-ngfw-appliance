"""Pure fixture tests: no vm, networks, or daemons are touched."""
from copy import deepcopy
from pathlib import Path
import json
import tempfile
import unittest

from verify_evidence import FIREWALL_LAN_MAC, verify

TIME = 1_700_000_000
LEASE = "address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,iaid,prefix_len,state\n"
ROW = f"2001:db8:100::,00:01:02,1200,{TIME+200},77,900,2,1,56,0\n"
UPSTREAM = "00:11:22:33:44:55"
SAMPLE = f"{UPSTREAM} > 33:33:00:00:00:01, ethertype IPv6 (0x86dd): ICMP6, router advertisement, length 16\n"
DATA = {
    "client-address.json": [{"addr_info": [{"family": "inet6", "local": "2001:db8:100:2a::1234",
                                          "prefixlen": 64, "scope": "global"}]}],
    "client-default.json": [{"dst": "default", "gateway": "fe80::1", "dev": "eth0", "protocol": "ra"}],
    "client-neighbors.json": [{"dst": "fe80::1", "lladdr": "52:54:00:77:10:02"}],
    "client-path.json": [{"dev": "eth0", "gateway": "fe80::1", "prefsrc": "2001:db8:100:2a::1234"}],
    "origin-link.json": [{"address": UPSTREAM}],
}


class Evidence(unittest.TestCase):
    def check(self, data=None, capture=None, lease=None):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, value in (DATA if data is None else data).items():
                (root / name).write_text(json.dumps(value))
            (root / "wan-ra.txt").write_text(SAMPLE * 2 if capture is None else capture)
            (root / "leases6.csv").write_text(LEASE + (ROW if lease is None else lease))
            return verify(root, now=TIME)

    def test_success(self):
        self.assertEqual(len(self.check()), 3)

    def test_expired_lease(self):
        with self.assertRaisesRegex(ValueError, "current active"):
            self.check(lease=ROW.replace(str(TIME+200), str(TIME-1)))

    def test_later_lease_release(self):
        with self.assertRaisesRegex(ValueError, "current active"):
            self.check(lease=ROW + ROW.replace(",56,0", ",56,1"))

    def test_wrong_prefix_id(self):
        data = deepcopy(DATA)
        data["client-address.json"][0]["addr_info"][0]["local"] = "2001:db8:100:2b::1234"
        with self.assertRaisesRegex(ValueError, "no usable address"):
            self.check(data=data)

    def test_wrong_router_mac(self):
        data = deepcopy(DATA)
        data["client-neighbors.json"][0]["lladdr"] = "00:11:22:33:44:55"
        with self.assertRaisesRegex(ValueError, "firewall LAN MAC"):
            self.check(data=data)

    def test_static_default_is_not_ra(self):
        data = deepcopy(DATA)
        data["client-default.json"][0]["protocol"] = "static"
        with self.assertRaisesRegex(ValueError, "RA-learned"):
            self.check(data=data)

    def test_rogue_ra(self):
        with self.assertRaisesRegex(ValueError, "Unexpected WAN RA"):
            self.check(capture=SAMPLE + SAMPLE.replace(UPSTREAM, FIREWALL_LAN_MAC))

    def test_insufficient_coverage(self):
        with self.assertRaisesRegex(ValueError, "inconclusive"):
            self.check(capture=SAMPLE)


if __name__ == "__main__":
    unittest.main()
