import unittest
from unittest.mock import patch

from vpn_orbit.geoip import GeoDecision
from vpn_orbit.phase1 import Candidate
from vpn_orbit.tokyo_e2e import Verified, discover, make_snapshot, probe_config, select_profile


def candidate(ip):
    return Candidate("fixture", ip, "JP", 1, 1, 1, "fixture")


def endpoint(ip):
    return {"type": "openvpn-client", "tag": "vpn-gate", "mode": "tls",
            "server": ip, "server_port": 443, "network": "tcp",
            "tls": {"certificate": ["fixture"], "remote_certificate_tls": "server"},
            "block_ipv6": True}


class TokyoE2ETests(unittest.TestCase):
    def test_probe_uses_only_internal_stack_and_loopback(self):
        ep = endpoint("8.8.8.8")
        cfg = probe_config(ep, 12345, "fixture-password")
        self.assertFalse(cfg["endpoints"][0]["system"])
        self.assertNotIn("system", ep)
        self.assertEqual(cfg["inbounds"][0]["listen"], "127.0.0.1")
        self.assertEqual(cfg["inbounds"][0]["type"], "mixed")
        self.assertFalse(cfg["inbounds"][0]["set_system_proxy"])
        self.assertEqual(cfg["route"], {"final": "vpn-gate"})
        self.assertNotIn("outbounds", cfg)
        self.assertEqual(cfg["dns"]["servers"][0]["detour"], "vpn-gate")

    def test_ingress_geo_only_prioritizes(self):
        a, b, c = map(candidate, ("8.8.8.8", "1.1.1.1", "9.9.9.9"))
        rank = {"8.8.8.8": GeoDecision.NON_TOKYO, "1.1.1.1": GeoDecision.TOKYO,
                "9.9.9.9": GeoDecision.UNKNOWN}
        self.assertEqual(discover([a, b, a, c], rank.__getitem__, 3), [b, a, c])

    def test_snapshot_cannot_publish_unapproved_keys(self):
        ep = endpoint("8.8.8.8")
        ep["tls"]["client_key"] = ["fixture"]
        with self.assertRaises(ValueError):
            make_snapshot({"endpoints": [ep]}, [], "9.9.9.9", False)

    @patch("vpn_orbit.tokyo_e2e.merge_profiles")
    def test_profile_cannot_substitute_unverified_remote(self, merge):
        v = Verified(candidate("8.8.8.8"), {"server": "8.8.8.8"}, "9.9.9.9", 1)
        merge.return_value.accepted = ("0",)
        merge.return_value.endpoint = {"servers": [{"server": "1.1.1.1"}]}
        with self.assertRaises(RuntimeError):
            select_profile([v], 2)


if __name__ == "__main__":
    unittest.main()
