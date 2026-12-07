import contextlib
import io
import json
import unittest
from egress_dns_rebinding_shield import (
    DnsAnswer,
    EgressPolicy,
    EgressSecurityError,
    EgressShield,
    parse_obfuscated_ip,
)
from egress_dns_rebinding_shield.cli import main


class TestEgressDnsRebindingShield(unittest.TestCase):
    def test_allows_clean_public_https_and_pins_ips(self):
        shield = EgressShield(EgressPolicy(min_ttl_s=60))
        v = shield.audit_resolution(
            "https://api.example.com/v1",
            DnsAnswer("api.example.com", ["93.184.216.34"], ttl_s=120),
        )
        self.assertTrue(v.allowed)
        self.assertEqual(v.pinned_ips, ["93.184.216.34"])

    def test_blocks_rfc1918_cgnat_loopback_and_metadata(self):
        shield = EgressShield()
        for bad_ip in ["10.0.0.5", "172.16.4.2", "192.168.1.1", "100.64.0.10", "127.0.0.1", "169.254.169.254"]:
            v = shield.audit_resolution("https://evil.test/", DnsAnswer("evil.test", [bad_ip], ttl_s=300))
            self.assertFalse(v.allowed, f"Expected {bad_ip} to be blocked")

    def test_catches_ipv4_mapped_ipv6_and_obfuscated_ips(self):
        self.assertEqual(str(parse_obfuscated_ip("2130706433")), "127.0.0.1")
        self.assertEqual(str(parse_obfuscated_ip("0177.0.0.1")), "127.0.0.1")
        shield = EgressShield()
        v1 = shield.audit_resolution("http://[::ffff:127.0.0.1]/admin")
        v2 = shield.audit_resolution("http://0x7f000001/")
        self.assertFalse(v1.allowed)
        self.assertFalse(v2.allowed)

    def test_detects_dns_rebinding_flip_across_resolutions(self):
        shield = EgressShield(EgressPolicy(min_ttl_s=60))
        v1 = shield.audit_resolution(
            "https://rebind.attacker.io/",
            DnsAnswer("rebind.attacker.io", ["93.184.216.34"], ttl_s=1, observed_at_s=100.0),
        )
        self.assertTrue(v1.allowed)
        self.assertEqual(v1.effective_ttl_s, 60)

        v2 = shield.audit_resolution(
            "https://rebind.attacker.io/",
            DnsAnswer("rebind.attacker.io", ["169.254.169.254"], ttl_s=1, observed_at_s=102.0),
        )
        self.assertFalse(v2.allowed)
        self.assertTrue(v2.rebinding_detected)
        self.assertTrue(any(f.code == "DNS_REBINDING_FLIP" for f in v2.findings))

    def test_rejects_userinfo_smuggling_and_internal_cnames_in_strict_mode(self):
        shield = EgressShield()
        v_user = shield.audit_resolution(
            "https://safe.com@127.0.0.1/",
            DnsAnswer("127.0.0.1", ["127.0.0.1"]),
        )
        self.assertFalse(v_user.allowed)
        self.assertTrue(any(f.code == "URL_USERINFO_SMUGGLING" for f in v_user.findings))

        with self.assertRaises(EgressSecurityError):
            shield.audit_resolution(
                "https://proxy.example.com/",
                DnsAnswer("proxy.example.com", ["93.184.216.34"], cnames=["metadata.google.internal"]),
                strict=True,
            )

    def test_cli_allow_and_block_exit_codes(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["--target", "https://api.github.com", "--ips", "140.82.121.6"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(buf.getvalue())["allowed"])

        buf2 = io.StringIO()
        with contextlib.redirect_stdout(buf2):
            rc2 = main(["--target", "http://169.254.169.254/latest/meta-data", "--ips", "169.254.169.254"])
        self.assertEqual(rc2, 1)


if __name__ == "__main__":
    unittest.main()
