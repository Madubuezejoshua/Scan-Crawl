import unittest

from scope import ScopePolicy, ScopeViolation


class ScopePolicyTests(unittest.TestCase):
    def test_explicit_authorization_is_required(self):
        with self.assertRaisesRegex(ScopeViolation, "authorization"):
            ScopePolicy("https://example.test", authorized=False)

    def test_private_addresses_require_opt_in_but_non_routable_addresses_stay_blocked(self):
        restricted = ScopePolicy("https://example.test", authorized=True)
        with self.assertRaisesRegex(ScopeViolation, "non-public"):
            restricted.approve_initial_addresses({"10.0.0.5"})

        internal = ScopePolicy(
            "https://example.test",
            authorized=True,
            allow_private=True,
        )
        self.assertEqual(
            internal.approve_initial_addresses({"10.0.0.5"}),
            frozenset({"10.0.0.5"}),
        )

        for address in (
            "127.0.0.1",
            "::1",
            "169.254.1.1",
            "224.0.0.1",
            "0.0.0.0",
            "::127.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::127.0.0.1",
            "2002:7f00:0001::1",
            "2002:0808:0808::1",
            "2001:0000:4136:e378:8000:63bf:f5ff:fffe",
            "fec0::1",
            "100.64.0.1",
            "192.0.2.1",
            "2001:db8::1",
        ):
            with self.subTest(address=address):
                with self.assertRaises(ScopeViolation):
                    internal.approve_initial_addresses({address})

    def test_ipv4_mapped_private_address_requires_allow_private(self):
        restricted = ScopePolicy("https://example.test", authorized=True)
        with self.assertRaises(ScopeViolation):
            restricted.approve_initial_addresses({"::ffff:10.0.0.5"})

        internal = ScopePolicy("https://example.test", authorized=True, allow_private=True)
        self.assertEqual(
            internal.approve_initial_addresses({"::ffff:10.0.0.5"}),
            frozenset({"::ffff:10.0.0.5"}),
        )

    def test_dns_changes_and_too_many_answers_are_rejected(self):
        policy = ScopePolicy("https://example.test", authorized=True)
        policy.approve_initial_addresses({"8.8.8.8"})
        with self.assertRaisesRegex(ScopeViolation, "DNS answers changed"):
            policy.validate_dns_answers({"1.1.1.1"})

        many_addresses = {
            "8.8.8.8",
            "8.8.4.4",
            "1.1.1.1",
            "1.0.0.1",
            "9.9.9.9",
            "149.112.112.112",
            "208.67.222.222",
            "208.67.220.220",
            "4.2.2.1",
            "4.2.2.2",
            "4.2.2.3",
            "4.2.2.4",
            "4.2.2.5",
            "4.2.2.6",
            "8.26.56.26",
            "8.20.247.20",
            "64.6.64.6",
        }
        many = ScopePolicy("https://many.example", authorized=True)
        with self.assertRaisesRegex(ScopeViolation, "more than 16"):
            many.approve_initial_addresses(many_addresses)

    def test_redirects_must_preserve_approved_origin_and_port(self):
        policy = ScopePolicy("https://example.test:8443", authorized=True)
        policy.validate_url("https://example.test:8443/login")
        policy.validate_url("https://example.test.:8443/login")
        for url in (
            "https://example.test/login",
            "https://outside.example:8443/",
            "http://example.test:8443/",
            "https://user@example.test:8443/",
            "https://@example.test:8443/",
            "https://:@example.test:8443/",
        ):
            with self.subTest(url=url):
                with self.assertRaises(ScopeViolation):
                    policy.validate_url(url)

    def test_empty_userinfo_and_malformed_hostname_are_rejected(self):
        for target in (
            "https://@example.test",
            "https://user:pass@example.test",
            "https://example.test\\@evil.test/",
            "https://example.test/\r\nX-Test: 1",
        ):
            with self.subTest(target=target):
                with self.assertRaises(ScopeViolation):
                    ScopePolicy(target, authorized=True)
        with self.assertRaises(ScopeViolation):
            ScopePolicy.normalize_hostname("fe80::1%eth0")
        with self.assertRaises(ScopeViolation):
            ScopePolicy.normalize_hostname("bad\\host.example")

    def test_invalid_target_ports_are_not_replaced_by_default_ports(self):
        with self.assertRaisesRegex(ScopeViolation, "between 1 and 65535"):
            ScopePolicy("https://example.test:0", authorized=True)

    def test_active_ports_are_explicit_and_opt_in(self):
        passive = ScopePolicy("https://example.test:8443", authorized=True)
        passive.validate_port(8443)
        with self.assertRaisesRegex(ScopeViolation, "approved port"):
            passive.validate_port(22)

        active = ScopePolicy(
            "https://example.test:8443",
            authorized=True,
            active=True,
        )
        self.assertIn(22, active.approved_ports)
        self.assertIn(8443, active.nmap_ports)
        self.assertIn(3306, active.socket_ports)


if __name__ == "__main__":
    unittest.main()
