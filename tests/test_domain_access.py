"""Unprivileged tests; no actual DNS queries or firewall changes."""

import copy
import importlib.util
import json
from pathlib import Path
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import dns.message
import dns.resolver
import dns.rrset

MODULE_PATH = Path(__file__).resolve().parents[1] / "hassio-access-point/domain-access.py"
spec = importlib.util.spec_from_file_location("domain_access", MODULE_PATH)
access = importlib.util.module_from_spec(spec)
spec.loader.exec_module(access)

OPTIONS = {
    "client_internet_access": False,
    "interface": "wlan0",
    "address": "192.168.99.1",
    "netmask": "255.255.255.0",
    "client_domain_access": [{"client_ip": "192.168.99.10", "domains": ["API.Example.com."]}],
}


class SettingsTests(unittest.TestCase):
    def test_default_and_global_access_do_not_enable_exceptions(self):
        self.assertIsNone(access.read_settings({"client_internet_access": False}))
        self.assertIsNone(access.read_settings({"client_internet_access": True,
                                                "client_domain_access": "ignored"}))

    def test_normalize_and_merge_same_client(self):
        options = copy.deepcopy(OPTIONS)
        options["client_domain_access"].append({"client_ip": "192.168.99.10",
                                                "domains": ["updates.example.com", "api.example.com"]})
        self.assertEqual(access.read_settings(options),
                         ("wlan0", {"192.168.99.10": {"api.example.com", "updates.example.com"}}))
        self.assertEqual(access.domain_name("bücher.example"), "xn--bcher-kva.example")

    def test_invalid_domains(self):
        for value in ("*.example.com", "https://example.com", "example.com/path", "example.com; accept",
                      "example.com\n", "example..com", "localhost", "1.1.1.1", "-api.example.com",
                      "a" * 64 + ".com", "", 42, "a." * 128 + "com"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                access.domain_name(value)

    def test_invalid_clients(self):
        for client in ("192.168.99.0", "192.168.99.1", "192.168.99.255", "192.168.1.10",
                       "::1", "192.168.99.10/24", "192.168.99.10; accept"):
            options = copy.deepcopy(OPTIONS)
            options["client_domain_access"][0]["client_ip"] = client
            with self.subTest(client=client), self.assertRaises(ValueError):
                access.read_settings(options)

    def test_empty_domains_and_unsafe_interface(self):
        options = copy.deepcopy(OPTIONS)
        options["client_domain_access"][0]["domains"] = []
        with self.assertRaises(ValueError):
            access.read_settings(options)
        options = copy.deepcopy(OPTIONS)
        options["interface"] = 'wlan0"; accept'
        with self.assertRaises(ValueError):
            access.read_settings(options)

    def test_overrides_cannot_move_clients_outside_the_guard(self):
        for override in ("bridge=br0", "interface=wlan1", "bss=wlan0_1", "dynamic_vlan=1", "wds_sta=1",
                         "country_code=DE interface=wlan1"):
            options = copy.deepcopy(OPTIONS)
            options["hostapd_config_override"] = [override]
            with self.subTest(override=override), self.assertRaises(ValueError):
                access.read_settings(options)
        options["hostapd_config_override"] = ["country_code=DE", "interface=wlan0", "dynamic_vlan=0"]
        self.assertIsNotNone(access.read_settings(options))

    def test_explicit_dns_does_not_query_nmcli(self):
        with patch.object(access, "command") as command:
            self.assertEqual(access.dns_servers({"client_dns_override": ["192.168.1.1", "1.1.1.1", "1.1.1.1"]}),
                             ["192.168.1.1", "1.1.1.1"])
            command.assert_not_called()

    def test_host_dns_and_fallback(self):
        with patch.object(access, "command", return_value="\n192.168.1.1\n1.1.1.1\n"):
            self.assertEqual(access.dns_servers({}), ["192.168.1.1", "1.1.1.1"])
        with patch.object(access, "command", side_effect=FileNotFoundError), \
                patch.object(access.dns.resolver, "Resolver", return_value=SimpleNamespace(nameservers=["::1", "172.30.32.3"])):
            self.assertEqual(access.dns_servers({}), ["172.30.32.3"])


class ResolutionTests(unittest.TestCase):
    def answer(self, addresses, ttl=20):
        query = dns.message.make_query("api.example.com.", "A")
        response = dns.message.make_response(query)
        response.answer.append(dns.rrset.from_text("api.example.com.", ttl, "IN", "CNAME", "cdn.example.com."))
        response.answer.append(dns.rrset.from_text("cdn.example.com.", 300, "IN", "A", *addresses))
        return dns.resolver.Answer(query.question[0].name, query.question[0].rdtype,
                                   query.question[0].rdclass, response)

    def test_cname_ttl_and_public_addresses_only(self):
        with patch.object(access.time, "time", return_value=1000), \
                patch.object(access.time, "monotonic", return_value=500):
            answer = self.answer(["93.184.216.34", "1.1.1.1", "192.168.1.1", "127.0.0.1", "169.254.1.1", "224.0.0.1"])
            resolver = Mock()
            resolver.resolve.return_value = answer
            with patch.object(access.dns.resolver, "Resolver", return_value=resolver):
                addresses, refresh = access.resolve("api.example.com", "9.9.9.9")
            self.assertEqual(addresses, {"93.184.216.34": 520, "1.1.1.1": 520})
            self.assertEqual(refresh, 510)
            self.assertEqual(resolver.nameservers, ["9.9.9.9"])
            resolver.resolve.assert_called_once_with("api.example.com.", "A", search=False)

    def test_zero_ttl_does_not_grant_access(self):
        with patch.object(access.time, "time", return_value=1000), \
                patch.object(access.time, "monotonic", return_value=500):
            resolver = Mock()
            resolver.resolve.return_value = self.answer(["93.184.216.34"], ttl=0)
            with patch.object(access.dns.resolver, "Resolver", return_value=resolver):
                self.assertEqual(access.resolve("api.example.com", "1.1.1.1"), ({}, 501))

    def test_dns_failure_never_produces_a_grant(self):
        for error in (dns.resolver.NXDOMAIN(), dns.resolver.NoAnswer(), dns.exception.Timeout()):
            resolver = Mock()
            resolver.resolve.side_effect = error
            with self.subTest(error=type(error).__name__), \
                    patch.object(access.dns.resolver, "Resolver", return_value=resolver), \
                    self.assertRaises(dns.exception.DNSException):
                access.resolve("api.example.com", "1.1.1.1")


class FirewallTests(unittest.TestCase):
    def test_pair_isolation_expiration_and_atomic_update(self):
        clients = {"192.168.99.10": {"a.example"}, "192.168.99.11": {"b.example"}}
        cache = {
            ("a.example", "1.1.1.1"): {"93.184.216.34": 110, "93.184.216.35": 99},
            ("a.example", "9.9.9.9"): {"93.184.216.34": 120},
            ("b.example", "1.1.1.1"): {"1.1.1.1": 105},
        }
        self.assertEqual(access.destination_update(clients, cache, 100),
                         f"flush set inet {access.TABLE} destinations\n"
                         f"add element inet {access.TABLE} destinations {{ "
                         "192.168.99.10 . 93.184.216.34 timeout 20000ms, "
                         "192.168.99.11 . 1.1.1.1 timeout 5000ms }\n")
        self.assertEqual(access.destination_update(clients, cache, 120),
                         f"flush set inet {access.TABLE} destinations\n")

    def test_guard_has_no_unconditional_established_bypass(self):
        script = access.firewall("wlan0", {"192.168.99.10": {"api.example.com"}}, ["1.1.1.1"], "192.168.99.1")
        self.assertIn("hook forward priority -10", script)
        self.assertIn("flags timeout", script)
        self.assertIn("ct original ip saddr . ct original ip daddr @destinations accept", script)
        self.assertIn("th dport 53 accept", script)
        self.assertEqual(script.count("counter drop"), 2)
        self.assertNotIn("ct state established,related accept", script)
        self.assertNotIn("ip6", script)  # IPv6 reaches the unconditional drops.

    def test_published_host_services_require_dnat_to_a_private_backend(self):
        script = access.firewall("wlan0", {"192.168.88.10": {"api.example.com"}}, ["1.1.1.1"], "192.168.88.1")
        outbound = script.split("chain outbound {", 1)[1].split("chain inbound {", 1)[0]
        inbound = script.split("chain inbound {", 1)[1].split("chain forward {", 1)[0]
        private = "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }"
        self.assertIn("ct direction original ct status dnat ct original ip daddr 192.168.88.1 "
                      f"ip daddr {private} counter accept", outbound)
        self.assertIn("ct direction reply ct state { established, related } ct status dnat "
                      f"ct original ip daddr 192.168.88.1 ct reply ip saddr {private} counter accept", inbound)
        for chain in (outbound, inbound):
            self.assertLess(chain.index("ct state invalid drop"), chain.index("ct status dnat"))
            self.assertLess(chain.index("ct status dnat"), chain.index("counter drop"))
        self.assertNotIn("192.168.99.1", script)  # Use the configured address, not a fixed default.

    def test_published_host_address_is_validated(self):
        with self.assertRaises(ValueError):
            access.firewall("wlan0", {"192.168.99.10": {"api.example.com"}}, ["1.1.1.1"], "192.168.99.1; accept")

    def test_setup_receives_configured_host_address(self):
        with patch.object(access.sys, "argv", ["domain-access.py", "setup"]), \
                patch.object(access.Path, "read_text", return_value=json.dumps(OPTIONS)), \
                patch.object(access, "dns_servers", return_value=["1.1.1.1"]), \
                patch.object(access, "setup") as setup:
            access.main()
        setup.assert_called_once_with("wlan0", {"192.168.99.10": {"api.example.com"}}, ["1.1.1.1"], "192.168.99.1")

    def test_only_owned_forward_rules_removed(self):
        listing = ('-P FORWARD DROP\n-A FORWARD -i old0 -m comment --comment "ap-addon-domains" -j ACCEPT\n'
                   '-A FORWARD -m comment --comment "unrelated" -j ACCEPT\n')
        with patch.object(access, "command", side_effect=[listing, ""]) as command:
            access.remove_forward_rules()
            self.assertEqual(command.call_count, 2)
            self.assertEqual(command.call_args.args[0],
                             ["iptables-nft", "-w", "5", "-D", "FORWARD", "-i", "old0",
                              "-m", "comment", "--comment", "ap-addon-domains", "-j", "ACCEPT"])

    def test_cleanup_failure_keeps_guard(self):
        with patch.object(access, "remove_forward_rules", side_effect=subprocess.CalledProcessError(1, "iptables")), \
                patch.object(access, "nft") as nft, self.assertRaises(subprocess.CalledProcessError):
            access.cleanup()
        nft.assert_not_called()

    def test_setup_installs_guard_before_forward_permits(self):
        events = []
        with patch.object(access.Path, "exists", return_value=False), \
                patch.object(access.Path, "read_text", return_value="1\n"), \
                patch.object(access, "table_exists", return_value=True), \
                patch.object(access, "nft", side_effect=lambda script: events.append(("guard", script))), \
                patch.object(access, "remove_forward_rules", side_effect=lambda: events.append(("remove", ""))), \
                patch.object(access, "command", side_effect=lambda args: events.append(("permit", args))):
            access.setup("wlan0", {"192.168.99.10": {"api.example.com"}}, ["1.1.1.1"], "192.168.99.1")
        self.assertEqual([event[0] for event in events], ["guard", "remove", "permit", "permit"])
        self.assertTrue(events[0][1].startswith(f"delete table inet {access.TABLE}\n"))

    def test_translation_files_are_valid_json(self):
        for filename in (MODULE_PATH.parent / "translations").glob("*.json"):
            with self.subTest(file=filename.name):
                content = json.loads(filename.read_text())
                self.assertIn("client_domain_access", content["configuration"])


if __name__ == "__main__":
    unittest.main()
