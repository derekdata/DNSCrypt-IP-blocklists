import base64
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, call, patch
from urllib.error import URLError, HTTPError
from http.client import IncompleteRead

import dnscrypt_lookup as lookup


def field(value):
    return bytes([len(value)]) + value


def stamp(addr, relay=False, provider=b"2.dnscrypt-cert.example.org"):
    data = (b"\x81" if relay else b"\x01" + bytes(8)) + field(addr.encode())
    if not relay:
        data += field(bytes(32)) + field(provider)
    return "sdns://" + base64.urlsafe_b64encode(data).decode().rstrip("=")


RESOLVERS = ("## alpha\n" + stamp("8.8.8.8:5443") + "\n" +
             stamp("[2606:4700:4700:0:0:0:0:1111]") + "\n" +
             "## beta\n" + stamp("8.8.8.8:5443") + "\n" +
             "## doh-only\nsdns://Ag\n")
RELAYS = "## relay\n" + stamp("8.8.8.8:8443", True) + "\n"


class DecoderTests(unittest.TestCase):
    def test_real_upstream_vectors(self):
        relay = lookup.decode("sdns://gRE3NS4xMTkuMTQ0LjA6ODQ0Mw", "known", "relay")
        self.assertEqual((relay.ip, relay.port), ("75.119.144.0", 8443))
        default_relay = lookup.decode("sdns://gQ4xMzcuNzQuMjIzLjIzNA", "anon-kama", "relay")
        self.assertEqual((default_relay.ip, default_relay.port), ("137.74.223.234", 443))
        resolver = lookup.decode(
            "sdns://AQMAAAAAAAAADDkuOS45Ljk6ODQ0MyBnyEe4yHWM0SAkVUO-dWdG3zTfHYTAC4xHA2jfgh2GPhkyLmRuc2NyeXB0LWNlcnQucXVhZDkubmV0",
            "quad9", "resolver")
        self.assertEqual((resolver.ip, resolver.port, resolver.provider),
                         ("9.9.9.9", 8443, "2.dnscrypt-cert.quad9.net"))

    def test_multiple_stamps_ipv6_default_port_and_protocol_filter(self):
        entries = lookup.parse(RESOLVERS, "resolver")
        self.assertEqual(len(entries), 3)
        ipv6 = next(e for e in entries if ":" in e.ip)
        self.assertEqual((ipv6.ip, ipv6.port), ("2606:4700:4700::1111", 443))
        self.assertFalse(any(e.name == "doh-only" for e in entries))

    def test_duplicate_stamps(self):
        self.assertEqual(len(lookup.parse(RELAYS + RELAYS, "relay")), 1)

    def test_reject_bad_addresses_and_ports(self):
        bad = ["", "example.org:443", "1.2.3.999:443", "8.8.8.8:0",
               "8.8.8.8:65536", "8.8.8.8:", "[8.8.8.8]:443",
               "2606:4700:4700::1111", "[fe80::1%eth0]:443",
               "127.0.0.1:443", "10.0.0.1:443", "[::1]:443",
               "224.0.0.1:443", "[ff02::1]:443", "192.0.2.1:443"]
        for addr in bad:
            with self.subTest(addr=addr), self.assertRaises(ValueError):
                lookup.address(addr)

    def test_malformed_stamps(self):
        for value in ("sdns://!", "sdns://A", "sdns://AQ", "sdns://gQ",
                      "sdns://_w", stamp("8.8.8.8") + "AA"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                lookup.decode(value, "bad", "resolver" if "gQ" not in value else "relay")

    def test_bad_key_and_provider(self):
        raw = b"\x01" + bytes(8) + field(b"8.8.8.8") + field(b"short") + field(b"test")
        encoded = "sdns://" + base64.urlsafe_b64encode(raw).decode()
        with self.assertRaisesRegex(ValueError, "32 bytes"):
            lookup.decode(encoded, "bad", "resolver")
        with self.assertRaisesRegex(ValueError, "provider"):
            lookup.decode(stamp("8.8.8.8", provider=b"bad\nname"), "bad", "resolver")

    def test_empty_wrong_protocol_or_missing_heading(self):
        for text in ("<html>error</html>", "## only-doh\nsdns://Ag\n", stamp("8.8.8.8")):
            with self.subTest(text=text), self.assertRaises(ValueError):
                lookup.parse(text, "resolver")


class BuildTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.r = self.root / "resolvers.md"
        self.l = self.root / "relays.md"
        self.out = self.root / "out"
        self.r.write_text(RESOLVERS)
        self.l.write_text(RELAYS)

    def build(self):
        return lookup.rebuild(str(self.r), str(self.l), self.out)

    def test_exact_outputs_and_aggregation(self):
        counts, changed = self.build()
        self.assertEqual(changed, 11)
        self.assertEqual(counts, {"resolver_endpoints": 3, "relay_endpoints": 1,
                                  "ipv4": 1, "ipv6": 1})
        self.assertEqual((self.out / "dnscrypt-ipv4.txt").read_text(),
                         "8.8.8.8             # alpha, beta, relay\n")
        self.assertEqual(json.loads((self.out / "dnscrypt-ipv4.json").read_text()), ["8.8.8.8"])
        self.assertEqual(json.loads((self.out / "dnscrypt-ipv6.json").read_text()), ["2606:4700:4700::1111"])
        self.assertEqual((self.out / "dnscrypt-domains.txt").read_text(), "2.dnscrypt-cert.example.org\n")
        self.assertEqual((self.out / "dnscrypt-domains_overall.txt").read_bytes(),
                         (self.out / "dnscrypt-domains.txt").read_bytes())
        self.assertFalse(list(self.out.glob("*_abandoned.*")))
        self.assertFalse(list(self.out.glob("*_confirmed.*")))
        inventory = json.loads((self.out / "dnscrypt-endpoints.json").read_text())
        self.assertEqual({e["port"] for e in inventory}, {443, 5443, 8443})
        self.assertIsNone(next(e for e in inventory if e["role"] == "relay")["provider"])

    def test_repeat_build_is_byte_identical_and_does_not_rewrite(self):
        self.build()
        before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.out.iterdir()}
        _, changed = self.build()
        self.assertEqual(changed, 0)
        self.assertEqual(before, {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in self.out.iterdir()})

    def test_invalid_second_source_preserves_previous_outputs(self):
        self.build()
        before = {p.name: p.read_bytes() for p in self.out.iterdir()}
        self.l.write_text("## broken\nsdns://gQ\n")
        with self.assertRaises(ValueError):
            self.build()
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.out.iterdir()})

    def test_missing_second_source_preserves_previous_outputs(self):
        self.build()
        before = {p.name: p.read_bytes() for p in self.out.iterdir()}
        self.l.unlink()
        with self.assertRaises(OSError):
            self.build()
        self.assertEqual(before, {p.name: p.read_bytes() for p in self.out.iterdir()})

    def test_sorting_and_order_independence(self):
        entries = [lookup.Endpoint("resolver", "z", "8.8.8.8", 443),
                   lookup.Endpoint("relay", "a", "1.1.1.1", 443)]
        output = lookup.render(entries, [])
        self.assertEqual(output, lookup.render(list(reversed(entries)), []))
        self.assertEqual(json.loads(output["dnscrypt-ipv4.json"]), ["1.1.1.1", "8.8.8.8"])

    def test_port_lists_are_numeric_unique_and_include_both_roles(self):
        entries = [lookup.Endpoint("resolver", "a", "8.8.8.8", 50443),
                   lookup.Endpoint("resolver", "b", "8.8.8.8", 443),
                   lookup.Endpoint("relay", "c", "1.1.1.1", 1443),
                   lookup.Endpoint("relay", "d", "1.1.1.1", 443)]
        files = lookup.render(entries, [])
        self.assertEqual(files["dnscrypt-ports.txt"], "443\n1443\n50443\n")
        self.assertEqual(json.loads(files["dnscrypt-ports.json"]), [443, 1443, 50443])

    def test_source_size_limit_and_http_rejected(self):
        with patch.object(lookup, "MAX_BYTES", 10), self.assertRaises(ValueError):
            lookup.read_source(str(self.r))
        with self.assertRaises(ValueError):
            lookup.read_source("http://example.org/list")


class DownloadTests(unittest.TestCase):
    def response(self):
        response = MagicMock()
        response.__enter__.return_value = response
        response.geturl.return_value = "https://example.org/list"
        response.read.return_value = RESOLVERS.encode()
        return response

    def test_success_does_not_sleep(self):
        with patch.object(lookup, "urlopen", return_value=self.response()) as fetch, \
                patch.object(lookup.time, "sleep") as sleep:
            text, digest = lookup.read_source("https://example.org/list")
            self.assertEqual(text, RESOLVERS)
            self.assertEqual(len(digest), 64)
            fetch.assert_called_once()
            sleep.assert_not_called()

    def test_recovers_on_third_attempt(self):
        failures = [URLError("DNS failed"), HTTPError("https://example.org/list", 503, "busy", {}, None)]
        with patch.object(lookup, "urlopen", side_effect=failures + [self.response()]) as fetch, \
                patch.object(lookup.time, "sleep") as sleep:
            self.assertEqual(lookup.read_source("https://example.org/list")[0], RESOLVERS)
            self.assertEqual(fetch.call_count, 3)
            self.assertEqual(sleep.call_args_list, [call(60), call(60)])

    def test_partial_read_is_retried(self):
        response = self.response()
        response.read.side_effect = IncompleteRead(b"partial")
        with patch.object(lookup, "urlopen", side_effect=[response, self.response()]) as fetch, \
                patch.object(lookup.time, "sleep") as sleep:
            self.assertEqual(lookup.read_source("https://example.org/list")[0], RESOLVERS)
            self.assertEqual(fetch.call_count, 2)
            sleep.assert_called_once_with(60)

    def test_exhaustion_returns_failure_and_preserves_outputs(self):
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / "dnscrypt-ipv4.txt"
            output.write_text("previous output\n")
            args = ["generator", "--resolvers", "https://example.org/list", "--output-dir", folder]
            with patch.object(lookup, "urlopen", side_effect=URLError("offline")) as fetch, \
                    patch.object(lookup.time, "sleep") as sleep, \
                    patch.object(lookup.sys, "argv", args):
                self.assertEqual(lookup.main(), 1)
                self.assertEqual(fetch.call_count, 3)
                self.assertEqual(sleep.call_args_list, [call(60), call(60)])
            self.assertEqual(output.read_text(), "previous output\n")
            self.assertEqual(list(Path(folder).iterdir()), [output])


class PublishedTests(unittest.TestCase):
    def test_published_inventory_matches_all_lists(self):
        root = Path(__file__).resolve().parents[1]
        if not (root / "dnscrypt-endpoints.json").exists():
            self.skipTest("run generator first to check published outputs")
        entries = json.loads((root / "dnscrypt-endpoints.json").read_text())
        sources = json.loads((root / "dnscrypt-sources.json").read_text())
        expected = lookup.render([lookup.Endpoint(**{**e, "provider": e["provider"] or ""})
                                  for e in entries], sources["sources"])
        for name, content in expected.items():
            self.assertEqual((root / name).read_text(), content, name)
        self.assertEqual({e["role"] for e in entries}, {"relay", "resolver"})


if __name__ == "__main__":
    unittest.main()
