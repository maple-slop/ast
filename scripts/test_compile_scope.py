#!/usr/bin/env python3
"""Unit tests for scripts/compile_scope.py noise filtering and DNS loading."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compile_scope as cs


def _entry(src: str = "enum", prog: str = "h1/demo") -> dict:
    return {"progs": {prog}, "bounty": True, "src": {src}}


class TestIPMappingFilter(unittest.TestCase):
    def test_reflection_suffixes(self):
        for h in ("1.2.3.4.nip.io", "10-0-0-1.sslip.io", "a.b.xip.io", "4.3.2.1.in-addr.arpa"):
            self.assertEqual(cs.ip_mapping_kind(h, None), "exact", h)

    def test_ipv4_4oct_forward_and_reversed(self):
        cases = [
            ("207-171-167-101.example.com", {"a": ["207.171.167.101"]}),
            ("185.95.72.1.static.example.net", {"a": ["185.95.72.1"]}),
            ("mob-109-112-87-247.net.example.it", {"a": ["109.112.87.247"]}),
            ("cdn-185-199-108-133.example.com", {"a": ["185.199.108.133"]}),
            ("1.2.3.4.rev.example.pt", {"a": ["4.3.2.1"]}),
            ("host010020030040.example.com", {"a": ["10.20.30.40"]}),
        ]
        for h, rec in cases:
            self.assertEqual(cs.ip_mapping_kind(h, rec), "exact", h)

    def test_ipv4_hex_and_ipv6(self):
        self.assertEqual(
            cs.ip_mapping_kind("c-2ec38eee-74736162.cust.example.se", {"a": ["46.195.142.238"]}),
            "exact",
        )
        self.assertEqual(
            cs.ip_mapping_kind(
                "da-2a0011b46f0206410002000000000009.id.example.cz",
                {"aaaa": ["2a00:11b4:6f02:641:2::9"]},
            ),
            "exact",
        )

    def test_ipv4_3oct_and_2oct(self):
        self.assertEqual(
            cs.ip_mapping_kind("node-10-20-30.example.com", {"a": ["198.10.20.30"]}),
            "exact",
        )
        self.assertEqual(
            cs.ip_mapping_kind("mail113-250.mail.example.com", {"a": ["205.204.113.250"]}),
            "2oct",
        )
        self.assertEqual(
            cs.ip_mapping_kind("0-192.example.org", {"a": ["199.91.192.0"]}),
            "2oct",
        )

    def test_syntactic_fallback_and_non_false_positives(self):
        # Syntactic fallback even when resolved IP is a proxy/shared IP or absent
        self.assertEqual(
            cs.ip_mapping_kind("0.41.54.45.rdns.example.com", {"a": ["185.151.204.205"]}),
            "exact",
        )
        # Malformed leftmost label under an explicit rDNS octet zone
        self.assertEqual(
            cs.ip_mapping_kind("0o.41.54.45.rdns.example.com", {"a": ["185.151.204.205"]}),
            "exact",
        )
        self.assertEqual(
            cs.ip_mapping_kind("109-104-0-1.customers.example.se", None),
            "exact",
        )
        # Version numbers, router interfaces, and plain ptr/rev names must NOT false-positive
        for clean in (
            "ml-platform-dev-ash1-1-6-1-serving.prod.example.com",
            "nomfwlp01-gr-0-0-0-3.example.org.uk",
            "api-v2.example.com",
            "ptr.example.com",
            "o1.rev.mail.example.com",
        ):
            self.assertIsNone(cs.ip_mapping_kind(clean, {"a": ["93.184.216.34"]}), clean)


class TestGeneratedIDAndPrivateIP(unittest.TestCase):
    def test_generated_ids(self):
        self.assertTrue(cs.is_generated_id("000077bc-0ce1-467c-a712-21515bea8240.hosting.example.com"))
        self.assertTrue(cs.is_generated_id("test-000077bc-0ce1-467c-a712-21515bea8240.internal.example.com"))
        self.assertTrue(cs.is_generated_id("000515e9d72c5dcc00d9972ae14806d6.apps.example.com"))
        self.assertTrue(cs.is_generated_id("cd-00328631ce833971a62807c95355ced8.status.example.com"))
        # Must not flag pure letters, pure digits, or short hex
        self.assertFalse(cs.is_generated_id("accommodatedbeefcafe.example.com"))
        self.assertFalse(cs.is_generated_id("12345678901234567890.example.com"))
        self.assertFalse(cs.is_generated_id("deadbeef1234.example.com"))

    def test_non_global_ips(self):
        for ip in ("10.0.0.1", "172.16.1.1", "192.168.1.1", "100.64.0.1", "127.0.0.1", "::1", "fd00::1"):
            self.assertTrue(cs.has_only_non_global_ips({"a": [ip]}), ip)
        self.assertFalse(cs.has_only_non_global_ips({"a": ["10.0.0.1", "93.184.216.34"]}))
        self.assertFalse(cs.has_only_non_global_ips({"a": ["93.184.216.34"]}))
        self.assertFalse(cs.has_only_non_global_ips({}))


class TestLeakedWildcardAndFilterHosts(unittest.TestCase):
    def test_leaked_wildcard_rotating_cname_and_ancestor(self):
        wc_zones = {
            "pool.example.com": ({"1.1.1.1", "1.1.1.2", "1.1.1.3"}, set()),
            "edge.example.com": ({"9.9.9.9"}, {"cdn.example.net"}),
            "deep.example.com": ({"5.5.5.5"}, set()),
        }
        # Rotating pool: 3 of 4 overlap -> wildcard
        self.assertTrue(cs.is_leaked_wildcard("a.pool.example.com", {"a": ["1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.9"]}, wc_zones))
        # Single overlap out of 3 -> not wildcard
        self.assertFalse(cs.is_leaked_wildcard("b.pool.example.com", {"a": ["1.1.1.1", "8.8.8.8", "8.8.4.4"]}, wc_zones))
        # CNAME[0] match despite rotating downstream hop
        self.assertTrue(cs.is_leaked_wildcard("x.edge.example.com", {"a": ["7.7.7.7"], "cname": ["cdn.example.net", "nlb-4.cloud.example"]}, wc_zones))
        # Ancestor zone match
        self.assertTrue(cs.is_leaked_wildcard("a.b.c.deep.example.com", {"a": ["5.5.5.5"]}, wc_zones))
        self.assertFalse(cs.is_leaked_wildcard("a.b.c.deep.example.com", {"a": ["6.6.6.6"]}, wc_zones))

    def test_filter_hosts_end_to_end(self):
        out = {
            # Concrete scope entries: exempt from heuristic noise filters
            "1-2-3-4.scoped.example.com": _entry("scope"),
            "priv.scoped.example.com": _entry("scope"),
            # Enum hosts to be filtered
            "priv.enum.example.com": _entry("enum"),
            "207-171-167-101.example.com": _entry("enum"),
            "000077bc-0ce1-467c-a712-21515bea8240.hosting.example.com": _entry("enum"),
            "mail10-1.mail.example.com": _entry("enum"),
            "mail10-2.mail.example.com": _entry("enum"),
            # Singleton non-bare 2-oct (should be kept)
            "app-2-3-portal.example.com": _entry("enum"),
            # Numbered fleet (5 hosts, cap at 2)
            "server1.fleet.example.com": _entry("enum"),
            "server2.fleet.example.com": _entry("enum"),
            "server3.fleet.example.com": _entry("enum"),
            "server4.fleet.example.com": _entry("enum"),
            "server5.fleet.example.com": _entry("enum"),
            # Clean host
            "api.example.com": _entry("enum"),
            # Excluded via exclude-file
            "noisy.custom.example.com": _entry("enum"),
        }
        dns = {
            "1-2-3-4.scoped.example.com": {"a": ["1.2.3.4"]},
            "priv.scoped.example.com": {"a": ["10.0.0.1"]},
            "priv.enum.example.com": {"a": ["192.168.1.5"]},
            "207-171-167-101.example.com": {"a": ["207.171.167.101"]},
            "000077bc-0ce1-467c-a712-21515bea8240.hosting.example.com": {"a": ["64.23.231.222"]},
            "mail10-1.mail.example.com": {"a": ["198.51.10.1"]},
            "mail10-2.mail.example.com": {"a": ["198.51.10.2"]},
            "app-2-3-portal.example.com": {"a": ["93.184.2.3"]},
            "api.example.com": {"a": ["93.184.216.34"]},
            "noisy.custom.example.com": {"a": ["93.184.216.34"]},
        }
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tf:
            tf.write("# comment\n*.custom.example.com\n")
            excl_path = tf.name
        try:
            excl = cs.load_exclude_patterns([excl_path])
            dropped = cs.filter_hosts(out, dns_records=dns, max_per_pattern=2, exclude_patterns=excl)
        finally:
            Path(excl_path).unlink(missing_ok=True)

        self.assertEqual(
            sorted(out),
            [
                "1-2-3-4.scoped.example.com",
                "api.example.com",
                "app-2-3-portal.example.com",
                "server1.fleet.example.com",
                "server2.fleet.example.com",
            ],
        )
        self.assertEqual(dropped["private-ip"], 2)
        self.assertEqual(dropped["ip-mapped"], 3)
        self.assertEqual(dropped["generated-id"], 1)
        self.assertEqual(dropped["pattern-cap"], 3)
        self.assertEqual(dropped["excluded"], 1)

    def test_keep_flags_disable_filters(self):
        out = {
            "priv.example.com": _entry("enum"),
            "207-171-167-101.example.com": _entry("enum"),
        }
        dns = {
            "priv.example.com": {"a": ["10.0.0.1"]},
            "207-171-167-101.example.com": {"a": ["207.171.167.101"]},
        }
        dropped = cs.filter_hosts(out, dns_records=dns, keep_noise=True, keep_private_ip=True)
        self.assertEqual(len(out), 2)
        self.assertEqual(sum(dropped.values()), 0)

    def test_load_dns_snapshots_jsonl_and_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p1 = root / "dns" / "hackerone" / "prog1"
            p1.mkdir(parents=True)
            (p1 / "dns.jsonl").write_text(
                json.dumps({"host": "api.example.com", "a": ["93.184.216.34"]}) + "\n"
                + json.dumps({"host": "wc.example.com", "a": ["1.2.3.4"], "wildcard": True}) + "\n",
                encoding="utf-8",
            )
            p2 = root / "dns" / "bugcrowd" / "prog2"
            p2.mkdir(parents=True)
            (p2 / "resolved.txt").write_text("legacy.example.org\n", encoding="utf-8")

            records, progs, wc_zones = cs.load_dns_snapshots([(root, False)])
            self.assertEqual(progs, {"hackerone/prog1", "bugcrowd/prog2"})
            self.assertIn("api.example.com", records)
            self.assertNotIn("wc.example.com", records)
            self.assertIn("legacy.example.org", records)
            self.assertIn("example.com", wc_zones)
            self.assertIn("1.2.3.4", wc_zones["example.com"][0])

    def test_default_blacklist_file_and_syntax(self):
        pats = cs.load_exclude_patterns([str(cs.DEFAULT_BLACKLIST)])
        self.assertTrue(pats)
        # Should match blacklisted noise
        for noisy in (
            "webproxy.idsru4ru.push-center-sandbox-dev.v.dlx-mobileminio3.ep-idsru-hd-mobile-retail-baume-et-mercier-ext-api-itg.mercaripost.tesvtmng2dev.ezviz7.com",
            "0-server.sslproxy.gatewayvv1.civ.hicloudcam.com",
            "000077bc-0ce1-467c-a712-21515bea8240.unifi-hosting.ui.com",
            "ipv4-c001-abe001-penteledata-isp.1.oca.nflxvideo.net",
            "012au.ftp.infomaniak.com",
            "ae-dxb-as15412-client.anchors.atlas.ripe.net",
            "10.webproxy.idc-lorien.canva.cn",
            "1.2.3.4.nip.io",
        ):
            self.assertTrue(cs.matches_exclude(noisy, pats), noisy)
        # Must NOT match real sibling/unrelated hosts
        for clean in (
            "api.ezviz7.com",
            "www.netflix.com",
            "unifi-hosting.dev.svc.ui.com",
            "qbowebproxy.api.intuit.com",
            "awssslproxy-authcode-flow-iad.iad.proxy.amazon.com",
            "www.canva.cn",
            "www.infomaniak.com",
        ):
            self.assertFalse(cs.matches_exclude(clean, pats), clean)

    def test_exclude_inline_comments_and_regex_rules(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tf:
            tf.write(
                "# full comment\n"
                "*.foo.example.com  # inline comment\n"
                "re:^junk-[0-9]+\\.bar\\.example\\.com$ # regex rule\n"
            )
            path = tf.name
        try:
            pats = cs.load_exclude_patterns([path])
        finally:
            Path(path).unlink(missing_ok=True)
        self.assertTrue(cs.matches_exclude("a.b.foo.example.com", pats))
        self.assertTrue(cs.matches_exclude("junk-42.bar.example.com", pats))
        self.assertFalse(cs.matches_exclude("junk-abc.bar.example.com", pats))
        self.assertFalse(cs.matches_exclude("foo.example.com", pats))


if __name__ == "__main__":
    unittest.main()
