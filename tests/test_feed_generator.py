"""Unit tests for update_feeds.py. No network access required."""

from __future__ import annotations

import contextlib
import copy
import io
import ipaddress
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import update_feeds as uf  # noqa: E402

FIXED_NOW = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)

CHAIN_NAMES = {
    137: ("polygon", "Polygon"),
    11155111: ("ethereum_sepolia", "Ethereum Sepolia"),
    97: ("bnb_testnet", "BNB Smart Chain testnet"),
    56: ("bnb", "BNB Smart Chain"),
    1: ("ethereum", "Ethereum"),
    8453: ("base", "Base"),
    42161: ("arbitrum_one", "Arbitrum One"),
}


def chain_data():
    return [
        {"chainId": chain_id, "name": "renamed", "rpc": [
            f"https://{prefix.replace('_', '-')}.example.com",
            {"url": "https://shared.example.com"}
        ]}
        for chain_id, (prefix, _) in CHAIN_NAMES.items()
    ] + [{"chainId": 9999, "rpc": ["https://unselected.example.com"]}]


def nets(*values: str) -> list:
    return [ipaddress.ip_network(v) for v in values]


class RoutingTests(unittest.TestCase):
    def test_mixed_input_routes_ips_and_domains(self):
        networks, domains = uf.classify_indicators(["1.2.3.4", "https://evil.com", "2001:db8::1"])
        self.assertEqual(networks, nets("1.2.3.4/32", "2001:db8::1/128"))
        self.assertEqual(domains, ["evil.com"])

    def test_public_ips_reach_ip_feed_and_documentation_ipv6_is_filtered(self):
        networks, _ = uf.classify_indicators(["1.2.3.4", "https://evil.com", "2001:db8::1"])
        self.assertEqual(uf.build_ip_entries(networks), ["1.2.3.4"])

    def test_schemes_ports_paths_and_bracketed_ipv6_are_stripped(self):
        self.assertEqual(uf.extract_host("wss://Rpc.Evil.com:8546/ws/v1?x=1"), "rpc.evil.com")
        self.assertEqual(uf.extract_host("http://8.8.4.4:8545/rpc"), "8.8.4.4")
        self.assertEqual(uf.extract_host("https://[2606:4700::1111]:8545/"), "2606:4700::1111")
        self.assertEqual(uf.extract_host("evil.com."), "evil.com")
        self.assertEqual(uf.extract_host("\u200bhttps://rpc.evil.com"), "rpc.evil.com")

    def test_localhost_and_templated_hosts_are_skipped(self):
        self.assertIsNone(uf.extract_host("http://localhost:8545"))
        self.assertIsNone(uf.extract_host("https://${QUICKNODE_ID}.nova-mainnet.quiknode.pro"))
        self.assertIsNone(uf.extract_host("https://{API_KEY}.rpc.example.com"))

    def test_idn_is_converted_to_punycode(self):
        self.assertEqual(uf.normalize_domain("RPC.Bücher.example"), "rpc.xn--bcher-kva.example")

    def test_chainlist_rpc_entries_as_strings_and_dicts(self):
        data = [
            {"rpc": ["https://a.example.com", {"url": "wss://b.example.com"}, {"x": 1}, 5]},
            {"name": "no rpc"},
            "junk",
        ]
        self.assertEqual(
            list(uf.iter_rpc_urls(data)), ["https://a.example.com", "wss://b.example.com"]
        )


class DomainVendorTests(unittest.TestCase):
    def test_underscore_domains_dropped_for_paloalto_only(self):
        domains = ["valid.com", "_jabber._tcp.evil.com"]
        self.assertEqual(uf.build_domain_entries(domains, uf.VENDOR_PALOALTO), ["valid.com"])
        self.assertEqual(
            uf.build_domain_entries(domains, uf.VENDOR_FORTIGATE),
            ["_jabber._tcp.evil.com", "valid.com"],
        )

    def test_paloalto_drops_long_label_and_long_domain(self):
        long_label = "a" * 64 + ".evil.com"
        long_total = ".".join(["b" * 63] * 4) + ".com"
        self.assertGreater(len(long_total), 255)
        result = uf.build_domain_entries(
            [long_label, long_total, "ok.evil.com"], uf.VENDOR_PALOALTO
        )
        self.assertEqual(result, ["ok.evil.com"])

    def test_fortigate_drops_lines_of_511_chars_or_more(self):
        too_long = "c" * 507 + ".com"
        just_fits = "d" * 506 + ".com"
        self.assertEqual((len(too_long), len(just_fits)), (511, 510))
        result = uf.build_domain_entries([too_long, just_fits], uf.VENDOR_FORTIGATE)
        self.assertEqual(result, [just_fits])

    def test_wildcards_stripped_and_exact_hosts_kept(self):
        domains = ["*.evil.com", "evil.com", "sub.evil.com", "badactor.github.io"]
        for vendor in (uf.VENDOR_PALOALTO, uf.VENDOR_FORTIGATE):
            self.assertEqual(
                uf.build_domain_entries(domains, vendor),
                ["badactor.github.io", "evil.com", "sub.evil.com"],
            )


class IpTests(unittest.TestCase):
    def test_adjacent_addresses_collapse_into_cidr(self):
        collapsed = uf.collapse_ip_networks(nets("192.0.2.1/32", "192.0.2.2/32", "192.0.2.0/24"))
        self.assertEqual([uf.format_network(n) for n in collapsed], ["192.0.2.0/24"])

    def test_ranges_are_summarized(self):
        self.assertEqual(
            uf.parse_ip_indicator("198.51.100.0-198.51.100.255"), nets("198.51.100.0/24")
        )
        self.assertIsNone(uf.parse_ip_indicator("rpc-1.evil.com"))

    def test_non_global_addresses_are_dropped(self):
        non_global = [
            "10.0.0.1", "172.16.5.4", "192.168.1.1", "127.0.0.1", "169.254.1.1",
            "224.0.0.1", "240.0.0.1", "0.0.0.0", "100.64.0.1", "192.0.2.1",
            "::1", "fe80::1", "fc00::1", "ff02::1", "2001:db8::1",
        ]
        networks, _ = uf.classify_indicators(non_global + ["8.8.8.8", "2606:4700::1111"])
        self.assertEqual(uf.build_ip_entries(networks), ["8.8.8.8", "2606:4700::1111"])

    def test_empty_ip_input_writes_placeholder(self):
        self.assertEqual(uf.build_ip_entries([]), [uf.EMPTY_IP_PLACEHOLDER])
        self.assertEqual(uf.build_ip_entries(nets("10.0.0.1/32")), ["0.0.0.0/32"])


class AllowlistTests(unittest.TestCase):
    def setUp(self):
        self.allowlist = uf.parse_allowlist(
            [
                "# comment",
                "",
                "good.example.com",
                "*.wild.example.com",
                "8.8.8.8",
                "1.1.1.0/24",
                "9.9.9.0-9.9.9.255",
            ]
        )

    def test_domain_allowlist_is_exact_match(self):
        domains = ["good.example.com", "sub.good.example.com", "wild.example.com", "bad.com"]
        self.assertEqual(
            uf.build_domain_entries(domains, uf.VENDOR_FORTIGATE, self.allowlist),
            ["bad.com", "sub.good.example.com"],
        )

    def test_ip_allowlist_removes_addresses_cidrs_and_ranges(self):
        networks = nets("8.8.8.8/32", "1.1.1.1/32", "9.9.9.9/32", "5.5.5.5/32")
        self.assertEqual(uf.build_ip_entries(networks, self.allowlist), ["5.5.5.5"])

    def test_ip_allowlist_carves_out_of_larger_block(self):
        allow = uf.parse_allowlist(["4.4.4.1"])
        self.assertEqual(
            uf.build_ip_entries(nets("4.4.4.0/30"), allow), ["4.4.4.0", "4.4.4.2/31"]
        )

    def test_shipped_allowlist_contains_only_comments(self):
        self.assertEqual(uf.load_allowlist(uf.DEFAULT_ALLOWLIST), uf.Allowlist())


class OutputFileTests(unittest.TestCase):
    RAW = [
        "https://rpc.evil.com:8545/v1",
        "wss://ws.evil.com/path#frag",
        "http://8.8.8.8:8545",
        "https://[2606:4700::1111]:443/",
        "https://_svc.evil.com",
    ]

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def snapshot(self) -> dict:
        return {p: p.read_bytes() for p in self.root.rglob("*.txt")}

    def test_output_format_comments_and_ports(self):
        uf.update_feeds(self.RAW, output_dir=self.root, now=FIXED_NOW)
        for spec in uf.feed_specs(self.root).values():
            raw = spec.path.read_bytes()
            self.assertNotIn(b"\r", raw)
            lines = raw.decode("utf-8").splitlines()
            self.assertEqual(
                lines[:4],
                [
                    f"# Vendor: {spec.vendor}",
                    f"# Type: {spec.feed_type}",
                    f"# Source: {uf.DEFAULT_URL}",
                    "# Last updated: 2026-01-02 03:04:05 UTC",
                ],
            )
            for line in lines[4:]:
                self.assertTrue(line)
                self.assertNotIn("#", line)
                self.assertNotIn(" ", line)
                self.assertNotIn("/", line)
                if spec.feed_type == uf.TYPE_DOMAINS:
                    self.assertNotIn(":", line)
                else:
                    self.assertFalse(line.endswith((":8545", ":443")))
        self.assertEqual(
            uf.read_feed_entries(self.root / "paloalto" / "ips.txt"),
            ["8.8.8.8", "2606:4700::1111"],
        )
        self.assertEqual(
            uf.read_feed_entries(self.root / "paloalto" / "domains.txt"),
            ["rpc.evil.com", "ws.evil.com"],
        )
        self.assertEqual(
            uf.read_feed_entries(self.root / "fortigate" / "domains.txt"),
            ["_svc.evil.com", "rpc.evil.com", "ws.evil.com"],
        )

    def test_no_domains_aborts_without_touching_files(self):
        uf.update_feeds(self.RAW, output_dir=self.root, now=FIXED_NOW)
        before = self.snapshot()
        with self.assertRaises(uf.FeedError):
            uf.update_feeds([], output_dir=self.root)
        with self.assertRaises(uf.FeedError):
            uf.update_feeds(["8.8.8.8"], output_dir=self.root)
        self.assertEqual(self.snapshot(), before)

    def test_ip_feed_uses_placeholder_when_no_public_ips(self):
        uf.update_feeds(["https://evil.com", "http://127.0.0.1:8545"], output_dir=self.root)
        for vendor_dir in ("paloalto", "fortigate"):
            self.assertEqual(
                uf.read_feed_entries(self.root / vendor_dir / "ips.txt"), ["0.0.0.0/32"]
            )

    def test_second_identical_run_reports_unchanged_and_keeps_file(self):
        first = uf.update_feeds(self.RAW, output_dir=self.root, now=FIXED_NOW)
        self.assertTrue(all(first.values()))
        paths = [spec.path for spec in uf.feed_specs(self.root).values()]
        for path in paths:
            os.utime(path, (1_000_000, 1_000_000))
        before = self.snapshot()

        later = datetime(2026, 2, 1, tzinfo=timezone.utc)
        second = uf.update_feeds(list(reversed(self.RAW)), output_dir=self.root, now=later)

        self.assertFalse(any(second.values()))
        self.assertEqual(self.snapshot(), before)
        for path in paths:
            self.assertEqual(path.stat().st_mtime, 1_000_000)

    def test_changed_indicators_rewrite_only_affected_files(self):
        uf.update_feeds(self.RAW, output_dir=self.root, now=FIXED_NOW)
        changed = uf.update_feeds(self.RAW + ["https://new.evil.com"], output_dir=self.root)
        self.assertTrue(changed["paloalto_domains"])
        self.assertTrue(changed["fortigate_domains"])
        self.assertFalse(changed["paloalto_ips"])
        self.assertFalse(changed["fortigate_ips"])

    def test_large_domain_drop_aborts_unless_overridden(self):
        many = [f"https://rpc{i}.evil.com" for i in range(10)]
        uf.update_feeds(many, output_dir=self.root, now=FIXED_NOW)
        before = self.snapshot()

        with self.assertRaises(uf.FeedError):
            uf.update_feeds(many[:4], output_dir=self.root)
        self.assertEqual(self.snapshot(), before)

        pan = self.root / "paloalto" / "domains.txt"
        uf.update_feeds(many[:5], output_dir=self.root)
        self.assertEqual(len(uf.read_feed_entries(pan)), 5)
        uf.update_feeds(many[:1], output_dir=self.root, max_drop_ratio=1.0)
        self.assertEqual(len(uf.read_feed_entries(pan)), 1)


class MainTests(unittest.TestCase):
    def test_fetch_failure_exits_non_zero_and_leaves_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            uf.update_feeds(["https://evil.com"], output_dir=root, now=FIXED_NOW)
            before = {p: p.read_bytes() for p in root.rglob("*.txt")}
            with mock.patch.object(
                uf, "fetch_chainlist_data", side_effect=OSError("down")
            ), contextlib.redirect_stderr(io.StringIO()):
                rc = uf.main(["--output-dir", tmp, "--allowlist", str(root / "none.txt")])
            self.assertEqual(rc, 1)
            self.assertEqual({p: p.read_bytes() for p in root.rglob("*.txt")}, before)

    def test_successful_run_writes_feeds(self):
        data = chain_data()
        data[0]["rpc"].append({"url": "http://8.8.8.8:8545"})
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(
                uf, "fetch_chainlist_data", return_value=data
            ), contextlib.redirect_stdout(io.StringIO()):
                rc = uf.main(["--output-dir", tmp, "--allowlist", str(Path(tmp) / "none.txt")])
            self.assertEqual(rc, 0)
            self.assertEqual(
                uf.read_feed_entries(Path(tmp) / "fortigate" / "ips.txt"), ["8.8.8.8"]
            )

    def test_missing_chain_reports_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            stderr = io.StringIO()
            with mock.patch.object(
                uf, "fetch_chainlist_data", return_value=chain_data()[1:]
            ), contextlib.redirect_stderr(stderr):
                rc = uf.main(["--output-dir", tmp])
            self.assertEqual(rc, 1)
            self.assertIn("137", stderr.getvalue())
            self.assertEqual(list(Path(tmp).rglob("*.txt")), [])

    def test_cli_drop_override_applies_to_scoped_feeds(self):
        data = chain_data()
        data[0]["rpc"] = [f"https://node{i}.example.com" for i in range(10)]
        reduced = copy.deepcopy(data)
        reduced[0]["rpc"] = reduced[0]["rpc"][:4]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            uf.update_chainlist_feeds(data, output_dir=root)
            before = {p: p.read_bytes() for p in root.rglob("*.txt")}
            with mock.patch.object(uf, "fetch_chainlist_data", return_value=reduced):
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(uf.main(["--output-dir", tmp]), 1)
                self.assertEqual({p: p.read_bytes() for p in root.rglob("*.txt")}, before)
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(uf.main(["--output-dir", tmp, "--max-drop-ratio", "1"]), 0)


class ChainFeedTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.data = chain_data()

    def snapshot(self):
        return {p.relative_to(self.root): (p.read_bytes(), p.stat().st_mtime_ns)
                for p in self.root.rglob("*.txt")}

    def test_selection_files_metadata_and_shared_endpoints(self):
        self.data.append({"chainId": 137, "rpc": [
            "https://duplicate.example.com", "https://shared.example.com"
        ]})
        self.data.append({"chainId": "137", "rpc": ["https://wrong.example.com"]})
        uf.update_chainlist_feeds(self.data, output_dir=self.root, now=FIXED_NOW)
        expected = set()
        for folder in ("paloalto", "fortigate"):
            expected.update({f"{folder}/ips.txt", f"{folder}/domains.txt"})
            full = uf.read_feed_entries(self.root / folder / "domains.txt")
            self.assertIn("unselected.example.com", full)
            self.assertIn("wrong.example.com", full)
            for chain_id, (prefix, name) in CHAIN_NAMES.items():
                for suffix in ("domain", "ip"):
                    path = self.root / folder / f"{prefix}_{suffix}.txt"
                    expected.add(str(path.relative_to(self.root)))
                    self.assertIn(f"# Chain: {name} (ChainID: {chain_id})", path.read_text())
                domains = uf.read_feed_entries(self.root / folder / f"{prefix}_domain.txt")
                self.assertIn(f"{prefix.replace('_', '-')}.example.com", domains)
                self.assertEqual(domains.count("shared.example.com"), 1)
                self.assertNotIn("unselected.example.com", domains)
                self.assertNotIn("wrong.example.com", domains)
                for other, _ in CHAIN_NAMES.values():
                    if other != prefix:
                        self.assertNotIn(f"{other.replace('_', '-')}.example.com", domains)
                self.assertEqual("duplicate.example.com" in domains, chain_id == 137)
            self.assertNotIn("# Chain:", (self.root / folder / "domains.txt").read_text())
        self.assertEqual({str(p) for p in self.snapshot()}, expected)
        self.assertEqual(len(expected), 32)

    def test_vendor_allowlist_and_placeholder(self):
        self.data[0]["rpc"].extend([
            "https://_service.example.com", "https://allow.example.com",
            "http://8.8.8.8", "http://127.0.0.1",
        ])
        allow = uf.parse_allowlist(["allow.example.com", "8.8.8.8"])
        uf.update_chainlist_feeds(self.data, output_dir=self.root, allowlist=allow)
        pan = uf.read_feed_entries(self.root / "paloalto/polygon_domain.txt")
        forti = uf.read_feed_entries(self.root / "fortigate/polygon_domain.txt")
        self.assertNotIn("_service.example.com", pan)
        self.assertIn("_service.example.com", forti)
        self.assertNotIn("allow.example.com", forti)
        for folder in ("paloalto", "fortigate"):
            self.assertEqual(uf.read_feed_entries(self.root / folder / "polygon_ip.txt"),
                             [uf.EMPTY_IP_PLACEHOLDER])

    def test_missing_empty_allowlisted_and_vendor_invalid_abort_before_writing(self):
        cases = []
        missing = copy.deepcopy(self.data)
        missing.pop(0)
        cases.append((missing, None))
        empty = copy.deepcopy(self.data)
        empty[0]["rpc"] = []
        cases.append((empty, None))
        allowed = copy.deepcopy(self.data)
        allowed[0]["rpc"] = ["https://allow.example.com"]
        cases.append((allowed, uf.parse_allowlist(["allow.example.com"])))
        invalid = copy.deepcopy(self.data)
        invalid[0]["rpc"] = ["https://_only.example.com"]
        cases.append((invalid, None))
        for existing in (False, True):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                if existing:
                    uf.update_chainlist_feeds(self.data, output_dir=root)
                before = {p: p.read_bytes() for p in root.rglob("*.txt")}
                for data, allowlist in cases:
                    with self.subTest(existing=existing, data=data[0]), self.assertRaisesRegex(
                        uf.FeedError, "137"
                    ):
                        uf.update_chainlist_feeds(data, output_dir=root, allowlist=allowlist)
                    self.assertEqual({p: p.read_bytes() for p in root.rglob("*.txt")}, before)

    def test_chain_drop_guard_preflights_all_files_and_override(self):
        self.data[0]["rpc"] = [f"https://node{i}.example.com" for i in range(10)]
        self.data[-1]["rpc"].extend(f"https://other{i}.example.com" for i in range(30))
        uf.update_chainlist_feeds(self.data, output_dir=self.root)
        before = self.snapshot()
        reduced = copy.deepcopy(self.data)
        reduced[0]["rpc"] = reduced[0]["rpc"][:4]
        with self.assertRaisesRegex(uf.FeedError, "polygon_domain.txt"):
            uf.update_chainlist_feeds(reduced, output_dir=self.root)
        self.assertEqual(self.snapshot(), before)
        uf.update_chainlist_feeds(reduced, output_dir=self.root, max_drop_ratio=1.0)
        self.assertEqual(len(uf.read_feed_entries(self.root / "paloalto/polygon_domain.txt")), 4)

    def test_idempotence_and_only_affected_files_change(self):
        uf.update_chainlist_feeds(self.data, output_dir=self.root, now=FIXED_NOW)
        before = self.snapshot()
        changed = uf.update_chainlist_feeds(copy.deepcopy(self.data), output_dir=self.root)
        self.assertFalse(any(changed.values()))
        self.assertEqual(self.snapshot(), before)
        self.data[0]["rpc"].append("https://new.example.com")
        changed = uf.update_chainlist_feeds(self.data, output_dir=self.root)
        self.assertEqual(
            {key for key, value in changed.items() if value},
            {"paloalto_domains", "fortigate_domains",
             "paloalto_polygon_domain", "fortigate_polygon_domain"},
        )


if __name__ == "__main__":
    unittest.main()
