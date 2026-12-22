"""Unit tests for discovery, parsing, filtering, emitters, and fault-tolerant builds."""

from __future__ import annotations

import json
import re
import tempfile
import unittest
import urllib.error
from io import BytesIO
from pathlib import Path

from scripts.build import build
from scripts.emitters import (
    ClashEmitter,
    LoonEmitter,
    QuantumultXEmitter,
    SingBoxEmitter,
    SurgeEmitter,
)
from scripts.fetcher import Fetcher, FetchResult
from scripts.models import RuleEntry, RuleType, is_placeholder_domain
from scripts.parser import (
    discover_from_github_tree,
    discover_from_html,
    discover_paths,
    parse_source,
)


class _FakeResponse:
    def __init__(self, body: str, content_type: str = "text/plain") -> None:
        self._buf = BytesIO(body.encode("utf-8"))
        self.headers = {"Content-Type": content_type}

    def read(self) -> bytes:
        return self._buf.read()

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


class _StubFetcher(Fetcher):
    def __init__(self, index_kind: str, index_payload: str, files: dict[str, FetchResult]) -> None:
        super().__init__(retries=1, backoff=0.0)
        self._index_kind = index_kind
        self._index_payload = index_payload
        self._files = files

    def fetch_index(self) -> tuple[str, str]:
        return self._index_kind, self._index_payload

    def fetch_many(self, relative_paths, max_workers: int = 8) -> dict[str, FetchResult]:
        return {p: self._files[p] for p in relative_paths}


class TestDiscovery(unittest.TestCase):
    def test_discover_from_html(self) -> None:
        html = """
        <a href="List/domainset/cdn.conf">cdn</a>
        <a href="https://ruleset.skk.moe/List/non_ip/cdn.conf">cdn</a>
        <a href="List/non_ip/cdn.conf">dup</a>
        See List/ip/lan.conf.
        <a href="Modules/test.sgmodule">ignore</a>
        """
        self.assertEqual(
            discover_from_html(html),
            ["List/domainset/cdn.conf", "List/ip/lan.conf", "List/non_ip/cdn.conf"],
        )

    def test_discover_paths_falls_back_to_github_tree_on_empty_html(self) -> None:
        tree_payload = json.dumps(
            {
                "tree": [
                    {"type": "blob", "path": "List/domainset/cdn.conf"},
                    {"type": "blob", "path": "List/ip/lan.conf"},
                ]
            }
        )

        class _FallbackFetcher(Fetcher):
            def __init__(self) -> None:
                super().__init__(retries=1, backoff=0.0)

            def fetch_index(self) -> tuple[str, str]:
                return "html", "<html><body>No links yet</body></html>"

            def fetch_github_tree(self) -> str:
                return tree_payload

        self.assertEqual(
            discover_paths(_FallbackFetcher()),
            ["List/domainset/cdn.conf", "List/ip/lan.conf"],
        )

    def test_discover_from_github_tree(self) -> None:
        payload = json.dumps(
            {
                "tree": [
                    {"type": "tree", "path": "List/domainset"},
                    {"type": "blob", "path": "List/domainset/reject.conf"},
                    {"type": "blob", "path": "List/non_ip/direct.conf"},
                    {"type": "blob", "path": "List/ip/china_ip.conf"},
                    {"type": "blob", "path": "List/other/ignored.conf"},
                    {"type": "blob", "path": "README.md"},
                ]
            }
        )
        self.assertEqual(
            discover_from_github_tree(payload),
            [
                "List/domainset/reject.conf",
                "List/ip/china_ip.conf",
                "List/non_ip/direct.conf",
            ],
        )


class TestParserAndCleaning(unittest.TestCase):
    def test_placeholder_detection_and_legitimate_skk_domains(self) -> None:
        placeholders = [
            "7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe",
            ".7h15.ru1353t.1s.m4d3.by.5ukk4w.skk.moe",
            "7h15_ru1353t_1s_m4d3_by_5ukk4w.skk.moe",
            "7h1s_rul35et_i5_mad3_by_5ukk4w-ruleset.skk.moe",
            "th1s_rule5et_1s_m4d3_by_5ukk4w_ruleset.skk.moe",
            "this_ruleset_is_made_by_sukkaw.ruleset.skk.moe",
        ]
        for domain in placeholders:
            self.assertTrue(is_placeholder_domain(domain), domain)

        legitimate = [
            "skk.moe",
            "ruleset.skk.moe",
            "cdn.skk.moe",
            "img.skk.moe",
            "latency-test.skk.moe",
        ]
        for domain in legitimate:
            self.assertFalse(is_placeholder_domain(domain), domain)

    def test_parse_domainset_cleaning_and_dedup(self) -> None:
        raw = """
        # Comment line
        // Slash comment
        ; Semicolon comment

        7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe
        .
        ...
        .Example.COM # inline comment
        .example.com
        Exact.Host.IO
        exact.host.io
        """
        rs = parse_source("List/domainset/cdn.conf", raw)
        self.assertFalse(rs.deprecated)
        self.assertEqual(rs.skipped_placeholder, 1)
        self.assertEqual(rs.dedup_removed, 2)
        self.assertEqual(
            rs.entries,
            [
                RuleEntry(RuleType.DOMAIN_SUFFIX, "example.com"),
                RuleEntry(RuleType.DOMAIN, "exact.host.io"),
            ],
        )

    def test_parse_ruleset_strips_surge_params_and_preserves_regex_commas(self) -> None:
        raw = """
        DOMAIN,7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe
        DOMAIN,Example.com,extended-matching,force-remote-dns
        DOMAIN-SUFFIX,.Sub.Example.com,pre-matching,extend-matching,update-interval=86400
        DOMAIN-KEYWORD,cdn,no-resolve
        DOMAIN,Bad.Unknown.Param.com,some-new-flag
        PROCESS-NAME,C#App
        URL-REGEX,^https?://img\\d{1,3}\\.example\\.com/,extended-matching
        IP-CIDR,1.2.3.0/24,no-resolve,pre-matching
        IP-CIDR6,2001:db8::/32,no-resolve
        IP-ASN,13335,no-resolve
        AND,((DOMAIN-SUFFIX,a.com),(PROCESS-NAME,curl))
        DEST-PORT,7680
        """
        rs = parse_source("List/non_ip/cdn.conf", raw)
        self.assertEqual(rs.skipped_placeholder, 1)
        self.assertEqual(
            rs.skipped_unsupported, {"AND": 1, "DEST-PORT": 1, "UNKNOWN_PARAM": 1}
        )
        self.assertEqual(
            rs.entries,
            [
                RuleEntry(RuleType.DOMAIN, "example.com"),
                RuleEntry(RuleType.DOMAIN_SUFFIX, "sub.example.com"),
                RuleEntry(RuleType.DOMAIN_KEYWORD, "cdn", no_resolve=False),
                RuleEntry(RuleType.PROCESS_NAME, "C#App"),
                RuleEntry(
                    RuleType.URL_REGEX,
                    r"^https?://img\d{1,3}\.example\.com/",
                ),
                RuleEntry(RuleType.IP_CIDR, "1.2.3.0/24", no_resolve=True),
                RuleEntry(RuleType.IP_CIDR6, "2001:db8::/32", no_resolve=True),
                RuleEntry(RuleType.IP_ASN, "13335", no_resolve=True),
            ],
        )
        self.assertEqual(rs.surge_skipped, {})
        self.assertEqual(
            rs.surge_lines,
            [
                "DOMAIN,example.com,extended-matching,force-remote-dns",
                "DOMAIN-SUFFIX,sub.example.com,pre-matching,extend-matching,update-interval=86400",
                "DOMAIN-KEYWORD,cdn,no-resolve",
                "DOMAIN,bad.unknown.param.com,some-new-flag",
                "PROCESS-NAME,C#App",
                r"URL-REGEX,^https?://img\d{1,3}\.example\.com/,extended-matching",
                "IP-CIDR,1.2.3.0/24,no-resolve,pre-matching",
                "IP-CIDR6,2001:db8::/32,no-resolve",
                "IP-ASN,13335,no-resolve",
                "AND,((DOMAIN-SUFFIX,a.com),(PROCESS-NAME,curl))",
                "DEST-PORT,7680",
            ],
        )

    def test_parse_ruleset_malformed_and_surge_dedup(self) -> None:
        raw = """
        BAD_LINE_WITHOUT_COMMA
        AND,((DOMAIN-SUFFIX,a.com),(PROCESS-NAME,curl))
        AND,((DOMAIN-SUFFIX,a.com),(PROCESS-NAME,curl))
        DOMAIN,Example.com,extended-matching
        DOMAIN,example.com,extended-matching
        """
        rs = parse_source("List/non_ip/test.conf", raw)
        self.assertEqual(rs.skipped_unsupported, {"MALFORMED": 1, "AND": 2})
        self.assertEqual(rs.surge_skipped, {"MALFORMED": 1})
        self.assertEqual(
            rs.surge_lines,
            [
                "AND,((DOMAIN-SUFFIX,a.com),(PROCESS-NAME,curl))",
                "DOMAIN,example.com,extended-matching",
            ],
        )

    def test_deprecated_and_placeholder_only_files(self) -> None:
        deprecated_raw = """
        #########################################
        # Sukka's Ruleset - Deprecated
        # This file has been merged
        ################## EOF ##################
        DOMAIN,example.com
        """
        rs_dep = parse_source("List/non_ip/global_plus.conf", deprecated_raw)
        self.assertTrue(rs_dep.deprecated)
        self.assertEqual(rs_dep.entries, [])

        empty_raw = """
        # Size: 1
        DOMAIN,7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe
        """
        rs_empty = parse_source("List/ip/stream_eu.conf", empty_raw)
        self.assertFalse(rs_empty.deprecated)
        self.assertEqual(rs_empty.entries, [])
        self.assertEqual(rs_empty.skipped_placeholder, 1)


class TestEmitters(unittest.TestCase):
    def setUp(self) -> None:
        self.all_entries = [
            RuleEntry(RuleType.DOMAIN, "a.example.com"),
            RuleEntry(RuleType.DOMAIN_SUFFIX, "example.com"),
            RuleEntry(RuleType.DOMAIN_KEYWORD, "google"),
            RuleEntry(RuleType.DOMAIN_WILDCARD, "*.cdn.example.com"),
            RuleEntry(RuleType.USER_AGENT, "MicroMessenger*"),
            RuleEntry(RuleType.URL_REGEX, "^https?://ad\\.example\\.com/"),
            RuleEntry(RuleType.PROCESS_NAME, "curl"),
            RuleEntry(RuleType.IP_CIDR, "10.0.0.0/8", no_resolve=True),
            RuleEntry(RuleType.IP_CIDR, "8.8.8.8/32", no_resolve=False),
            RuleEntry(RuleType.IP_CIDR6, "fc00::/7", no_resolve=True),
            RuleEntry(RuleType.IP_ASN, "13335", no_resolve=True),
        ]

    def test_surge_emitter_matrix_and_domainset_format(self) -> None:
        surge = SurgeEmitter()
        res = surge.emit("test", "non_ip", self.all_entries, "https://ruleset.skk.moe/List/non_ip/test.conf")
        self.assertEqual(res.emitted_count, 11)
        self.assertEqual(res.filtered_counts, {})
        lines = res.content.splitlines()
        self.assertIn("DOMAIN,a.example.com", lines)
        self.assertIn("DOMAIN-SUFFIX,example.com", lines)
        self.assertIn("DOMAIN-KEYWORD,google", lines)
        self.assertIn("DOMAIN-WILDCARD,*.cdn.example.com", lines)
        self.assertIn("USER-AGENT,MicroMessenger*", lines)
        self.assertIn("URL-REGEX,^https?://ad\\.example\\.com/", lines)
        self.assertIn("PROCESS-NAME,curl", lines)
        self.assertIn("IP-CIDR,10.0.0.0/8,no-resolve", lines)
        self.assertIn("IP-CIDR,8.8.8.8/32", lines)
        self.assertIn("IP-CIDR6,fc00::/7,no-resolve", lines)
        self.assertIn("IP-ASN,13335,no-resolve", lines)

        ds_entries = [
            RuleEntry(RuleType.DOMAIN_SUFFIX, "apple.com"),
            RuleEntry(RuleType.DOMAIN, "exact.apple.com"),
        ]
        ds_res = surge.emit("apple_cdn", "domainset", ds_entries, "src")
        self.assertEqual(surge.output_extension("domainset"), ".conf")
        self.assertEqual(ds_res.content.splitlines()[-2:], [".apple.com", "exact.apple.com"])

    def test_loon_and_qx_filtering_and_idempotency(self) -> None:
        loon = LoonEmitter()
        loon_res = loon.emit(
            "test", "non_ip", self.all_entries, "src", upstream_skipped={"AND": 2}
        )
        self.assertEqual(loon_res.emitted_count, 8)
        self.assertEqual(
            loon_res.filtered_counts,
            {"AND": 2, "DOMAIN-WILDCARD": 1, "PROCESS-NAME": 1, "URL-REGEX": 1},
        )
        self.assertIn("# Rules: 8", loon_res.content)
        self.assertIn(
            "# Filtered: 5 (AND: 2, DOMAIN-WILDCARD: 1, PROCESS-NAME: 1, URL-REGEX: 1)",
            loon_res.content,
        )

        qx = QuantumultXEmitter()
        qx_res = qx.emit("test", "non_ip", self.all_entries, "src")
        self.assertEqual(qx_res.emitted_count, 9)
        self.assertEqual(qx_res.filtered_counts, {"PROCESS-NAME": 1, "URL-REGEX": 1})
        qx_lines = qx_res.content.splitlines()
        self.assertIn("host,a.example.com,PROXY", qx_lines)
        self.assertIn("host-suffix,example.com,PROXY", qx_lines)
        self.assertIn("host-keyword,google,PROXY", qx_lines)
        self.assertIn("host-wildcard,*.cdn.example.com,PROXY", qx_lines)
        self.assertIn("user-agent,MicroMessenger*,PROXY", qx_lines)
        self.assertIn("ip-cidr,10.0.0.0/8,PROXY", qx_lines)
        self.assertIn("ip-cidr,8.8.8.8/32,PROXY", qx_lines)
        self.assertIn("ip6-cidr,fc00::/7,PROXY", qx_lines)
        self.assertIn("ip-asn,13335,PROXY", qx_lines)
        self.assertNotIn(",no-resolve", qx_res.content)

        # Idempotent output without timestamps
        qx_res_again = qx.emit("test", "non_ip", self.all_entries, "src")
        self.assertEqual(qx_res.content, qx_res_again.content)

    def test_emit_ruleset_surge_native_vs_ir_clients(self) -> None:
        raw = """
        DOMAIN,7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe
        DOMAIN,Example.com,extended-matching
        AND,((PROTOCOL,UDP), (DOMAIN-SUFFIX,googlevideo.com))
        DEST-PORT,7680
        """
        rs = parse_source("List/non_ip/mixed.conf", raw)
        surge_res = SurgeEmitter().emit_ruleset(rs, "https://ruleset.skk.moe/List/non_ip/mixed.conf")
        self.assertEqual(surge_res.emitted_count, 3)
        self.assertEqual(surge_res.filtered_counts, {})
        self.assertIn("# Filtered: 0", surge_res.content)
        self.assertEqual(
            surge_res.content.splitlines()[-3:],
            [
                "DOMAIN,example.com,extended-matching",
                "AND,((PROTOCOL,UDP), (DOMAIN-SUFFIX,googlevideo.com))",
                "DEST-PORT,7680",
            ],
        )

        loon_res = LoonEmitter().emit_ruleset(rs, "src")
        self.assertEqual(loon_res.emitted_count, 1)
        self.assertEqual(loon_res.filtered_counts, {"AND": 1, "DEST-PORT": 1})

        qx_res = QuantumultXEmitter().emit_ruleset(rs, "src")
        self.assertEqual(qx_res.emitted_count, 1)
        self.assertEqual(qx_res.filtered_counts, {"AND": 1, "DEST-PORT": 1})

        clash_res = ClashEmitter().emit_ruleset(rs, "src")
        self.assertEqual(clash_res.emitted_count, 1)
        self.assertEqual(clash_res.filtered_counts, {"AND": 1, "DEST-PORT": 1})

        sb_res = SingBoxEmitter().emit_ruleset(rs, "src")
        self.assertEqual(sb_res.emitted_count, 1)
        self.assertEqual(sb_res.filtered_counts, {"AND": 1, "DEST-PORT": 1})

    def test_qx_deduplicates_when_no_resolve_converges(self) -> None:
        qx = QuantumultXEmitter()
        entries = [
            RuleEntry(RuleType.IP_CIDR, "1.2.3.0/24", no_resolve=False),
            RuleEntry(RuleType.IP_CIDR, "1.2.3.0/24", no_resolve=True),
        ]
        res = qx.emit("dup", "ip", entries, "src")
        self.assertEqual(res.emitted_count, 1)
        self.assertEqual(res.content.splitlines()[-1], "ip-cidr,1.2.3.0/24,PROXY")

    def test_clash_emitter_domainset_non_ip_and_ip(self) -> None:
        clash = ClashEmitter()
        self.assertEqual(clash.output_extension("domainset"), ".list")
        self.assertFalse(clash.supports_bundle)

        non_ip_res = clash.emit("test", "non_ip", self.all_entries, "src")
        self.assertEqual(non_ip_res.emitted_count, 7)
        self.assertEqual(
            non_ip_res.filtered_counts,
            {"IP-ASN": 1, "PROCESS-NAME": 1, "URL-REGEX": 1, "USER-AGENT": 1},
        )
        non_ip_lines = non_ip_res.content.splitlines()
        self.assertIn("DOMAIN,a.example.com", non_ip_lines)
        self.assertIn("DOMAIN-SUFFIX,example.com", non_ip_lines)
        self.assertIn("DOMAIN-KEYWORD,google", non_ip_lines)
        self.assertIn("DOMAIN-WILDCARD,*.cdn.example.com", non_ip_lines)
        self.assertIn("IP-CIDR,10.0.0.0/8,no-resolve", non_ip_lines)
        self.assertIn("IP-CIDR,8.8.8.8/32,no-resolve", non_ip_lines)
        self.assertIn("IP-CIDR6,fc00::/7,no-resolve", non_ip_lines)

        dup_non_ip_res = clash.emit(
            "dup_ip",
            "non_ip",
            [
                RuleEntry(RuleType.IP_CIDR, "1.2.3.0/24", no_resolve=False),
                RuleEntry(RuleType.IP_CIDR, "1.2.3.0/24", no_resolve=True),
            ],
            "src",
        )
        self.assertEqual(dup_non_ip_res.emitted_count, 1)
        self.assertEqual(dup_non_ip_res.content.splitlines()[-1], "IP-CIDR,1.2.3.0/24,no-resolve")

        ds_entries = [
            RuleEntry(RuleType.DOMAIN_SUFFIX, "apple.com"),
            RuleEntry(RuleType.DOMAIN, "exact.apple.com"),
        ]
        ds_res = clash.emit("apple_cdn", "domainset", ds_entries, "src")
        self.assertEqual(
            ds_res.content.splitlines()[-2:],
            ["+.apple.com", "exact.apple.com"],
        )

        ip_entries = [
            RuleEntry(RuleType.IP_CIDR, "10.0.0.0/8", no_resolve=False),
            RuleEntry(RuleType.IP_CIDR, "10.0.0.0/8", no_resolve=True),
            RuleEntry(RuleType.IP_CIDR6, "fc00::/7", no_resolve=True),
            RuleEntry(RuleType.IP_ASN, "13335", no_resolve=True),
        ]
        ip_res = clash.emit("lan", "ip", ip_entries, "src")
        self.assertEqual(ip_res.emitted_count, 2)
        self.assertEqual(ip_res.filtered_counts, {"IP-ASN": 1})
        self.assertEqual(ip_res.content.splitlines()[-2:], ["10.0.0.0/8", "fc00::/7"])

    def test_sing_box_emitter_domainset_non_ip_ip_and_wildcard_regex(self) -> None:
        sb = SingBoxEmitter()
        self.assertTrue(sb.supports_bundle)
        for cat in ("domainset", "non_ip", "ip", "bundle"):
            self.assertEqual(sb.output_extension(cat), ".json")

        non_ip_res = sb.emit("test", "non_ip", self.all_entries, "src")
        self.assertEqual(non_ip_res.emitted_count, 3)
        self.assertEqual(
            non_ip_res.filtered_counts,
            {
                "IP-ASN": 1,
                "IP-CIDR": 2,
                "IP-CIDR6": 1,
                "PROCESS-NAME": 1,
                "URL-REGEX": 1,
                "USER-AGENT": 1,
            },
        )
        self.assertNotIn("#", non_ip_res.content)
        self.assertTrue(non_ip_res.content.endswith("\n"))
        non_ip_json = json.loads(non_ip_res.content)
        self.assertEqual(
            non_ip_json,
            {
                "version": 2,
                "rules": [
                    {
                        "domain_suffix": ["example.com"],
                        "domain_keyword": ["google"],
                        "domain_regex": [r"^.*\.cdn\.example\.com$"],
                    }
                ],
            },
        )
        self.assertNotIn("ip_cidr", non_ip_json["rules"][0])
        canonical_keys = [
            "domain",
            "domain_suffix",
            "domain_keyword",
            "domain_regex",
        ]

        # Canonical key order holds even when input entries are in reverse order
        scrambled_entries = [
            RuleEntry(RuleType.IP_CIDR, "10.0.0.0/8", no_resolve=True),
            RuleEntry(RuleType.DOMAIN_WILDCARD, "*.cdn.example.com"),
            RuleEntry(RuleType.DOMAIN_KEYWORD, "google"),
            RuleEntry(RuleType.DOMAIN_SUFFIX, "example.com"),
            RuleEntry(RuleType.DOMAIN, "exact.other.org"),
        ]
        scrambled_json = json.loads(
            sb.emit("scrambled", "non_ip", scrambled_entries, "src").content
        )
        self.assertEqual(list(scrambled_json["rules"][0].keys()), canonical_keys)

        # Idempotent output
        self.assertEqual(
            non_ip_res.content,
            sb.emit("test", "non_ip", self.all_entries, "src").content,
        )

        # Bundle filters IP-CIDR/IP-CIDR6
        bundle_res = sb.emit(
            "reject",
            "bundle",
            [
                RuleEntry(RuleType.DOMAIN_SUFFIX, "ad.example"),
                RuleEntry(RuleType.IP_CIDR, "1.2.3.4/32", no_resolve=True),
                RuleEntry(RuleType.IP_CIDR6, "2001:db8::1/128", no_resolve=True),
            ],
            "src",
        )
        self.assertEqual(bundle_res.emitted_count, 1)
        self.assertEqual(bundle_res.filtered_counts, {"IP-CIDR": 1, "IP-CIDR6": 1})
        self.assertEqual(
            json.loads(bundle_res.content),
            {"version": 2, "rules": [{"domain_suffix": ["ad.example"]}]},
        )

        # Literal DOMAIN-WILDCARD promotes to exact domain match
        literal_wc_res = sb.emit(
            "literal_wc",
            "non_ip",
            [RuleEntry(RuleType.DOMAIN_WILDCARD, "video-thumbnail2.fc2.com")],
            "src",
        )
        literal_wc_json = json.loads(literal_wc_res.content)
        self.assertEqual(
            literal_wc_json,
            {"version": 2, "rules": [{"domain": ["video-thumbnail2.fc2.com"]}]},
        )
        self.assertNotIn("domain_regex", literal_wc_json["rules"][0])

        # Cross-field domain pruning against domain_suffix
        prune_res = sb.emit(
            "prune",
            "non_ip",
            [
                RuleEntry(RuleType.DOMAIN, "example.com"),
                RuleEntry(RuleType.DOMAIN, "sub.example.com"),
                RuleEntry(RuleType.DOMAIN, "notexample.com"),
                RuleEntry(RuleType.DOMAIN_SUFFIX, "example.com"),
            ],
            "src",
        )
        self.assertEqual(prune_res.emitted_count, 2)
        self.assertEqual(
            json.loads(prune_res.content),
            {
                "version": 2,
                "rules": [
                    {
                        "domain": ["notexample.com"],
                        "domain_suffix": ["example.com"],
                    }
                ],
            },
        )

        # Wildcard conversion handles ?, *, [...], [!...] classes, fallbacks, and metacharacters without \Z
        wildcard_entries = [
            RuleEntry(RuleType.DOMAIN_WILDCARD, "cdn-msp?.example.com"),
            RuleEntry(RuleType.DOMAIN_WILDCARD, "cdn[0-9].example.com"),
            RuleEntry(RuleType.DOMAIN_WILDCARD, "cdn[!0-9].example.com"),
            RuleEntry(RuleType.DOMAIN_WILDCARD, "cdn[0-9.example.com"),
            RuleEntry(RuleType.DOMAIN_WILDCARD, "bad[z-a].example.com"),
            RuleEntry(RuleType.DOMAIN_WILDCARD, "a+b(x){1,2}^$|\\*.example.com"),
        ]
        wc_json = json.loads(sb.emit("wc", "non_ip", wildcard_entries, "src").content)
        expected_regexes = [
            r"^cdn-msp.\.example\.com$",
            r"^cdn[0-9]\.example\.com$",
            r"^cdn[^0-9]\.example\.com$",
            r"^cdn\[0-9\.example\.com$",
            r"^bad\[z-a\]\.example\.com$",
            r"^a\+b\(x\)\{1,2\}\^\$\|\\.*\.example\.com$",
        ]
        self.assertEqual(wc_json["rules"][0]["domain_regex"], expected_regexes)
        for pat in wc_json["rules"][0]["domain_regex"]:
            self.assertNotIn(r"\Z", pat)
            re.compile(pat)
        self.assertRegex("cdn5.example.com", expected_regexes[1])
        self.assertNotRegex("cdna.example.com", expected_regexes[1])
        self.assertRegex("cdna.example.com", expected_regexes[2])
        self.assertNotRegex("cdn5.example.com", expected_regexes[2])

        # RFC 5952 IPv6 normalization & deduplication in ip category
        norm_ip_res = sb.emit(
            "norm_ip",
            "ip",
            [
                RuleEntry(RuleType.IP_CIDR6, "2001:240:bb46:8267::1:dae1:f840/128"),
                RuleEntry(RuleType.IP_CIDR6, "2001:240:bb46:8267:0:1:dae1:f840/128"),
            ],
            "src",
        )
        self.assertEqual(norm_ip_res.emitted_count, 1)
        self.assertEqual(
            json.loads(norm_ip_res.content),
            {
                "version": 2,
                "rules": [{"ip_cidr": ["2001:240:bb46:8267:0:1:dae1:f840/128"]}],
            },
        )

        # Deduplicate ip_cidr in ip category when no_resolve differs
        dup_ip_res = sb.emit(
            "dup_ip",
            "ip",
            [
                RuleEntry(RuleType.IP_CIDR, "1.2.3.0/24", no_resolve=False),
                RuleEntry(RuleType.IP_CIDR, "1.2.3.0/24", no_resolve=True),
            ],
            "src",
        )
        self.assertEqual(dup_ip_res.emitted_count, 1)
        self.assertEqual(
            json.loads(dup_ip_res.content),
            {"version": 2, "rules": [{"ip_cidr": ["1.2.3.0/24"]}]},
        )

        # domainset emits only domain / domain_suffix and omits empty keys
        ds_only_suffix = [
            RuleEntry(RuleType.DOMAIN_SUFFIX, "apple.com"),
            RuleEntry(RuleType.DOMAIN_KEYWORD, "ignored"),
        ]
        ds_res = sb.emit("apple_cdn", "domainset", ds_only_suffix, "src")
        self.assertEqual(ds_res.emitted_count, 1)
        self.assertEqual(ds_res.filtered_counts, {"DOMAIN-KEYWORD": 1})
        self.assertEqual(
            json.loads(ds_res.content),
            {"version": 2, "rules": [{"domain_suffix": ["apple.com"]}]},
        )

        # ip emits only ip_cidr and filters IP-ASN
        ip_entries = [
            RuleEntry(RuleType.IP_CIDR, "10.0.0.0/8", no_resolve=False),
            RuleEntry(RuleType.IP_CIDR, "10.0.0.0/8", no_resolve=True),
            RuleEntry(RuleType.IP_CIDR6, "fc00::/7", no_resolve=True),
            RuleEntry(RuleType.IP_ASN, "13335", no_resolve=True),
        ]
        ip_res = sb.emit("lan", "ip", ip_entries, "src")
        self.assertEqual(ip_res.emitted_count, 2)
        self.assertEqual(ip_res.filtered_counts, {"IP-ASN": 1})
        self.assertEqual(
            json.loads(ip_res.content),
            {"version": 2, "rules": [{"ip_cidr": ["10.0.0.0/8", "fc00::/7"]}]},
        )

        # Empty result after filtering
        empty_res = sb.emit(
            "regex_only",
            "non_ip",
            [RuleEntry(RuleType.URL_REGEX, r"^https?://ad\.example\.com/")],
            "src",
        )
        self.assertEqual(empty_res.emitted_count, 0)
        self.assertEqual(empty_res.filtered_counts, {"URL-REGEX": 1})
        self.assertEqual(json.loads(empty_res.content), {"version": 2, "rules": []})


class TestBuildAndFaultTolerance(unittest.TestCase):
    def test_fetcher_primary_mirror_fallback_and_total_failure(self) -> None:
        calls: list[str] = []

        def fake_opener(request, timeout=20.0):
            calls.append(request.full_url)
            if request.full_url.startswith("https://primary.test"):
                raise urllib.error.URLError("primary down")
            return _FakeResponse("DOMAIN,ok.example.com\n")

        fetcher = Fetcher(
            primary_base="https://primary.test",
            mirror_base="https://mirror.test",
            retries=1,
            backoff=0.0,
            opener=fake_opener,
        )
        ok_res = fetcher.fetch_file("List/non_ip/ok.conf")
        self.assertTrue(ok_res.ok)
        self.assertEqual(ok_res.source_url, "https://mirror.test/List/non_ip/ok.conf")
        self.assertEqual(len(calls), 2)

        def fail_all_opener(request, timeout=20.0):
            raise urllib.error.URLError("all down")

        bad_fetcher = Fetcher(
            primary_base="https://primary.test",
            mirror_base="https://mirror.test",
            retries=1,
            backoff=0.0,
            opener=fail_all_opener,
        )
        fail_res = bad_fetcher.fetch_file("List/non_ip/fail.conf")
        self.assertFalse(fail_res.ok)
        self.assertIsNone(fail_res.content)

    def test_fetcher_fails_fast_on_404_and_rejects_html_200(self) -> None:
        calls: list[str] = []

        def opener_404_and_html(request, timeout=20.0):
            calls.append(request.full_url)
            if request.full_url.startswith("https://primary.test/List/non_ip/404.conf"):
                raise urllib.error.HTTPError(
                    request.full_url, 404, "Not Found", {}, None
                )
            if request.full_url.startswith("https://primary.test/List/non_ip/html.conf"):
                return _FakeResponse("<!DOCTYPE html><html><body>Challenge</body></html>", "text/html")
            return _FakeResponse("DOMAIN,mirror.example.com\n")

        fetcher = Fetcher(
            primary_base="https://primary.test",
            mirror_base="https://mirror.test",
            retries=3,
            backoff=0.0,
            opener=opener_404_and_html,
        )
        res_404 = fetcher.fetch_file("List/non_ip/404.conf")
        self.assertTrue(res_404.ok)
        self.assertEqual(calls, [
            "https://primary.test/List/non_ip/404.conf",
            "https://mirror.test/List/non_ip/404.conf",
        ])

        calls.clear()
        res_html = fetcher.fetch_file("List/non_ip/html.conf")
        self.assertTrue(res_html.ok)
        self.assertEqual(res_html.source_url, "https://mirror.test/List/non_ip/html.conf")
        self.assertEqual(calls, [
            "https://primary.test/List/non_ip/html.conf",
            "https://mirror.test/List/non_ip/html.conf",
        ])

    def test_build_bundles_preserves_old_files_and_supports_dry_run(self) -> None:
        html = """
        <a href="List/domainset/cdn.conf">cdn</a>
        <a href="List/non_ip/cdn.conf">cdn</a>
        <a href="List/non_ip/reject-url-regex.conf">regex</a>
        <a href="List/non_ip/broken.conf">broken</a>
        <a href="List/domainset/reject_sukka.conf">dep</a>
        """
        files = {
            "List/domainset/cdn.conf": FetchResult(
                "List/domainset/cdn.conf",
                ".cdn.example.com\nexact.example.com\n",
            ),
            "List/non_ip/cdn.conf": FetchResult(
                "List/non_ip/cdn.conf",
                "DOMAIN-SUFFIX,cdn.example.com\nDOMAIN-KEYWORD,fastly\n",
            ),
            "List/non_ip/reject-url-regex.conf": FetchResult(
                "List/non_ip/reject-url-regex.conf",
                "URL-REGEX,^https?://ads\\.example\\.com/\n",
            ),
            "List/non_ip/broken.conf": FetchResult(
                "List/non_ip/broken.conf",
                None,
                error="both failed",
            ),
            "List/domainset/reject_sukka.conf": FetchResult(
                "List/domainset/reject_sukka.conf",
                "# Sukka's Ruleset - Deprecated\n",
            ),
        }

        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / "dist"
            # Dry-run writes nothing
            dry_fetcher = _StubFetcher("html", html, files)
            dry_stats = build(output_dir=dist, dry_run=True, fetcher=dry_fetcher)
            self.assertFalse(dist.exists())
            self.assertEqual(dry_stats.bundled, 1)

            # Seed an existing file for broken.conf to verify preservation on fetch failure
            preserved = dist / "loon" / "non_ip" / "broken.list"
            preserved.parent.mkdir(parents=True, exist_ok=True)
            preserved.write_text("# old preserved rules\nDOMAIN,keep.me\n", encoding="utf-8")

            stats = build(output_dir=dist, dry_run=False, fetcher=_StubFetcher("html", html, files))
            self.assertEqual(stats.fetch_failed, 1)
            self.assertEqual(stats.skipped_deprecated, 1)
            self.assertEqual(stats.bundled, 1)

            # Existing file preserved when upstream fetch fails
            self.assertEqual(
                preserved.read_text(encoding="utf-8"),
                "# old preserved rules\nDOMAIN,keep.me\n",
            )

            # URL-REGEX-only file emitted for Surge, skipped for Loon, QX, Clash, and sing-box
            self.assertTrue((dist / "surge" / "non_ip" / "reject-url-regex.list").exists())
            self.assertFalse((dist / "loon" / "non_ip" / "reject-url-regex.list").exists())
            self.assertFalse((dist / "qx" / "non_ip" / "reject-url-regex.list").exists())
            self.assertFalse((dist / "clash" / "non_ip" / "reject-url-regex.list").exists())
            self.assertFalse((dist / "sing-box" / "non_ip" / "reject-url-regex.json").exists())

            clash_ds = (dist / "clash" / "domainset" / "cdn.list").read_text(encoding="utf-8")
            self.assertEqual(
                clash_ds.splitlines()[-2:],
                ["+.cdn.example.com", "exact.example.com"],
            )
            self.assertFalse((dist / "clash" / "bundle").exists())

            sb_ds = json.loads(
                (dist / "sing-box" / "domainset" / "cdn.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                sb_ds,
                {
                    "version": 2,
                    "rules": [
                        {
                            "domain": ["exact.example.com"],
                            "domain_suffix": ["cdn.example.com"],
                        }
                    ],
                },
            )
            self.assertEqual(
                list(sb_ds["rules"][0].keys()), ["domain", "domain_suffix"]
            )
            sb_bundle = json.loads(
                (dist / "sing-box" / "bundle" / "cdn.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                sb_bundle,
                {
                    "version": 2,
                    "rules": [
                        {
                            "domain": ["exact.example.com"],
                            "domain_suffix": ["cdn.example.com"],
                            "domain_keyword": ["fastly"],
                        }
                    ],
                },
            )
            self.assertEqual(
                list(sb_bundle["rules"][0].keys()),
                ["domain", "domain_suffix", "domain_keyword"],
            )

            # Bundle created for Loon & QX with deduplicated merged rules
            loon_bundle = (dist / "loon" / "bundle" / "cdn.list").read_text(encoding="utf-8")
            self.assertIn("# Rules: 3", loon_bundle)
            self.assertEqual(
                loon_bundle.splitlines()[-3:],
                [
                    "DOMAIN-SUFFIX,cdn.example.com",
                    "DOMAIN,exact.example.com",
                    "DOMAIN-KEYWORD,fastly",
                ],
            )
            qx_bundle = (dist / "qx" / "bundle" / "cdn.list").read_text(encoding="utf-8")
            self.assertEqual(
                qx_bundle.splitlines()[-3:],
                [
                    "host-suffix,cdn.example.com,PROXY",
                    "host,exact.example.com,PROXY",
                    "host-keyword,fastly,PROXY",
                ],
            )
            self.assertFalse((dist / "surge" / "bundle").exists())

            # When one side of a bundle becomes deprecated, stale bundle is removed
            files["List/non_ip/cdn.conf"] = FetchResult(
                "List/non_ip/cdn.conf", "# Sukka's Ruleset - Deprecated\n"
            )
            build(output_dir=dist, dry_run=False, fetcher=_StubFetcher("html", html, files))
            self.assertFalse((dist / "loon" / "bundle" / "cdn.list").exists())
            self.assertFalse((dist / "qx" / "bundle" / "cdn.list").exists())
            self.assertFalse((dist / "sing-box" / "bundle" / "cdn.json").exists())

    def test_build_aborts_on_total_fetch_failure_preserving_dist(self) -> None:
        html = '<a href="List/non_ip/cdn.conf">cdn</a>'
        files = {
            "List/non_ip/cdn.conf": FetchResult("List/non_ip/cdn.conf", None, error="down")
        }
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / "dist"
            existing = dist / "surge" / "non_ip" / "cdn.list"
            existing.parent.mkdir(parents=True, exist_ok=True)
            existing.write_text("DOMAIN,keep.example.com\n", encoding="utf-8")

            with self.assertRaises(RuntimeError):
                build(output_dir=dist, dry_run=False, fetcher=_StubFetcher("html", html, files))
            self.assertEqual(
                existing.read_text(encoding="utf-8"),
                "DOMAIN,keep.example.com\n",
            )

    def test_build_handles_surge_only_ruleset_and_cleans_stale_bundle(self) -> None:
        html = """
        <a href="List/domainset/cloudmounter.conf">cm_ds</a>
        <a href="List/non_ip/cloudmounter.conf">cm_ni</a>
        """
        files = {
            "List/domainset/cloudmounter.conf": FetchResult(
                "List/domainset/cloudmounter.conf",
                ".example.com\n",
            ),
            "List/non_ip/cloudmounter.conf": FetchResult(
                "List/non_ip/cloudmounter.conf",
                (
                    "DOMAIN,7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe\n"
                    "AND,((DOMAIN-SUFFIX,sharepoint.com),(PROCESS-NAME,*CloudMounter))\n"
                ),
            ),
        }
        with tempfile.TemporaryDirectory() as tmp:
            dist = Path(tmp) / "dist"
            stale_loon_bundle = dist / "loon" / "bundle" / "cloudmounter.list"
            stale_qx_bundle = dist / "qx" / "bundle" / "cloudmounter.list"
            stale_sb_bundle = dist / "sing-box" / "bundle" / "cloudmounter.json"
            stale_loon_bundle.parent.mkdir(parents=True, exist_ok=True)
            stale_qx_bundle.parent.mkdir(parents=True, exist_ok=True)
            stale_sb_bundle.parent.mkdir(parents=True, exist_ok=True)
            stale_loon_bundle.write_text("# stale\n", encoding="utf-8")
            stale_qx_bundle.write_text("# stale\n", encoding="utf-8")
            stale_sb_bundle.write_text('{"version": 2, "rules": []}\n', encoding="utf-8")

            stats = build(output_dir=dist, dry_run=False, fetcher=_StubFetcher("html", html, files))
            self.assertEqual(stats.skipped_empty, 0)
            self.assertEqual(stats.bundled, 0)

            surge_cm = dist / "surge" / "non_ip" / "cloudmounter.list"
            self.assertTrue(surge_cm.exists())
            surge_text = surge_cm.read_text(encoding="utf-8")
            self.assertIn("# Rules: 1", surge_text)
            self.assertIn("# Filtered: 0", surge_text)
            self.assertIn(
                "AND,((DOMAIN-SUFFIX,sharepoint.com),(PROCESS-NAME,*CloudMounter))",
                surge_text.splitlines(),
            )

            self.assertFalse((dist / "loon" / "non_ip" / "cloudmounter.list").exists())
            self.assertFalse((dist / "qx" / "non_ip" / "cloudmounter.list").exists())
            self.assertFalse((dist / "clash" / "non_ip" / "cloudmounter.list").exists())
            self.assertFalse((dist / "sing-box" / "non_ip" / "cloudmounter.json").exists())
            self.assertFalse(stale_loon_bundle.exists())
            self.assertFalse(stale_qx_bundle.exists())
            self.assertFalse(stale_sb_bundle.exists())


if __name__ == "__main__":
    unittest.main()
