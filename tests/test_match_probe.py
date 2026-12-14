# -*- coding: utf-8 -*-
"""match_probe 的匹配语义测试。

黄金用例来自 ABP 官方 help 的 `/banner/*/img^` 示例 (abp2.html:1055-1080),
原文给出的 block / not-block 列表逐条落成断言; `^` 的字符集来自 AdGuard
Knowledge Base (ag.html:220): "any character, but a letter, a digit, or one
of the following: _ - . %"。
"""
from __future__ import annotations

import os
import tempfile
import unittest

from tools.match_probe import RuleSet


def _ruleset(*lines) -> RuleSet:
    d = tempfile.mkdtemp()
    p = os.path.join(d, "rules.txt")
    with open(p, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return RuleSet().load(p)


class OfficialSeparatorExampleTest(unittest.TestCase):
    """ABP 官方 `/banner/*/img^` 示例。"""

    def setUp(self):
        self.rs = _ruleset("/banner/*/img^")

    def test_official_block_cases(self):
        for url in ("http://example.com/banner/foo/img",
                    "http://example.com/banner/foo/bar/img?param",
                    "http://example.com/banner//img/foo"):
            with self.subTest(url=url):
                self.assertEqual(self.rs.verdict(url, "image"), "block")

    def test_official_not_block_cases(self):
        for url in ("http://example.com/banner/img",
                    "http://example.com/banner/foo/imgraph",
                    "http://example.com/banner/foo/img.gif"):
            with self.subTest(url=url):
                self.assertEqual(self.rs.verdict(url, "image"), "allow")


class DomainAnchorTest(unittest.TestCase):
    def setUp(self):
        self.rs = _ruleset("||example.com^")

    def test_hits_bare_and_subdomains(self):
        for url in ("https://example.com/", "https://example.com",
                    "https://sub.example.com/x", "http://a.b.example.com/y"):
            with self.subTest(url=url):
                self.assertEqual(self.rs.verdict(url, "document"), "block")

    def test_does_not_hit_suffix_tricks(self):
        """`example.com` 后面紧跟 `.` 不是分隔符, 所以这些都不该命中。"""
        for url in ("https://example.com.evil.com/",
                    "https://notexample.com/",
                    "https://example.company/"):
            with self.subTest(url=url):
                if url.startswith("https://example.com.evil.com"):
                    # 该域名本身可能被其它规则覆盖; 单规则集下必须漏
                    self.assertEqual(self.rs.verdict(url, "document"), "allow")
                else:
                    self.assertEqual(self.rs.verdict(url, "document"), "allow")


class UrlPatternTest(unittest.TestCase):
    def test_substring_rule(self):
        rs = _ruleset("/ads.js")
        self.assertEqual(rs.verdict("https://any.com/x/ads.js", "script"), "block")
        self.assertEqual(rs.verdict("https://any.com/x/ads2.js", "script"), "allow")

    def test_absolute_anchor(self):
        rs = _ruleset("|https://exact.com/path|")
        self.assertEqual(rs.verdict("https://exact.com/path", "document"), "block")
        self.assertEqual(rs.verdict("https://exact.com/path/x", "document"), "allow")
        self.assertEqual(rs.verdict("https://other.com/https://exact.com/path",
                                    "document"), "allow")

    def test_path_after_domain_anchor(self):
        rs = _ruleset("||ads.com/banner/*")
        self.assertEqual(rs.verdict("https://ads.com/banner/x.png", "image"), "block")
        self.assertEqual(rs.verdict("https://cdn.ads.com/banner/x.png", "image"),
                         "block")
        self.assertEqual(rs.verdict("https://ads.com/other/x.png", "image"), "allow")

    def test_separator_then_path(self):
        """`^` 本身吃掉分隔符, 后面不能再指望同一条规则里出现第二个斜杠。

        `||ads.com^/banner/*` 要求 URL 是 `ads.com//banner/...`, 属上游写错;
        真正可用的是 `||ads.com^` + 独立的路径规则。
        """
        rs = _ruleset("||ads.com^", "/banner/")
        self.assertEqual(rs.verdict("https://ads.com/banner/x.png", "image"), "block")

    def test_type_modifier_limits_scope(self):
        rs = _ruleset("||ads.com^$script")
        self.assertEqual(rs.verdict("https://ads.com/a.js", "script"), "block")
        self.assertEqual(rs.verdict("https://ads.com/a.png", "image"), "allow")

    def test_negated_type_modifier(self):
        rs = _ruleset("||ads.com^$~image")
        self.assertEqual(rs.verdict("https://ads.com/a.js", "script"), "block")
        self.assertEqual(rs.verdict("https://ads.com/a.png", "image"), "allow")

    def test_unknown_modifier_rule_is_ignored(self):
        """含 `=值` 等无法离线求值的规则必须跳过, 不能当成拦截。"""
        rs = _ruleset("||ads.com^$redirect=noop.js")
        self.assertEqual(rs.verdict("https://ads.com/a.js", "script"), "allow")


class ExceptionTest(unittest.TestCase):
    def test_exception_beats_block(self):
        rs = _ruleset("||ads.com^", "@@||ok.ads.com^$document")
        self.assertEqual(rs.verdict("https://ads.com/a.js", "script"), "block")
        self.assertEqual(rs.verdict("https://ok.ads.com/", "document"), "allow")
        # 例外只作用于 ok 子域
        self.assertEqual(rs.verdict("https://x.ok.ads.com/a.js", "script"), "block")

    def test_exception_scoped_by_type(self):
        rs = _ruleset("||ads.com^", "@@||ads.com^$document")
        self.assertEqual(rs.verdict("https://ads.com/", "document"), "allow")
        self.assertEqual(rs.verdict("https://ads.com/a.js", "script"), "block")

    def test_important_block_beats_plain_exception(self):
        rs = _ruleset("||ads.com^$important", "@@||ads.com^")
        self.assertEqual(rs.verdict("https://ads.com/", "document"), "block")

    def test_important_exception_beats_important_block(self):
        rs = _ruleset("||ads.com^$important", "@@||ads.com^$important")
        self.assertEqual(rs.verdict("https://ads.com/", "document"), "allow")


class CosmeticTest(unittest.TestCase):
    def test_host_scoped_selector(self):
        rs = _ruleset("example.com##.ad-banner", "other.com##.ad-banner")
        self.assertEqual(rs.cosmetic_verdict("https://example.com/", ".ad-banner"),
                         "block")
        # 子域继承
        self.assertEqual(rs.cosmetic_verdict("https://sub.example.com/",
                                             ".ad-banner"), "block")
        # 别的 host 不得串味
        self.assertEqual(rs.cosmetic_verdict("https://third.com/", ".ad-banner"),
                         "allow")

    def test_generic_selector(self):
        rs = _ruleset("##.generic-ad")
        self.assertEqual(rs.cosmetic_verdict("https://any.com/", ".generic-ad"),
                         "block")

    def test_cosmetic_exception(self):
        rs = _ruleset("example.com##.ad", "example.com#@#.ad")
        self.assertEqual(rs.cosmetic_verdict("https://example.com/", ".ad"),
                         "allow")

    def test_multi_domain_rule_skipped(self):
        rs = _ruleset("a.com,b.com##.ad")
        self.assertEqual(rs.cosmetic_verdict("https://a.com/", ".ad"), "allow")


class ScriptletTest(unittest.TestCase):
    def test_ubo_form(self):
        rs = _ruleset("example.com##+js(set-constant, ads, false)")
        self.assertEqual(rs.scriptlet_verdict("https://example.com/", "set-constant"),
                         "block")
        self.assertEqual(rs.scriptlet_verdict("https://example.com/", "abort-on-property-read"),
                         "allow")

    def test_adguard_form(self):
        rs = _ruleset("example.com#%#//scriptlet('set-constant', 'ads', 'false')")
        self.assertEqual(rs.scriptlet_verdict("https://example.com/", "set-constant"),
                         "block")

    def test_scriptlet_exception(self):
        rs = _ruleset("example.com##+js(set-constant, a, 1)",
                      "example.com#@#+js(set-constant, a, 1)")
        self.assertEqual(rs.scriptlet_verdict("https://example.com/", "set-constant"),
                         "allow")


class DatasetFormatTest(unittest.TestCase):
    def test_cosmetic_sample_format(self):
        from tools.match_probe import _evaluate
        rs = _ruleset("example.com##.ad")
        self.assertEqual(_evaluate(rs, "https://example.com/ :: .ad", "cosmetic"),
                         "block")
        self.assertEqual(_evaluate(rs, "https://example.com/ :: .other", "cosmetic"),
                         "allow")


if __name__ == "__main__":
    unittest.main()
