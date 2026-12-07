# -*- coding: utf-8 -*-
"""代码审查问题的回归用例 (合并/配置/benchmark/live/triage)。"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir)))

import benchmark  # noqa: E402
import merge_filters as mf  # noqa: E402
from tools import live_benchmark as lb  # noqa: E402
from tools import triage_issue as ti  # noqa: E402


def merge(*lines):
    m = mf.Merger()
    m.add_lines(lines)
    return m.finalize()


class MergeFixesTest(unittest.TestCase):
    def test_all_mirror_respects_badfilter(self):
        """$all 镜像不能复活被 $badfilter 取消的域规则。"""
        res = merge("||a.com^$all", "||a.com^$badfilter")
        self.assertNotIn("||a.com^", res.all_blocks)
        self.assertNotIn("a.com", res.domains)

    def test_all_mirror_dedup(self):
        res = merge("||a.com^$all", "||a.com^$ALL")
        self.assertEqual(["||a.com^"], res.all_blocks)
        self.assertEqual(["a.com"], res.domains)
        self.assertEqual(["0.0.0.0 a.com"], res.hosts)

    def test_wildcard_keeps_important(self):
        res = merge("*.example.com^$important")
        self.assertIn("||example.com^$important", res.all_blocks)

    def test_badfilter_distinguishes_caret(self):
        res1 = merge("||a.com^", "||a.com$badfilter")
        self.assertIn("||a.com^", res1.all_blocks)
        res2 = merge("||a.com", "||a.com^$badfilter")
        self.assertIn("||a.com", res2.all_blocks)
        res3 = merge("||a.com", "||a.com$badfilter")
        self.assertEqual([], res3.all_blocks)

    def test_local_bare_exception_is_honored(self):
        m = mf.Merger()
        m.add_lines(["||ads.com^"], source="upstream")
        m.add_lines(["@@||ads.com^"], source="local-additions")
        res = m.finalize()
        self.assertNotIn("ads.com", res.domains)
        self.assertIn("@@||ads.com^", res.all_exceptions)
        self.assertIn("@@||ads.com^$important", res.whitelist)

    def test_prose_line_is_not_a_domain(self):
        self.assertTrue(mf.parse_line("For support visit example.com.").dropped)

    def test_empty_cosmetic_selector_dropped(self):
        self.assertTrue(mf.parse_line("##").dropped)
        self.assertTrue(mf.parse_line("example.com##").dropped)

    def test_header_title_cannot_inject_rule(self):
        lines = mf._header_lines("x\n0.0.0.0 evil.example.com", "now", 1, "hosts")
        self.assertFalse(any(line.strip().startswith("0.0.0.0 evil") for line in lines))

    def test_ip_mask_not_in_dns_output(self):
        res = merge("||9.9.9.9^$important")
        self.assertNotIn("||9.9.9.9^$important", res.adguard_dns)

    def test_global_exception_dropped(self):
        res = merge("||ads.com^", "@@*$document")
        self.assertNotIn("@@*$document", res.all_exceptions)
        self.assertEqual(res.stats["dropped_global_exceptions"], 1)

    def test_global_exception_with_host_wildcard_dropped(self):
        """`@@||*^$document` 等价于全局放行, 同样不能进入订阅。"""
        res = merge("||ads.com^", "@@||*^$document", "@@||*$document")
        self.assertNotIn("@@||*^", res.all_exceptions)
        self.assertNotIn("@@||*", res.all_exceptions)
        self.assertEqual(res.stats["dropped_global_exceptions"], 2)

    def test_global_exception_modifier_variants_dropped(self):
        """`$document,important` / `$all,important` / `~third-party` 仍是全局放行。"""
        res = merge("||ads.com^",
                    "@@*$document,important",
                    "@@||*^$all,important",
                    "@@*$document,~third-party",
                    "@@*$document,domain=keep.test")
        for raw in ("@@*$document,important",
                    "@@||*^$all,important",
                    "@@*$document,~third-party"):
            self.assertNotIn(raw, res.all_exceptions)
        self.assertIn("@@*$document,domain=keep.test", res.all_exceptions)
        self.assertEqual(3, res.stats["dropped_global_exceptions"])

    def test_no_caret_all_mirror_is_canonical_in_dns(self):
        """`||d$all` 的 DNS 镜像必须是 ||d^, 不能输出无 ^ 的 ||d。"""
        res = merge("||a.com$all")
        self.assertIn("||a.com$all", res.all_network)
        self.assertEqual(["||a.com^"], res.all_blocks)
        self.assertEqual(["||a.com^"], res.adguard_blocks)

    def test_global_important_and_type_exceptions_dropped(self):
        """无域名限定的 `$important` / `$~third-party` 例外也不能全局放行。"""
        res = merge("||ads.com^", "@@*$important", "@@||*^$important",
                    "@@*$~third-party")
        self.assertEqual([], res.all_exceptions)
        self.assertEqual(3, res.stats["dropped_global_exceptions"])
        self.assertIn("ads.com", res.domains)

    def test_local_global_exception_is_kept(self):
        m = mf.Merger()
        m.add_lines(["||ads.com^"], source="upstream")
        m.add_lines(["@@*$important"], source="local-additions")
        res = m.finalize()
        self.assertIn("@@*$important", res.all_exceptions)

    def test_all_important_domain_enters_dns_output(self):
        """`$all,important` 是整域重要拦截, 不能只停留在浏览器产物。"""
        res = merge("||ads.com^$all,important")
        self.assertIn("ads.com", res.domains)
        self.assertIn("||ads.com^$important", res.adguard_blocks)
        upgraded = merge("||ads.com^", "||ads.com^$all,important")
        self.assertEqual(["||ads.com^$important"], upgraded.adguard_blocks)

    def test_domain_tld_cannot_end_with_hyphen(self):
        self.assertFalse(mf._is_domain("example.c-"))
        self.assertFalse(mf._is_domain("example.xn--"))
        self.assertTrue(mf._is_domain("example.co"))
        too_long = ".".join(["a" * 63] * 4) + ".com"
        self.assertFalse(mf._is_domain(too_long))

    def test_domain_modifier_value_case_and_order_insensitive(self):
        """`$domain=` 的域名大小写/顺序无语义, badfilter 应能命中。"""
        res = merge("||a.com^$domain=Example.com|b.com",
                    "||a.com^$domain=b.com|example.com,badfilter")
        self.assertEqual([], res.all_network)

    def test_scoped_badfilter_does_not_cancel_bare_domain(self):
        """`||d^$script,badfilter` 只能取消窄规则, 不能连 `||d^` 一起取消。"""
        res = merge("||a.com^", "||a.com^$script,badfilter")
        self.assertIn("a.com", res.domains)
        self.assertIn("||a.com^", res.all_blocks)
        res2 = merge("||a.com^", "||a.com^$domain=x.com,badfilter")
        self.assertIn("a.com", res2.domains)
        res3 = merge("||a.com^", "||a.com^$badfilter")
        self.assertNotIn("a.com", res3.domains)

    def test_badfilter_modifier_names_case_insensitive(self):
        res = merge("||a.com^$ALL", "||a.com^$all,badfilter")
        self.assertEqual([], res.all_network)
        res2 = merge("||b.com^$SCRIPT", "||b.com^$script,badfilter")
        self.assertEqual([], res2.all_network)

    def test_exact_non_important_exception_cannot_override_important_block(self):
        """普通精确例外不能压过 $important 拦截, 否则 hosts 与 AGH 会互相矛盾。"""
        res = merge("||ads.com^$important", "@@|ads.com^|")
        self.assertIn("ads.com", res.domains)
        self.assertIn("0.0.0.0 ads.com", res.hosts)
        self.assertNotIn("@@|ads.com^|", res.whitelist)

    def test_exact_important_exception_keeps_subdomain_block(self):
        """精确例外只放行该主机: 不能删掉整条域名拦截, 否则子域一并放行。"""
        res = merge("||ads.com^$important", "@@|ads.com^|$important")
        self.assertIn("ads.com", res.domains)
        self.assertIn("||ads.com^$important", res.adguard_blocks)
        self.assertIn("@@|ads.com^|$important", res.whitelist)

    def test_plain_exact_exception_keeps_subdomain_block(self):
        """普通精确例外同样只写精确白名单, DNS 拦截保留以保护子域。"""
        res = merge("||ads.com^", "@@|ads.com^|")
        self.assertIn("ads.com", res.domains)
        self.assertIn("||ads.com^", res.adguard_blocks)
        self.assertIn("@@|ads.com^|", res.whitelist)

    def test_global_exception_with_negated_domain_dropped(self):
        """`domain=~keep.com` 是"除该域外全部", 仍属全局例外。"""
        res = merge("||ads.com^", "@@*$document,domain=~keep.com")
        self.assertEqual([], res.all_exceptions)
        self.assertEqual(1, res.stats["dropped_global_exceptions"])
        kept = merge("||ads.com^", "@@*$document,domain=~a.com|keep.com")
        self.assertIn("@@*$document,domain=~a.com|keep.com", kept.all_exceptions)

    def test_uppercase_ipv6_hosts_line_keeps_domain(self):
        """hosts 行的 IPv6 前缀大小写不敏感, 不能整行丢弃域名。"""
        res = merge("FE80::1 ads.com")
        self.assertIn("ads.com", res.domains)

    def test_wildcard_all_enters_dns_output(self):
        """`*.d^$all` / `*.d^$all,important` 与 `||d^` 一样归并进 DNS。"""
        res = merge("*.a.com^$all")
        self.assertIn("a.com", res.domains)
        self.assertIn("||a.com^", res.adguard_blocks)
        imp = merge("*.a.com^$all,important")
        self.assertIn("a.com", imp.domains)
        self.assertIn("||a.com^$important", imp.adguard_blocks)

    def test_pure_all_then_important_upgrades_mirror(self):
        """同域先出现纯 `$all` 再出现 `$all,important` 时, 镜像必须升级。"""
        res = merge("||a.com^$all", "||a.com^$all,important")
        self.assertEqual(["a.com"], res.domains)
        self.assertEqual(["||a.com^$important"], res.adguard_blocks)


class BenchmarkFixesTest(unittest.TestCase):
    def _eval(self, rules, expect):
        with tempfile.TemporaryDirectory() as td:
            allp = os.path.join(td, "all.txt")
            with open(allp, "w", encoding="utf-8") as f:
                f.write(rules)
            expp = os.path.join(td, "exp.json")
            with open(expp, "w", encoding="utf-8") as f:
                json.dump(expect, f)
            return benchmark.evaluate(allp, expp)

    def test_exact_exception_unblocks_only_host(self):
        res = self._eval("||ads.test^\n@@|ads.test^|\n",
                         {"must_not_block": ["ads.test"]})
        self.assertEqual([], res["safety"]["false_positives"])

    def test_important_blocks_and_removeparam_does_not(self):
        res = self._eval("||target.test^$important\n||safe.test^$removeparam=x\n",
                         {"must_block": ["target.test"],
                          "must_not_block": ["safe.test"]})
        self.assertEqual(1, res["coverage"]["hit"])
        self.assertEqual([], res["safety"]["false_positives"])

    def test_no_caret_modifier_rule_is_counted(self):
        """`||d$important` (不带 ^) 也是整域拦截, 不能整条漏读。"""
        res = self._eval("||nocaret.test$important\n",
                         {"must_block": ["nocaret.test"]})
        self.assertEqual(1, res["coverage"]["hit"])

    def test_badfilter_with_type_not_counted_as_block(self):
        res = self._eval("||cancel.test^$script,badfilter\n",
                         {"must_block": ["cancel.test"]})
        self.assertEqual(["cancel.test"], res["coverage"]["missing"])


class LiveFixesTest(unittest.TestCase):
    def _load(self, rules):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "all.txt")
            with open(p, "w", encoding="utf-8") as f:
                f.write(rules)
            return lb.load_blocklist(p)

    def test_path_caret_and_query(self):
        pure, paths, scoped, exc, exsc = self._load(
            "||example.com/ad^$script\n||q.test/ad?x=1$script\n")
        self.assertFalse(lb.is_blocked("https://example.com/advertisement.js",
                                       pure, paths, exc, scoped, "script",
                                       "https://site.test/", exsc))
        self.assertTrue(lb.is_blocked("https://example.com/ad/x.js",
                                      pure, paths, exc, scoped, "script",
                                      "https://site.test/", exsc))
        self.assertTrue(lb.is_blocked("https://q.test/ad?x=1",
                                      pure, paths, exc, scoped, "script",
                                      "https://site.test/", exsc))

    def test_xhr_and_doc_aliases(self):
        pure, paths, scoped, exc, exsc = self._load(
            "||doc.test^$doc\n||xhr.test^$xhr\n")
        self.assertFalse(lb.is_blocked("https://doc.test/a.js", pure, paths,
                                       exc, scoped, "script",
                                       "https://site.test/", exsc))
        self.assertTrue(lb.is_blocked("https://doc.test/", pure, paths,
                                      exc, scoped, "document",
                                      "https://site.test/", exsc))
        self.assertFalse(lb.is_blocked("https://xhr.test/a.png", pure, paths,
                                       exc, scoped, "image",
                                       "https://site.test/", exsc))

    def test_multi_suffix_site(self):
        self.assertEqual("tracker.co.uk", lb._site("ads.tracker.co.uk"))
        self.assertEqual("example.com.cn", lb._site("a.example.com.cn"))

    def test_negated_cosmetic_exception(self):
        css_here = lb.build_css({".ad"}, [], {("~example.com", ".ad")},
                                "example.com")
        css_other = lb.build_css({".ad"}, [], {("~example.com", ".ad")},
                                 "other.test")
        self.assertIn(".ad", css_here)
        self.assertNotIn(".ad", css_other)


class RunFixesTest(unittest.TestCase):
    def test_empty_source_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = os.path.join(td, "config.json")
            with open(cfg, "w", encoding="utf-8") as f:
                json.dump({"sources": [{"name": "empty", "url": "https://x/e.txt"}]}, f)

            class T:
                def __call__(self, url, timeout=30):
                    return ""

            with self.assertRaises(mf.FetchError):
                mf.run(cfg, outdir=os.path.join(td, "out"), transport=T())


class ConfigTriageTest(unittest.TestCase):
    def test_config_rejects_non_http_url(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = os.path.join(td, "config.json")
            with open(cfg, "w", encoding="utf-8") as f:
                json.dump({"sources": [{"name": "x", "url": "file:///etc/passwd"}]}, f)
            with self.assertRaises(ValueError):
                mf.load_sources(cfg)

    def test_triage_does_not_fall_back_to_page_url(self):
        body = ("### 域名\n\n见页面\n\n### 页面 URL\n\n"
                "https://ads.example.com/page\n")
        self.assertEqual("", ti.extract_domain(body))


if __name__ == "__main__":
    unittest.main()
