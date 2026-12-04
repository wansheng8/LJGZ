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
        self.assertFalse(any(l.strip().startswith("0.0.0.0 evil") for l in lines))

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

    def test_exact_non_important_exception_cannot_override_important_block(self):
        """普通精确例外不能压过 $important 拦截, 否则 hosts 与 AGH 会互相矛盾。"""
        res = merge("||ads.com^$important", "@@|ads.com^|")
        self.assertIn("ads.com", res.domains)
        self.assertIn("0.0.0.0 ads.com", res.hosts)
        self.assertIn("@@|ads.com^|", res.whitelist)

    def test_exact_important_exception_overrides_important_block(self):
        res = merge("||ads.com^$important", "@@|ads.com^|$important")
        self.assertNotIn("ads.com", res.domains)
        self.assertIn("@@|ads.com^|$important", res.whitelist)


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
