# -*- coding: utf-8 -*-
"""tools/abb_probe.py 的守护测试: 探针本身的判定逻辑必须正确。

为什么需要: 这个探针是 CI 的阻断门禁 (门禁 3.5)。如果探针有 bug (例如把
例外解析成整域例外, 或把路径前缀当全等匹配), 门禁就会变成"永远通过"或
"永远失败", 两种都是坏结果。所以这里用最小规则集直接测探针的判定。
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir)))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, "tools")))

import abb_probe as A  # noqa: E402


def write_rules(lines):
    fd, path = tempfile.mkstemp(suffix=".txt", text=True)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return path


class TestAbbProbeDecide(unittest.TestCase):
    def test_whole_domain_block_covers_subdomains(self):
        rs = A.RuleSet.load(write_rules(["||advibe.click^"]))
        blocked, _, _ = A.decide(rs, "advibe.click", "/ads/x.js")
        self.assertTrue(blocked)
        blocked, _, _ = A.decide(rs, "ads.advibe.click", "/probe.js")
        self.assertTrue(blocked)

    def test_path_exception_only_releases_that_path(self):
        """`@@||host/path/` 只放行匹配路径, 整域拦截对其余路径仍然生效。"""
        rs = A.RuleSet.load(write_rules([
            "||advibe.click^",
            "@@||advibe.click/decoy/",
        ]))
        blocked, _, exc = A.decide(rs, "advibe.click", "/decoy/gpt.js")
        self.assertFalse(blocked, "decoy 路径应被放行")
        self.assertIsNotNone(exc)
        blocked, _, _ = A.decide(rs, "advibe.click", "/ads/banner.js")
        self.assertTrue(blocked, "非 decoy 路径应仍被拦截")
        blocked, _, _ = A.decide(rs, "ads.advibe.click", "/probe.js")
        self.assertTrue(blocked, "子域也应仍被拦截")

    def test_bare_domain_exception_releases_everything(self):
        """`@@||host^` (无修饰符) 会架空整域拦截 —— 危险形态, 必须被识别。"""
        rs = A.RuleSet.load(write_rules([
            "||advibe.click^",
            "@@||advibe.click^",
        ]))
        blocked, _, _ = A.decide(rs, "advibe.click", "/ads/banner.js")
        self.assertFalse(blocked)
        self.assertEqual(len(rs.bare_exceptions), 1)

    def test_exception_with_modifier_is_not_bare(self):
        """带修饰符的整域例外 ($stealth=referrer 等) 不算裸例外。"""
        rs = A.RuleSet.load(write_rules([
            "||cdn.eporner.com^",
            "@@||cdn.eporner.com^$stealth=referrer",
        ]))
        self.assertEqual(rs.bare_exceptions, [])

    def test_non_blocking_modifier_rule_is_not_a_block(self):
        """$removeparam / $cookie 等不改变"是否拦截", 不能算作拦截规则。"""
        rs = A.RuleSet.load(write_rules([
            "||tracker.example^$removeparam=utm_source",
            "||ads.example^$script",
        ]))
        blocked, _, _ = A.decide(rs, "tracker.example", "/x")
        self.assertFalse(blocked, "$removeparam 规则不产生 block 动作")
        blocked, _, _ = A.decide(rs, "ads.example", "/x.js")
        self.assertTrue(blocked, "$script 仍是拦截规则")

    def test_no_matching_rule_is_allowed(self):
        rs = A.RuleSet.load(write_rules(["||other.example^"]))
        blocked, _, _ = A.decide(rs, "advibe.click", "/ads/x.js")
        self.assertFalse(blocked)

    def test_subdomain_rule_does_not_match_parent(self):
        rs = A.RuleSet.load(write_rules(["||ads.advibe.click^"]))
        blocked, _, _ = A.decide(rs, "advibe.click", "/x")
        self.assertFalse(blocked, "子域规则不应覆盖父域")
        blocked, _, _ = A.decide(rs, "ads.advibe.click", "/x")
        self.assertTrue(blocked)


class TestAbbProbeCli(unittest.TestCase):
    def test_cli_passes_on_good_rules_and_fails_on_bad(self):
        good = write_rules([
            "||advibe.click^",
            "@@||advibe.click/decoy/",
        ])
        self.assertEqual(A.main([good]), 0)

        bad = write_rules(["||advibe.click^"])
        self.assertEqual(A.main([bad]), 1)


if __name__ == "__main__":
    unittest.main()
