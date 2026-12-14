# -*- coding: utf-8 -*-
"""tools/rule_lint.py 回归: 静态语法、死规则、重复、diff 与 fuzz 容错。"""
import contextlib
import io
import os
import random
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir)))

import merge_filters as mf  # noqa: E402
from tools import rule_lint as rl  # noqa: E402


def _tmpfile(lines):
    fd, path = tempfile.mkstemp(suffix=".txt", text=True)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return path


def _scan(lines):
    path = _tmpfile(lines)
    try:
        return rl.scan(path)
    finally:
        os.unlink(path)


class TestStaticSyntax(unittest.TestCase):
    def test_invalid_reasons_and_unknown_mods(self):
        rep = _scan([
            "! comment",
            "[Adblock Plus 2.0]",
            "@|example.com^",                # 单个 @, 必须是 @@
            "0.0.0.0 http://evil.com/ad",     # hosts 行不许带协议/路径
            "example.com##",                  # 空选择器
            "||good.com^$madeupmod",          # 未知修饰符
            "||dup.com^$script,script",       # 重复修饰符
            "||empty.com^$script,,image",     # 空修饰符 token
            "||ok.com^",
        ])
        self.assertEqual(rep.rules, 4)
        self.assertEqual(rep.comments, 2)
        self.assertEqual(rep.counts["invalid"], 5)
        self.assertEqual(rep.counts["unknown"], 1)
        msgs = " | ".join(i.message for i in rep.issues)
        self.assertIn("必须以 @@ 开头", msgs)
        self.assertIn("hosts 行", msgs)
        self.assertIn("缺少选择器", msgs)
        self.assertIn("未知修饰符 $madeupmod", msgs)
        self.assertIn("修饰符重复", msgs)
        self.assertIn("空 token", msgs)

    def test_hosts_rule_accepted(self):
        rep = _scan(["0.0.0.0 ads.example.com", "::1 tracker.example.com"])
        self.assertEqual(rep.counts["invalid"], 0)
        self.assertEqual(rep.rules, 2)

    def test_official_modifiers_not_flagged(self):
        rep = _scan([
            "||a.com^$addheader=response:set-cookie:x=1",
            "$cookie=/^_ga/",
            "||b.com^$removeparam=Referer",
        ])
        self.assertEqual(rep.counts["unknown"], 0)
        self.assertEqual(rep.counts["dead"], 0)

    def test_single_at_rule_dropped_by_parser(self):
        """上游把 @@ 漏写成 @ 时, 该行作为子串规则永远不会命中 → 直接丢弃。"""
        self.assertTrue(mf.parse_line("@||x.com^$script").dropped)
        self.assertEqual(mf.parse_line("@||x.com^$script").kind, mf.K_INVALID)


class TestSemanticCompleteness(unittest.TestCase):
    def test_dead_rules_and_redundant_wildcard(self):
        rep = _scan(["||", "***", "//", "||a.com/**/x"])
        self.assertEqual(rep.counts["dead"], 3)
        self.assertEqual(rep.counts["wildcard"], 1)

    def test_empty_pattern_with_modifier_is_valid(self):
        """无模式但有修饰符是合法的全局规则, 不能误判为死规则。"""
        rep = _scan(["$cookie=/^_sharedid/", "$removeparam=utm_source"])
        self.assertEqual(rep.counts["dead"], 0)

    def test_duplicates_exact_and_modifier_order(self):
        rep = _scan([
            "||a.com^$script,image",
            "||a.com^$image,script",
            "||a.com^$script,image",
            "||b.com^$removeparam=Referer",
            "||b.com^$removeparam=referer",
        ])
        # 1 条完全相同 + 1 条仅修饰符顺序不同; removeparam 取值大小写不同不算重复
        self.assertEqual(rep.counts["duplicate"], 2)

    def test_cosmetic_rules_not_semantically_collapsed(self):
        rep = _scan(["###AD_160", "###AD_300", "example.com##.ad"])
        self.assertEqual(rep.counts["duplicate"], 0)

    def test_diff_detects_exception_regression(self):
        old = _scan(["||ads.example.com^", "||ok.example.com^"])
        new = _scan(["||ads.example.com^", "||ok.example.com^",
                     "@@||ads.example.com^$document"])
        diff = rl._diff(new, old)
        self.assertEqual(diff["added"], 1)
        self.assertEqual(diff["removed"], 0)
        self.assertEqual(diff["regressions"], ["@@||ads.example.com^$document"])

    def test_diff_detects_subdomain_exception_regression(self):
        """新增例外若落在既有拦截的子域上, 同样构成语义回退。"""
        old = _scan(["||ads.example.com^"])
        new = _scan(["||ads.example.com^",
                     "@@||sub.ads.example.com^$document"])
        diff = rl._diff(new, old)
        self.assertEqual(diff["regressions"],
                         ["@@||sub.ads.example.com^$document"])

    def test_diff_ignores_narrow_network_block(self):
        """旧版只有窄规则 (||d^$script) 时, 新增 $document 例外不是语义回退。"""
        old = _scan(["||ads.example.com^$script"])
        new = _scan(["||ads.example.com^$script",
                     "@@||ads.example.com^$document"])
        diff = rl._diff(new, old)
        self.assertEqual(diff["regressions"], [])

    def test_diff_ignores_narrowing_party_exception(self):
        """$~third-party / $~3p 例外只放行 first-party, 不构成整域拦截回退。"""
        for mods in ("~third-party", "~3p"):
            old = _scan(["||advertising.yahoo.com^"])
            new = _scan(["||advertising.yahoo.com^",
                         "@@||advertising.yahoo.com^$%s" % mods])
            diff = rl._diff(new, old)
            self.assertEqual(diff["regressions"], [],
                             "例外 $%s 不应被误判为整域拦截回退" % mods)

    def test_diff_ignores_narrowing_domain_exception(self):
        """$domain= 白名单例外交给特定上下文, 不构成整域拦截回退。"""
        old = _scan(["||ads.example.com^"])
        new = _scan(["||ads.example.com^",
                     "@@||ads.example.com^$domain=good.example.com"])
        diff = rl._diff(new, old)
        self.assertEqual(diff["regressions"], [])

    def test_diff_still_flags_plain_exception(self):
        """无收窄修饰符的整域例外仍是回归 (与旧行为一致)。"""
        old = _scan(["||ads.example.com^"])
        new = _scan(["||ads.example.com^", "@@||ads.example.com^"])
        diff = rl._diff(new, old)
        self.assertEqual(diff["regressions"],
                         ["@@||ads.example.com^"])

    def test_diff_still_flags_document_exception(self):
        """$document 例外放行整站文档, 仍视为对整域拦截的覆盖。"""
        old = _scan(["||ads.example.com^"])
        new = _scan(["||ads.example.com^",
                     "@@||ads.example.com^$document"])
        diff = rl._diff(new, old)
        self.assertEqual(diff["regressions"],
                         ["@@||ads.example.com^$document"])

    def test_diff_positive_third_party_not_narrowing(self):
        """正向 $third-party (只拦第三方) 例外不是收窄, 仍需报警。"""
        old = _scan(["||ads.example.com^"])
        new = _scan(["||ads.example.com^",
                     "@@||ads.example.com^$third-party"])
        diff = rl._diff(new, old)
        self.assertEqual(diff["regressions"],
                         ["@@||ads.example.com^$third-party"])


class TestParserFuzz(unittest.TestCase):
    """语法变异输入只能被判定为无效, 不能让容错解析器抛异常。"""

    def test_mutations_never_raise(self):
        bases = [
            "||ads.example.com^$script,image,domain=a.com|~b.com",
            "example.com##.ad > div:not(.x)",
            "@@||good.example.com^$document",
            "||a.com^$redirect=nooptext",
            "0.0.0.0 ads.example.com # hosts",
            "a.com##+js(set, foo, bar)",
            "/banner\\d+\\/ad/$script",
            "||x.com^$removeparam=/^utm_/",
        ]
        alphabet = "|@#$^*/\\,()[]\"'~ abc123.-_+"
        rng = random.Random(20261210)
        for base in bases:
            for _ in range(150):
                chars = list(base)
                for _ in range(rng.randint(1, 6)):
                    op = rng.choice(("insert", "delete", "replace"))
                    pos = rng.randrange(len(chars) + 1)
                    if op == "insert":
                        chars.insert(pos, rng.choice(alphabet))
                    elif op == "delete" and chars:
                        del chars[min(pos, len(chars) - 1)]
                    elif chars:
                        chars[min(pos, len(chars) - 1)] = rng.choice(alphabet)
                rule = mf.parse_line("".join(chars))
                self.assertIsInstance(rule, mf.Rule)

    def test_cli_exit_code(self):
        bad = _tmpfile(["@|example.com^"])
        good = _tmpfile(["||ok.example.com^", "ok.example.com##.ad"])
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(rl.main([bad]), 1)
                self.assertEqual(rl.main([good]), 0)
        finally:
            os.unlink(bad)
            os.unlink(good)


if __name__ == "__main__":
    unittest.main()
