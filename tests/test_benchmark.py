# -*- coding: utf-8 -*-
"""离线覆盖率跑分: 评分逻辑 + 真实样本回归。"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir)))

import benchmark  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
EXPECT = os.path.join(REPO, "benchmarks", "expectations.json")


class TestScoring(unittest.TestCase):
    def _evaluate(self, rules, expect):
        with tempfile.TemporaryDirectory() as td:
            all_path = os.path.join(td, "all.txt")
            with open(all_path, "w", encoding="utf-8") as f:
                f.write(rules)
            exp_path = os.path.join(td, "exp.json")
            with open(exp_path, "w", encoding="utf-8") as f:
                json.dump(expect, f)
            return benchmark.evaluate(all_path, exp_path)

    def test_parent_domain_blocks_subdomain(self):
        res = self._evaluate("||example.com^\n",
                             {"must_block": ["ads.example.com"], "must_not_block": []})
        self.assertEqual(1, res["coverage"]["hit"])

    def test_exception_protects_parent_and_children(self):
        res = self._evaluate("||example.com^\n@@||example.com^\n",
                             {"must_block": [], "must_not_block": ["a.example.com"]})
        self.assertEqual([], res["safety"]["false_positives"])

    def test_broad_exception_without_caret_or_with_trailing_pipe(self):
        """`@@||d$important` / `@@||d^|` 也是整域例外; 路径例外不能算整域。"""
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "rules.txt")
            with open(p, "w", encoding="utf-8") as f:
                f.write("@@||ads.test$important\n"
                        "@@||track.test^|\n"
                        "@@||path.test/x\n")
            _pure, _mod, exc, _exact = benchmark.load_rules(p)
        self.assertEqual({"ads.test", "track.test"}, exc)

    def test_important_exception_counts_as_unblock(self):
        """DNS 白名单现在的唯一形式是 `@@||d^$important` (merge 端只输出这个),
        跑分必须把它当放行, 否则白名单在跑分里等于不存在。"""
        res = self._evaluate("||example.com^$important\n@@||example.com^$important\n",
                             {"must_block": [], "must_not_block": ["a.example.com"]})
        self.assertEqual([], res["safety"]["false_positives"])

    def test_non_important_exact_exception_cannot_override_important_block(self):
        res = self._evaluate("||ads.test^$important\n@@|ads.test^|\n",
                             {"must_block": ["ads.test"]})
        self.assertEqual(1, res["coverage"]["hit"])
        res2 = self._evaluate(
            "||ads.test^$important\n@@|ads.test^|$important\n",
            {"must_block": ["ads.test"]})
        self.assertEqual(0, res2["coverage"]["hit"])

    def test_non_blocking_modifier_mixed_with_type_is_not_a_block(self):
        """`$removeparam=...,script` 仍是改写规则, 不是拦截规则。"""
        res = self._evaluate("||clean.test^$removeparam=utm,script\n",
                             {"must_block": ["clean.test"]})
        self.assertEqual(0, res["coverage"]["hit"])

    def test_scoped_exception_is_not_whole_domain(self):
        """带收窄修饰符的例外 (domain= / $script) 只放行特定场景, 不算整域放行。"""
        res = self._evaluate("||example.com^\n@@||example.com^$script,domain=a.test\n",
                             {"must_block": [], "must_not_block": ["example.com"]})
        self.assertEqual(["example.com"], res["safety"]["false_positives"])

    def test_safety_and_coverage_are_weighted(self):
        res = self._evaluate("||ad.test^\n",
                             {"must_block": ["ad.test", "missing.test"],
                              "must_not_block": ["safe.test"]})
        self.assertEqual(50.0, res["coverage"]["rate"])
        self.assertEqual(100.0, res["safety"]["rate"])
        # 权重: must_block 0.4 + must_not 0.25 + proxy 0.1 + selector 0.25
        # 无 proxy/selector 样本时, score = 50*0.4 + 100*0.25 = 45
        self.assertEqual(45.0, res["score"])

    def test_parent_exception_covers_blocked_subdomain(self):
        """父域 $important 例外优先于子域拦截, 与合并引擎的整域放行语义一致。"""
        res = self._evaluate("||metrics.huntington.com^\n@@||huntington.com^$important\n",
                             {"must_block": [], "must_not_block": ["metrics.huntington.com"]})
        self.assertEqual([], res["safety"]["false_positives"])
        # $document 是浏览器内容层例外, 不能当作网络整域放行。
        res2 = self._evaluate("||metrics.huntington.com^\n@@||huntington.com^$document\n",
                              {"must_block": [], "must_not_block": ["metrics.huntington.com"]})
        self.assertEqual(["metrics.huntington.com"], res2["safety"]["false_positives"])

    def test_missing_domains_reported(self):
        res = self._evaluate("||ad.test^\n", {"must_block": ["ad.test", "gone.test"]})
        self.assertEqual(["gone.test"], res["coverage"]["missing"])


class TestSelectorMatching(unittest.TestCase):
    def test_id_selector_must_match_exactly(self):
        tags = [("div", {"id": "ad-slot"}), ("div", {"id": "content"}), ("div", {})]
        self.assertEqual(1, benchmark.selector_hit_count(tags, "div#ad-slot"))
        self.assertEqual(0, benchmark.selector_hit_count([("div", {})], "div#ad-slot"))

    def test_class_selector_still_matches(self):
        tags = [("div", {"class": "ad banner"}), ("div", {"class": "content"})]
        self.assertEqual(1, benchmark.selector_hit_count(tags, "div.ad"))


class TestRealOutput(unittest.TestCase):
    def test_expectations_are_valid(self):
        with open(EXPECT, encoding="utf-8") as f:
            exp = json.load(f)
        self.assertGreaterEqual(len(exp["must_block"]), 20)
        self.assertGreaterEqual(len(exp["must_not_block"]), 20)
        overlap = set(exp["must_block"]) & set(exp["must_not_block"])
        self.assertEqual(set(), overlap, "同一域名不能既要求拦又要求放行")

    def test_proxy_exclusions_match_safety_tests(self):
        from tests.test_safe_tracking_domains import FORBIDDEN
        with open(EXPECT, encoding="utf-8") as f:
            exp = json.load(f)
        self.assertEqual(set(FORBIDDEN), set(exp["proxy_exclude"]),
                         "跑分排除项必须与安全测试的禁拦清单一致")

    def test_current_output_scores_high(self):
        all_path = os.path.join(REPO, "output", "all.txt")
        if not os.path.exists(all_path):
            self.skipTest("缺少 output/all.txt")
        res = benchmark.evaluate(all_path, EXPECT)
        self.assertEqual([], res["coverage"]["missing"], "应拦样本出现漏拦")
        self.assertEqual([], res["safety"]["false_positives"], "关键站点被整域误伤")
        self.assertGreaterEqual(res["score"], 95.0)


if __name__ == "__main__":
    unittest.main()
