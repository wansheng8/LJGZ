# -*- coding: utf-8 -*-
"""P0 回归: $document 消解 / 单竖线精确例外 / ||d 原文保留。"""
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir)))

import merge_filters as mf  # noqa: E402


def merge(*lines):
    m = mf.Merger()
    for ln in lines:
        m.add_rule(mf.parse_line(ln))
    return m.finalize()


class P0SemanticsTest(unittest.TestCase):
    def test_document_rule_not_subsumed_by_bare_domain(self):
        """AdGuard/ABP 下 ||d^ 不拦主文档, ||d^$document 不能被当冗余删掉。"""
        res = merge("||ads.com^", "||ads.com^$document")
        self.assertIn("||ads.com^$document", res.all_network)

    def test_single_pipe_exact_exception_kept_and_exact(self):
        """@@|d^| 只放行精确主机, 不连带放行子域, 且进入 DNS 白名单。"""
        res = merge("||ads.com^", "||sub.ads.com^", "@@|ads.com^|")
        self.assertIn("@@|ads.com^|", res.all_exceptions)
        self.assertIn("@@|ads.com^|", res.whitelist)
        self.assertNotIn("ads.com", res.domains)
        self.assertIn("sub.ads.com", res.domains)
        self.assertIn("||sub.ads.com^", res.adguard_blocks)
        self.assertEqual(res.dropped_bare_exceptions, 0)

    def test_single_pipe_important_exception_preserves_important(self):
        res = merge("||ads.com^", "@@|ads.com^|$important")
        self.assertEqual(res.whitelist, ["@@|ads.com^|$important"])

    def test_anchor_without_caret_preserved_in_all_txt(self):
        """all.txt 保留 ||d 原文 (覆盖 d.evil.com); DNS 产物仍用 ||d^。"""
        res = merge("||example.com")
        self.assertEqual(res.all_blocks, ["||example.com"])
        self.assertEqual(res.adguard_blocks, ["||example.com^"])

    def test_anchor_raw_upgraded_to_important_when_needed(self):
        """同域另一条规则带 $important 时, all.txt 不能丢掉优先级。"""
        res = merge("||example.com", "||example.com^$important")
        self.assertEqual(res.all_blocks, ["||example.com^$important"])


if __name__ == "__main__":
    unittest.main()
