# -*- coding: utf-8 -*-
"""输出头与 CDN 分卷测试 (修复: ABP 头缺失 / all.txt 超 jsDelivr 20MB 上限)。"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir)))

import merge_filters as mf  # noqa: E402

ABP_HEADER = "[Adblock Plus 2.0]"


def _sample_result():
    res = mf.MergeResult()
    res.all_blocks = ["||a{}.com^".format(i) for i in range(200)]
    res.all_network = ["||ads.com^$script"]
    res.all_cosmetic = ["example.com##.ad"]
    res.all_exceptions = ["@@||ok.com^"]
    res.adguard_dns = ["||a0.com^", "@@||ok.com^"]
    res.hosts = ["0.0.0.0 a0.com"]
    res.domains = ["a0.com"]
    res.whitelist = ["@@||ok.com^"]
    res.stats = {"domains_unique": 200, "network_unique": 1, "cosmetic_unique": 1,
                 "exceptions_unique": 1, "whitelist_unique": 1,
                 "badfilter_targets": 0, "dropped": 0}
    return res


class TestAbpHeader(unittest.TestCase):
    def test_all_txt_starts_with_abp_header(self):
        with tempfile.TemporaryDirectory() as td:
            paths = mf.write_outputs(_sample_result(), td, title="t", now="x")
            with open(paths["all"], encoding="utf-8") as f:
                self.assertEqual(f.readline().rstrip(), ABP_HEADER)

    def test_adguard_txt_starts_with_abp_header(self):
        with tempfile.TemporaryDirectory() as td:
            paths = mf.write_outputs(_sample_result(), td, title="t", now="x")
            with open(paths["adguard"], encoding="utf-8") as f:
                self.assertEqual(f.readline().rstrip(), ABP_HEADER)

    def test_whitelist_txt_starts_with_abp_header(self):
        """whitelist.txt 装的是 ABP 例外规则, 首行同样必须是语法头。"""
        with tempfile.TemporaryDirectory() as td:
            paths = mf.write_outputs(_sample_result(), td, title="t", now="x")
            with open(paths["whitelist"], encoding="utf-8") as f:
                lines = f.read().splitlines()
            self.assertEqual(lines[0], ABP_HEADER)
            self.assertEqual(lines[-1], "@@||ok.com^")

    def test_abp_header_is_exactly_first_line(self):
        """头必须在第 1 行 (ABP 只认首行, 前面不能有空行/BOM)。"""
        with tempfile.TemporaryDirectory() as td:
            paths = mf.write_outputs(_sample_result(), td, title="t", now="x")
            with open(paths["all"], "rb") as f:
                first = f.read(len(ABP_HEADER))
            self.assertEqual(first.decode(), ABP_HEADER)


if __name__ == "__main__":
    unittest.main()
