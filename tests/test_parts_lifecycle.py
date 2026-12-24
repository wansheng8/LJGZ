# -*- coding: utf-8 -*-
"""分卷生命周期测试: 规则数减少时旧分卷必须被清理, 不能残留。"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir)))

import merge_filters as mf  # noqa: E402


def _result(n_domains):
    res = mf.MergeResult()
    res.all_blocks = [f"||d{i:07d}.example.com^" for i in range(n_domains)]
    res.all_network, res.all_cosmetic, res.all_exceptions = [], [], []
    res.adguard_dns, res.hosts, res.domains = [], [], []
    res.adguard_blocks = [f"||d{i:07d}.example.com^" for i in range(n_domains)]
    res.whitelist = []
    res.stats = {"domains_unique": n_domains, "network_unique": 0,
                 "cosmetic_unique": 0, "exceptions_unique": 0,
                 "whitelist_unique": 0, "badfilter_targets": 0, "dropped": 0}
    return res


class TestPartLifecycle(unittest.TestCase):
    def test_stale_parts_removed(self):
        """3 卷 → 1 卷时, 旧 part-02/03 必须从输出目录删除。"""
        with tempfile.TemporaryDirectory() as td:
            # 第一轮: 小阈值 → 多卷
            mf.write_outputs(_result(100), td, title="t", now="x",
                             max_part_bytes=2000)
            n_before = len([f for f in os.listdir(td) if f.startswith("all-part")])
            self.assertGreaterEqual(n_before, 2)

            # 第二轮: 阈值放大 → 单卷 (all.txt 本身不切, 无 part 产出)
            mf.write_outputs(_result(100), td, title="t", now="x",
                             max_part_bytes=10_000_000)
            parts_after = [f for f in os.listdir(td) if f.startswith("all-part")]
            self.assertEqual(parts_after, [], f"旧分卷残留: {parts_after}")

    def test_parts_rewritten_each_run(self):
        """每轮重新写分卷 (旧内容不能与新 all.txt 混用)。"""
        with tempfile.TemporaryDirectory() as td:
            mf.write_outputs(_result(300), td, title="t", now="x",
                             max_part_bytes=2000)   # 300 条 ≈ 7.5KB → 4 卷
            p1 = os.path.join(td, "all-part-01.txt")
            self.assertTrue(os.path.exists(p1))
            with open(p1, encoding="utf-8") as f:
                first = f.read()
            # 第二轮同样小阈值 → 分卷仍在, 但内容应携带新标题
            mf.write_outputs(_result(300), td, title="t2", now="y",
                             max_part_bytes=2000)
            self.assertTrue(os.path.exists(p1))
            with open(p1, encoding="utf-8") as f:
                second = f.read()
            self.assertNotEqual(first, second, "分卷未随新数据重写")
            self.assertIn("! Title: t2", second)

    def test_stats_lists_generated_parts(self):
        """stats.json 必须列出实际生成的分卷, 供订阅页动态渲染。"""
        with tempfile.TemporaryDirectory() as td:
            mf.write_outputs(_result(300), td, title="t", now="x",
                             max_part_bytes=2000)
            files = sorted(f for f in os.listdir(td) if f.startswith("all-part-"))
            self.assertGreaterEqual(len(files), 2)
            with open(os.path.join(td, "stats.json"), encoding="utf-8") as f:
                stats = json.load(f)
            self.assertEqual(files, sorted(stats["all_parts"]))

    def test_stats_parts_empty_without_split(self):
        """不切卷时 all_parts 为空, 订阅页不应列出分卷。"""
        with tempfile.TemporaryDirectory() as td:
            mf.write_outputs(_result(10), td, title="t", now="x",
                             max_part_bytes=10_000_000)
            with open(os.path.join(td, "stats.json"), encoding="utf-8") as f:
                stats = json.load(f)
            self.assertEqual([], stats["all_parts"])

    def test_ubol_variant_only_keeps_ubol_usable_classes(self):
        """uBO Lite (MV3) 专用产物: 整域块 + 网络例外 + 域名级元素隐藏/scriptlet，分卷进 stats.ubol_parts。

        依据: uBOL 把导入列表编译成 DNR 动态规则, Chromium 上限
        MAX_NUMBER_OF_DYNAMIC_RULES = 30000; 整域块被合并 (1.3M 条 → 实测 22 条 DNR),
        例外/路径规则 1 条 = 1 条 DNR; 域名级元素隐藏/scriptlet 走 content script 不占 DNR;
        无域名(通用)规则 uBOL 对非信任列表直接丢弃 (compile-filters.js:132-135)。
        """
        with tempfile.TemporaryDirectory() as td:
            res = _result(300)
            res.whitelist = ["@@|good.example^|"]
            res.all_exceptions = ["@@||good.example^"]
            res.all_cosmetic = [
                "a.example##.banner",
                "b.example##+js(set, x, 1)",
                "##.generic-ad",          # 无域名 → 必须被丢掉
                "c.example##^script",     # ##^ uBOL 不认 → 必须被丢掉
                "d.example#$#div { color: red; }",  # CSS 注入 uBOL 不认 → 丢掉
            ]
            mf.write_outputs(res, td, title="t", now="x", max_part_bytes=2000)
            p = os.path.join(td, "ubol.txt")
            self.assertTrue(os.path.exists(p), "write_outputs 未写出 ubol.txt")
            with open(p, encoding="utf-8") as f:
                body = [ln for ln in f.read().splitlines() if ln and ln[0] not in "!["]
            self.assertTrue(body, "ubol.txt 没有规则行")
            self.assertIn("a.example##.banner", body)
            self.assertIn("b.example##+js(set, x, 1)", body)
            self.assertIn("@@||good.example^", body)
            self.assertNotIn("##.generic-ad", body, "无域名元素隐藏必须丢掉")
            self.assertNotIn("c.example##^script", body, "##^ 必须丢掉")
            self.assertNotIn("d.example#$#div { color: red; }", body, "CSS 注入必须丢掉")
            with open(os.path.join(td, "stats.json"), encoding="utf-8") as f:
                stats = json.load(f)
            # 300 整域块 + 1 例外 + 2 域名级元素隐藏/scriptlet = 303
            self.assertEqual(303, stats["ubol_rules"])
            files = sorted(f for f in os.listdir(td) if f.startswith("ubol-part-"))
            self.assertEqual(files, sorted(stats["ubol_parts"]))
            self.assertGreaterEqual(len(files), 2, "小阈值下 ubol 应切卷")


if __name__ == "__main__":
    unittest.main()
