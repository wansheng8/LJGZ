# -*- coding: utf-8 -*-
"""扩展建议 2: 规则质量门控 —— 未知修饰符数量硬门限 + 镜像覆盖率硬下限。

质量门控的核心假设:
  · 上游规则里出现 ABP/uBO/AdGuard 三家引擎都不认的修饰符 token →
    客户端会把整行当无效丢弃 (拦不住)。merge_filters.py 维护
    _OFFICIAL_MODS 白名单 + Merger._unknown_mods 计数器, 产出 stats 里的
    unknown_mods_total / unknown_mods_top 字段。
  · 门限 ≤ 10: 当前实测 0。历史上 33 个"未知"里, 27 条是 uBO 官方修饰符
    `$cname` (白名单漏收, 已补), 5 条是上游 URL 里的字面 $ 被当分隔符切坏
    (客户端同样丢弃, 已按死规则剔除), 1 条是切分残渣。留少量余量给上游新增
    官方修饰符, 超出即说明白名单需要跟进。

扩展建议 3 的覆盖率指标也一并检查:
  · pure_all_uncovered (真缺口) 应 ≤ 30 —— 上游 $all 域必须被父域裸规则
    覆盖或由镜像兜底。当前约 22, 多为 IP 段等无法镜像的形态。
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir)))

import merge_filters as mf  # noqa: E402

_STATS_PATH = os.path.join(os.path.dirname(__file__), "..", "output", "stats.json")

# 门限: 可根据上游数据质量调整, 但调完必须在 REPORT.md 里记录原因
_UNKNOWN_MODS_MAX = 10
_ALL_UNCOVERED_MAX = 30


class TestOfficialModsWhitelist(unittest.TestCase):
    """白名单覆盖已知官方修饰符, 否定前缀 `~` 不影响。"""

    def test_common_mods_recognized(self):
        known = [
            "script", "image", "xmlhttprequest", "xhr", "frame", "popup",
            "third-party", "important", "all", "redirect", "domain=foo.com",
            "xmlprune", "hls", "urltransform", "uritransform", "mp4",
            "~third-party", "~script",    # 否定前缀
        ]
        for tok in known:
            key = tok.split("=", 1)[0].strip()
            if key.startswith("~"):
                key = key[1:]
            self.assertIn(key, mf._OFFICIAL_MODS,
                          f"官方修饰符 '{tok}' 漏在白名单外")

    def test_fabricated_token_not_in_whitelist(self):
        # `reason` 曾是本用例的"假 token", 但 AdGuard KB 明确有 #reason-modifier
        # → 已改为官方修饰符; 这里只留真正不存在的拼写。
        for fake in ["_____", "reasonz=tracker", "xyzzy", "foobar123"]:
            key = fake.split("=", 1)[0].strip()
            self.assertNotIn(key, mf._OFFICIAL_MODS,
                             f"疑似脏 token '{fake}' 应不在白名单里")

    def test_adguard_only_mods_documented(self):
        """AdGuard KB 的 $reason / $strict-*-party 必须算官方修饰符。"""
        for tok in ["reason", "strict-first-party", "strict-third-party"]:
            self.assertIn(tok, mf._OFFICIAL_MODS,
                          f"AdGuard 官方修饰符 '{tok}' 漏在白名单外")

    def test_merger_counts_unknown_mods(self):
        """未知修饰符在 add_rule 里被计数 (绕过 _sanitize_modifiers 已清洗的 token)。"""
        merger = mf.Merger()
        # 直接构造 Rule 绕过 sanitize, 用不会被清洗的假 token
        merger.add_rule(mf.Rule(
            raw="||a.com^$script,notarealmod",
            kind=mf.K_NETWORK, pattern="||a.com^",
            modifiers="script,notarealmod", domain="a.com",
        ))
        merger.add_rule(mf.Rule(
            raw="||b.com^$redirect=nooptext",
            kind=mf.K_NETWORK, pattern="||b.com^",
            modifiers="redirect=nooptext", domain="b.com",
        ))
        self.assertEqual(merger._unknown_mods.get("notarealmod", 0), 1)
        self.assertEqual(sum(merger._unknown_mods.values()), 1)

    def test_cname_is_recognized(self):
        """$cname 是 uBO 官方修饰符 (例外规则绕过 CNAME 反解拦截), 不应计入未知。"""
        merger = mf.Merger()
        merger.add_rule(mf.Rule(
            raw="@@||animepahe.com^$cname",
            kind=mf.K_EXCEPTION, pattern="||animepahe.com^",
            modifiers="cname", domain="animepahe.com",
        ))
        self.assertIn("cname", mf._OFFICIAL_MODS)
        self.assertEqual(sum(merger._unknown_mods.values()), 0)

    def test_rule_with_literal_dollar_in_path_dropped(self):
        """上游 URL 内的字面 $ 会让修饰符非法, 客户端整行丢弃 → 我们也剔除。"""
        merger = mf.Merger()
        merger.add_rule(mf.Rule(
            raw="||blob.core.windows.net/$web/*index.html$doc",
            kind=mf.K_NETWORK, pattern="||blob.core.windows.net/",
            modifiers="web/*index.html$doc", domain="blob.core.windows.net",
        ))
        self.assertEqual(merger._net, {})
        self.assertEqual(merger._dead_mod_dropped, 1)


class TestQualityGate(unittest.TestCase):
    """硬门限: 超过则 CI fail, 阻止推送。

    stats.json 缺失时不能 skip —— skip 会让门控在 fresh clone / fork /
    清理 output 后静默失效。
    """

    @classmethod
    def setUpClass(cls):
        if not os.path.exists(_STATS_PATH):
            raise AssertionError(
                "output/stats.json 不存在: 质量门控无法执行, 请先跑 merge_filters.py")
        with open(_STATS_PATH, encoding="utf-8") as f:
            cls.stats = json.load(f)

    def test_unknown_mods_within_threshold(self):
        # 指标缺失视为门控失效, 不能当成 0 缺口静默放行
        self.assertIn("unknown_mods_total", self.stats)
        total = self.stats["unknown_mods_total"]
        top = self.stats.get("unknown_mods_top", {})
        msg = (
            f"未知修饰符总数 {total} 超过门限 {_UNKNOWN_MODS_MAX}\n"
            f"top 10: {json.dumps(top, indent=2, ensure_ascii=False)}"
        )
        self.assertLessEqual(total, _UNKNOWN_MODS_MAX, msg)

    def test_all_mirror_uncovered_within_threshold(self):
        self.assertIn("all_coverage", self.stats,
                      "stats.json 缺少 all_coverage 字段 (镜像覆盖率指标未生成)")
        cov = self.stats["all_coverage"]
        for key in ("pure_all_total", "pure_all_covered",
                    "pure_all_mirrored", "pure_all_uncovered"):
            self.assertIn(key, cov, f"all_coverage 缺字段 {key}")
        uncovered = cov["pure_all_uncovered"]
        msg = (
            f"$all 镜像未覆盖数 {uncovered} 超过门限 {_ALL_UNCOVERED_MAX}\n"
            f"coverage: {json.dumps(cov, indent=2)}"
        )
        self.assertLessEqual(uncovered, _ALL_UNCOVERED_MAX, msg)
        self.assertEqual(
            cov["pure_all_total"],
            cov["pure_all_covered"] + cov["pure_all_mirrored"] + uncovered,
            "覆盖率四元组不自洽 (total ≠ covered + mirrored + uncovered)",
        )


if __name__ == "__main__":
    unittest.main()
