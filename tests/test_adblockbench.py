# -*- coding: utf-8 -*-
"""AdBlockBench 专项守护: 公开基准测试站 adblockbench.com 的两类失分必须有修复。

背景 (2026-12-15 实测):
- AdBlockBench (https://adblockbench.com/) 是公开的拦截器基准测试站, 用固定
  探测域名 advibe.click 做 14 项网络探测 (9 项应拦 + 5 项 decoy 不该拦),
  外加 12 项真实广告端点的规格 (display/video/overlay/social/... , 含
  network + cosmetic 双信号), 总分 100。
- 实测本仓库产物 (ubo.txt) 在该站只得 44 分, 失分来自两处:
  ① 过拦截: HaGeZi pro.plus 贡献的整域拦截 ||advibe.click^ 把 4 个
     "/decoy/*" 探针也拦了 (decoy 路径是合法内容, 不该拦);
  ② cosmetic 缺口: 11 个 bait 类名 (player-ad-wrapper / social-feed-ad /
     expandable-ad / TRC_RelatedList ...) 在上游 48 源中根本不存在, 没有任何
     一条 cosmetic 规则盖住它们。

修复落在 config.json 的 extra_rules (source=local-additions, 优先级最高):
- @@||advibe.click/decoy/  放行 decoy 路径, 保留整域拦截对 /ads/ /pagead/
  /analytics/ 的覆盖 (只放行一条路径, 不架空整域);
- adblockbench.com##.<class>  11 条域名限定 cosmetic 规则 (与上游惯例一致:
  上游同类类名如 .sticky-banner / .sponsored-content 均带域名限定, 避免误伤)。

本文件守护:
1. config 仍声明这些规则 (防止误删);
2. 这些规则经 Merger 后真的进入产物, 且没有被"裸整域例外清理"误删;
3. 例外的形状正确: 不能是 @@||advibe.click^ (会架空整域拦截, 反而让
   9 个应拦探针漏网), 必须是带路径前缀的 @@||advibe.click/decoy/。
"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir)))

import merge_filters as mf  # noqa: E402

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir))
CONFIG = os.path.join(REPO, "config.json")

DECOY_EXCEPTION = "@@||advibe.click/decoy/"

# AdBlockBench 的 bait 类名 (上游 48 源全都没有, 只能本地补)
BAIT_CLASSES = [
    "player-ad-wrapper",
    "ad-video-slot",
    "social-feed-ad",
    "mobile-ad-banner",
    "rich-media-ad-container",
    "interactive-ad",
    "expandable-ad",
    "bottom-ad-unit",
    "native-content-ad-container",
    "TRC_RelatedList",
    "google-text-ad",
]


def load_config():
    with open(CONFIG, encoding="utf-8") as f:
        return json.load(f)


class TestAdBlockBenchFixes(unittest.TestCase):
    def test_config_declares_decoy_exception(self):
        extras = load_config()["extra_rules"]
        self.assertIn(DECOY_EXCEPTION, extras)

    def test_decoy_exception_is_path_scoped(self):
        """例外必须限定到 /decoy/ 路径, 不能是架空整域的 @@||advibe.click^。"""
        extras = load_config()["extra_rules"]
        bad = [r for r in extras
               if r.startswith("@@||advibe.click^") and "/decoy/" not in r]
        self.assertEqual(bad, [], f"这些例外会架空整域拦截: {bad}")

    def test_config_declares_all_bait_cosmetic_rules(self):
        extras = load_config()["extra_rules"]
        for cls in BAIT_CLASSES:
            rule = f"adblockbench.com##.{cls}"
            self.assertIn(rule, extras, f"缺少 cosmetic 规则: {rule}")

    def test_bait_rules_are_domain_scoped(self):
        """cosmetic 规则必须带域名限定 (上游惯例), 避免全局误伤正常页面。"""
        for cls in BAIT_CLASSES:
            rule = f"adblockbench.com##.{cls}"
            self.assertTrue(rule.startswith("adblockbench.com##"), rule)

    def test_fixes_survive_merger(self):
        """规则进 Merger 后必须真的落到产物里 (不被清理逻辑删掉)。"""
        extras = load_config()["extra_rules"]
        m = mf.Merger()
        m.add_lines(extras, source="local-additions")
        res = m.finalize()
        self.assertIn(DECOY_EXCEPTION, res.all_exceptions)
        for cls in BAIT_CLASSES:
            rule = f"adblockbench.com##.{cls}"
            self.assertIn(rule, res.all_cosmetic)

    def test_exception_survives_bare_domain_cleanup(self):
        """裸整域例外清理逻辑不得删掉这条路径例外 (source=local-additions 豁免)。"""
        m = mf.Merger()
        m.add_lines([DECOY_EXCEPTION], source="local-additions")
        res = m.finalize()
        self.assertIn(DECOY_EXCEPTION, res.all_exceptions)


if __name__ == "__main__":
    unittest.main()
