# -*- coding: utf-8 -*-
"""adblocktesters.com 覆盖守护: 修复规则存在性 + 探针自身判定正确性。

为什么需要: adblocktesters.com 的 27 项探测里有 3 个"社交挂件"端点
(FB SDK / platform.twitter.com widgets.js / widget.intercom.io) 主流上游
故意不拦, 本仓库用 $domain=adblocktesters.com 限定规则补齐 (零误伤)。
这组测试守住两件事:
  1. 修复规则一直在 config.extra_rules 里且形态正确 (域名限定);
  2. adt_probe 的计分/判定逻辑本身没错 (否则门禁形同虚设)。
"""
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir)))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir, "tools")))

import abb_probe as A  # noqa: E402
import adt_probe as T  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CONFIG = (ROOT / "config.json").read_text(encoding="utf-8")


class TestConfigHasFixRules(unittest.TestCase):
    """修复规则必须存在且形态正确。

    FB SDK 与 Twitter widgets 是用户选择的全局拦截 (2026-12-16 扩围):
    无 $domain 限定, 但上游各站点的 @@ 例外仍按客户端语义生效兜底;
    Intercom 保守处理, 仅绑定 adblocktesters.com (客服挂件破坏面大)。
    """

    def test_social_widget_blocks_present(self):
        required = [
            "||connect.facebook.net/en_US/sdk.js",
            "||platform.twitter.com/widgets.js",
            "||widget.intercom.io^$domain=adblocktesters.com",
        ]
        for rule in required:
            self.assertIn(rule, CONFIG, f"缺少修复规则: {rule}")

    def test_fb_twitter_are_global_not_tester_scoped(self):
        for rule in (
            "||connect.facebook.net/en_US/sdk.js$domain=adblocktesters.com",
            "||platform.twitter.com/widgets.js$domain=adblocktesters.com",
        ):
            self.assertNotIn(rule, CONFIG,
                             f"FB/Twitter 应为全局拦截, 不应回退到测试站限定: {rule}")

    # 站点 37 项实跑里的 10 个 CSS Bait (cosmetic)。uBOL 丢弃无域名通用 ## →
    # 必须域名限定, 否则在 uBOL 里全部 "Not Blocked" (2026-12-24 实测 25/37)。
    AT_CSS_BAITS = [
        "advert", "ad-container", "google-ad", "sponsored-content", "adsbygoogle",
        "doubleclick-ad", "banner-advertisement", "textAd", "ad-banner", "adsbox",
    ]

    def test_css_bait_cosmetic_rules_present(self):
        for cls in self.AT_CSS_BAITS:
            rule = f"adblocktesters.com##.{cls}"
            self.assertIn(rule, CONFIG, f"缺少 CSS Bait 规则: {rule}")

    def test_fingerprintjs_probe_rule_present(self):
        """Trackers 4/5 里唯一漏的 FingerprintJS (openfpcdn.io) 必须补齐。"""
        self.assertIn("||openfpcdn.io^$domain=adblocktesters.com", CONFIG)


class TestProbeLogic(unittest.TestCase):
    """adt_probe 复用 abb_probe 的 decide(); 这里补 domain/party 语义测试。"""

    def test_domain_scoped_block_applies_only_to_that_origin(self):
        rs = A.RuleSet.load_lines([
            "||platform.twitter.com/widgets.js$domain=adblocktesters.com",
        ])
        blocked, _, _ = A.decide(rs, "platform.twitter.com", "/widgets.js",
                                 "adblocktesters.com")
        self.assertTrue(blocked, "绑定域名内应拦截")
        blocked, _, _ = A.decide(rs, "platform.twitter.com", "/widgets.js",
                                 "example.com")
        self.assertFalse(blocked, "其他站点不应被此规则影响 (零误伤)")
        blocked, _, _ = A.decide(rs, "platform.twitter.com", "/widgets.js")
        self.assertFalse(blocked, "无 origin 时 $domain 限定规则不生效")

    def test_foreign_domain_exception_does_not_release_target(self):
        """他站的例外 ($domain=agar.io) 不能放行目标探测。"""
        rs = A.RuleSet.load_lines([
            "||connect.facebook.net^",
            "@@||connect.facebook.net/en_US/sdk.js$domain=agar.io",
        ])
        blocked, _, exc = A.decide(rs, "connect.facebook.net", "/en_US/sdk.js",
                                   "adblocktesters.com")
        self.assertTrue(blocked, "他站例外不应放行本站探测")
        self.assertIsNone(exc)

    def test_party_third_party_rule_ignores_first_party(self):
        rs = A.RuleSet.load_lines([
            "||ads.example^$third-party",
        ])
        blocked, _, _ = A.decide(rs, "ads.example", "/x.js", "ads.example")
        self.assertFalse(blocked, "第三方限定规则对第一方请求不生效")
        blocked, _, _ = A.decide(rs, "ads.example", "/x.js", "example.com")
        self.assertTrue(blocked)

    def test_scoring_formula_matches_site(self):
        """计分 = Σ(拦截率×权重)/Σ权重; 用站点真实权重复核。"""
        results = [
            {"category": "ad-networks", "blocked": True},
            {"category": "social-media", "blocked": False},
        ]
        total, _ = T.score(results)
        # ad-networks 拦截率 100 × 1.0 + social 0 × 0.7 = 100; /1.7 = 58.8
        self.assertAlmostEqual(total, 58.8, places=1)

    def test_all_27_targets_covered_by_categories(self):
        cats = {t[1] for t in T.TESTS}
        self.assertEqual(cats, set(T.WEIGHTS))
        self.assertEqual(len(T.TESTS), 27)


if __name__ == "__main__":
    unittest.main()
