# -*- coding: utf-8 -*-
"""uBO Lite (MV3) 订阅指引守护。

背景（2026-12-24 用户反馈「广告突然不拦截了」的根因）：
QQ 浏览器里的 uBO Lite 订阅了 `ubo.txt` 与 `ubo-part-01..04` 四卷。uBOL 只能把导入列表
编译成 `declarativeNetRequest` 规则，用 uBOL 2026.1103.1743 自带编译器实测这四卷合计
89 + 12,747 + 31,371 + 9,628 = 53,835 条 DNR 规则，超过 Chromium 的
`MAX_NUMBER_OF_DYNAMIC_RULES = 30000`
（developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest，chrome_dnr.html:5848）。
`updateUserRules()` 先删旧规则、再整批 `updateDynamicRules`，超限即整批被拒 →
导入列表 0 条生效（`userDnrRuleCount` 被清空），症状就是「广告全部回来」。

修法：给 uBOL 一份**专用订阅链接 `ubol.txt`**——整域块 + 网络例外 + 上游 $important
+ 域名级元素隐藏/scriptlet，实测 ≈149.5 万条 → 13,700 条 DNR（另 155k 条走 content script，
不占 DNR），稳在 30,000 预算内。

这些事实必须留在文档/产物里，防止回归：
1. README 不得再把 uBO Lite 归到 `ubo.txt` 那一行；
2. README 必须写出 30,000 上限与 uBOL 专用链接 `ubol.txt`；
3. `docs/blocking-limits.md` / `docs/syntax-matrix.md` 必须记录官方常量与实测 DNR 数；
4. `output/ubol.txt` 只能是 uBOL 能兑现的类（整域块/例外/$important/域名级元素隐藏/域名级 scriptlet），
   且不得含 uBOL 不认的分隔符（##^ / #$# / #%# / #?#）与无域名(通用)规则。
"""
import json
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


def _read(*parts):
    with open(os.path.join(REPO, *parts), encoding="utf-8") as f:
        return f.read()


class UbolGuidanceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.readme = _read("README.md")
        cls.index = _read("docs", "index.html")
        cls.limits = _read("docs", "blocking-limits.md")
        cls.matrix = _read("docs", "syntax-matrix.md")

    def _readme_rows(self, needle):
        return [line for line in self.readme.splitlines()
                if line.startswith("| ") and needle in line]

    def test_ubo_row_no_longer_lists_ubol(self):
        rows = self._readme_rows("**uBlock Origin**")
        self.assertTrue(rows, "README 订阅表里找不到 uBlock Origin 那一行")
        self.assertNotIn("uBO Lite", rows[0],
                         "uBO Lite 不能挂在 ubo.txt 那一行：uBOL(MV3) 装不下 ubo.txt，"
                         "应指向 ubol.txt（见 docs/syntax-matrix.md §6）")

    def test_readme_has_ubol_row_pointing_to_ubol_txt(self):
        rows = self._readme_rows("**uBO Lite (MV3)**")
        self.assertTrue(rows, "README 缺少 uBO Lite (MV3) 的订阅行")
        row = rows[0]
        self.assertIn("ubol.txt", row, "uBO Lite 行必须指向专用链接 ubol.txt")
        self.assertTrue("13,700 条 DNR" in row or "30,000" in row or "30000" in row,
                        "uBO Lite 行必须带上 DNR 条数/上限，否则用户看不出为什么不能订 ubo.txt")

    def test_readme_publishes_dnr_cap(self):
        self.assertIn("MAX_NUMBER_OF_DYNAMIC_RULES", self.readme,
                      "README 必须写出 Chromium 的动态规则硬上限常量名")
        self.assertTrue("30,000" in self.readme or "30000" in self.readme,
                        "README 必须写出 30,000 这个上限值")
        self.assertIn("53,835", self.readme,
                      "README 必须写出 ubo-part 四卷的实测 DNR 总数 53,835")

    def test_blocking_limits_records_official_constants(self):
        for token in ("MAX_NUMBER_OF_DYNAMIC_RULES", "30000",
                      "GUARANTEED_MINIMUM_STATIC_RULES", "53,835", "13,700 条 DNR", "时拦时不拦"):
            self.assertIn(token, self.limits,
                          "docs/blocking-limits.md 缺少 MV3 上限小节的关键数字/常量: %r" % token)

    def test_syntax_matrix_maps_clients_to_links(self):
        """§6 订阅归纳: 每个客户端 → 订阅链接, 含官方依据。"""
        self.assertIn("## 6. 订阅归纳", self.matrix)
        start = self.matrix.index("## 6. 订阅归纳")
        sec = self.matrix[start:]
        for token in ("output/ubo.txt", "output/ubol.txt", "output/all.txt",
                      "output/abp.txt", "output/adguard.txt", "output/hosts.txt",
                      "output/domains.txt", "output/whitelist.txt",
                      "MAX_NUMBER_OF_DYNAMIC_RULES", "chrome_dnr.html"):
            self.assertIn(token, sec, "syntax-matrix §6 缺少: %r" % token)
        self.assertNotIn("uBlock Origin（含 Lite MV3）", self.matrix,
                         "§6 不得再把 Lite MV3 归到 ubo.txt")

    def test_subscription_page_has_ubol_card(self):
        self.assertIn("uBO Lite (MV3)", self.index, "订阅页缺少 uBO Lite 卡片")
        start = self.index.find("n:'uBO Lite (MV3)'")
        self.assertGreaterEqual(start, 0)
        card = self.index[start:start + 1200]
        self.assertIn("ubol.txt", card, "uBO Lite 卡片必须指向 ubol.txt")
        self.assertTrue("30,000" in card or "30000" in card,
                        "uBO Lite 卡片必须写明 30,000 动态规则上限")
        self.assertIn("ubo.txt", card, "uBO Lite 卡片必须明确劝退 ubo.txt")
        self.assertIn("renderParts('ubol.txt'", self.index,
                      "订阅页必须从 stats.ubol_parts 渲染 ubol 分卷")
        self.assertIn("ubol_parts", self.index, "订阅页缺少 ubol_parts 渲染逻辑")

    def test_adguard_artifact_is_domain_only_shape(self):
        """adguard.txt 必须是整域块形态 —— uBOL 也能把这类规则合并成极少量 DNR 规则。"""
        path = os.path.join(REPO, "output", "adguard.txt")
        if not os.path.exists(path):
            self.skipTest("output/adguard.txt 不在仓库里（未跑过流水线）")
        rules = 0
        domain_only = 0
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line[0] in "![":
                    continue
                rules += 1
                if line.startswith("||") and line.endswith("^") and "*" not in line:
                    domain_only += 1
        self.assertGreater(rules, 100000)
        self.assertGreaterEqual(domain_only / rules, 0.99,
                                "adguard.txt 混进了非整域规则：uBOL 里这些规则 1 条占 1 个 DNR 名额")

    def test_ubol_artifact_only_holds_ubol_usable_classes(self):
        """output/ubol.txt: 只放 uBOL 能兑现的类；不得含它不认的分隔符或无域名规则。"""
        path = os.path.join(REPO, "output", "ubol.txt")
        if not os.path.exists(path):
            self.skipTest("output/ubol.txt 不在仓库里（未跑过流水线）")
        rules = 0
        bad = []
        classes = {"domain": 0, "exception": 0, "important": 0,
                   "domain_scoped": 0, "cosmetic": 0, "scriptlet": 0}
        forbidden = ("##^", "#$#", "#$?#", "#%#", "#?#")
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line or line[0] in "![":
                    continue
                rules += 1
                if line.startswith("||") and line.endswith("^") and "$" not in line:
                    classes["domain"] += 1
                    continue
                if line.startswith("||") and line.endswith("$important"):
                    classes["domain"] += 1
                    continue
                if line.startswith("@@"):
                    classes["exception"] += 1
                    continue
                if "#" not in line and "$important" in line:
                    classes["important"] += 1
                    continue
                if "#" not in line and "domain=" in line:
                    classes["domain_scoped"] += 1
                    continue
                if "##+js(" in line and not line.startswith("##+js("):
                    classes["scriptlet"] += 1
                    continue
                if line.startswith(("##", "#@#", "##+js(")):
                    bad.append(("hostless", line))
                    continue
                if any(tok in line for tok in forbidden):
                    bad.append(("forbidden", line))
                    continue
                if "##" in line or "#@#" in line:
                    classes["cosmetic"] += 1
                    continue
                bad.append(("unknown", line))
        self.assertGreater(rules, 1000000, "ubol.txt 规则数异常少")
        self.assertEqual([], bad[:5], f"ubol.txt 有 uBOL 不能兑现/不认的规则: {bad[:3]}")
        self.assertGreater(classes["cosmetic"], 100000, "uBOL 产物应带域名级元素隐藏")
        self.assertGreater(classes["scriptlet"], 10000, "uBOL 产物应带域名级 scriptlet")
        self.assertGreater(classes["exception"], 1000, "uBOL 产物应带网络例外（别把整域块变成误杀）")
        stats = json.loads(_read("output", "stats.json"))
        self.assertEqual(rules, stats.get("ubol_rules"),
                         "stats.ubol_rules 与 ubol.txt 实际规则数不一致")
        for part in stats.get("ubol_parts", []):
            self.assertTrue(os.path.exists(os.path.join(REPO, "output", part)),
                            f"stats.ubol_parts 指向不存在的分卷: {part}")


if __name__ == "__main__":
    unittest.main()
