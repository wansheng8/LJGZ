# -*- coding: utf-8 -*-
"""分客户端方言构建测试: ubo.txt / abp.txt 的语法归一与裁剪。

语法归属的官方依据见 ljgz/dialects.py 头部 (uBO wiki / AdGuard KB / ABP
cheatsheet); 这里的每条断言都对应其中一条结论, 不依赖本地试跑观感。
"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir)))

import merge_filters as mf  # noqa: E402
from ljgz import dialects  # noqa: E402


class TestUboDialect(unittest.TestCase):
    def _ubo(self, *lines):
        return dialects.to_ubo(list(lines))

    # --- 脚本注入: AG `#%#//scriptlet(...)` → uBO `##+js(...)` ------------
    def test_scriptlet_to_js(self):
        out, st = self._ubo("a.com#%#//scriptlet('set-constant', 'foo', 'true')")
        self.assertEqual(out, ["a.com##+js(set-constant, foo, true)"])
        self.assertEqual(st.converted, 1)

    def test_scriptlet_exception(self):
        out, _ = self._ubo("a.com#@%#//scriptlet('abort-on-property-read', 'x')")
        self.assertEqual(out, ["a.com#@#+js(abort-on-property-read, x)"])

    def test_scriptlet_arg_comma_escaped(self):
        """uBO 文档: 参数内部的逗号必须用反斜杠转义。"""
        out, _ = self._ubo("a.com#%#//scriptlet('trusted-set-constant', 'a,b')")
        self.assertEqual(out, ["a.com##+js(trusted-set-constant, a\\,b)"])

    def test_generic_scriptlet_dropped(self):
        """uBO 文档: generic `+js` filters are ignored。"""
        out, st = self._ubo("#%#//scriptlet('no-protected-audience')")
        self.assertEqual(out, [])
        self.assertEqual(st.reasons.get("generic-scriptlet-ignored"), 1)

    def test_generic_js_plus_form_dropped(self):
        """同一文档依据, 泛化到 `##+js(...)` 写法 (无域名)。"""
        out, st = self._ubo("##+js(noop)")
        self.assertEqual(out, [])
        self.assertEqual(st.reasons.get("generic-scriptlet-ignored"), 1)
        # 有域名时必须保留
        self.assertEqual(self._ubo("a.com##+js(noop)")[0], ["a.com##+js(noop)"])

    def test_raw_js_injection_dropped(self):
        out, st = self._ubo("a.com#%#window.adsbygoogle = undefined;")
        self.assertEqual(out, [])
        self.assertEqual(st.reasons.get("adguard-js-injection"), 1)

    # --- CSS 注入: uBO 内部转换 AG 语法, 原样保留 -------------------------
    def test_css_injection_kept(self):
        line = "a.com#$#.ad { display: none !important; }"
        self.assertEqual(self._ubo(line)[0], [line])

    def test_remove_true_kept(self):
        line = "a.com#$?#div.ad { remove: true; }"
        self.assertEqual(self._ubo(line)[0], [line])

    # --- 扩展 CSS: `#?#` → `##` ------------------------------------------
    def test_extended_css_to_hashtag(self):
        self.assertEqual(self._ubo("a.com#?#div.ad")[0], ["a.com##div.ad"])

    def test_abp_has_rewritten(self):
        self.assertEqual(self._ubo("a.com#?#div:-abp-has(> img)")[0],
                         ["a.com##div:has(> img)"])

    def test_abp_contains_dropped(self):
        out, st = self._ubo("a.com#?#div:contains(Ad)")
        self.assertEqual(out, [])
        self.assertEqual(st.reasons.get("abp-extended-pseudo"), 1)

    # --- 选项白名单 -------------------------------------------------------
    def test_unsupported_options_dropped(self):
        for line in ("||a.com^$stealth", "||a.com^$cookie=x", "||a.com^$dnstype=A",
                     "||a.com^$dnsrewrite=127.0.0.1", "||a.com^$app=com.x"):
            out, st = self._ubo(line)
            self.assertEqual(out, [], line)
            self.assertEqual(st.dropped, 1, line)

    def test_supported_options_kept(self):
        for line in ("||a.com^$removeparam=utm_source", "@@||a.com^$document",
                     "||a.com^$all", "||a.com^$domain=b.com", "||a.com^$from=b.com",
                     "||a.com^$important", "||a.com^$csp=script-src 'none'",
                     "a.com##+js(set-constant, x, 1)", "a.com##^script:has-text(ad)"):
            out, _ = self._ubo(line)
            self.assertEqual(out, [line], line)

    def test_dollar_inside_pattern_kept(self):
        """`$` 属于正则/URL 正文而非修饰符时, 整条保留。"""
        line = "/ads/$image/"
        self.assertEqual(self._ubo(line)[0], [line])


class TestAbpDialect(unittest.TestCase):
    def _abp(self, *lines):
        return dialects.to_abp(list(lines))

    def test_scriptlet_dropped(self):
        out, st = self._abp("a.com##+js(set-constant, x, 1)")
        self.assertEqual(out, [])
        self.assertEqual(st.reasons.get("not-abp-syntax"), 1)

    def test_html_filtering_dropped(self):
        self.assertEqual(self._abp("a.com##^script:has-text(fakeAd)")[0], [])

    def test_css_injection_dropped(self):
        """ABP 的 `#$#` 是 snippet 分隔符, 语义冲突 → 丢弃而不是误当 snippet。"""
        out, st = self._abp("a.com#$#.ad { display: none !important; }")
        self.assertEqual(out, [])
        self.assertEqual(st.reasons.get("abp-snippet-conflict"), 1)

    def test_plain_and_extended_cosmetic_kept(self):
        for line in ("a.com##.ad", "a.com#@#.ad", "a.com#?#div:-abp-has(> img)",
                     "a.com#?#div:-abp-contains(Ad)"):
            self.assertEqual(self._abp(line)[0], [line], line)

    def test_ubo_action_operator_dropped(self):
        for line in ("a.com##div:style(display:none)", "a.com##div:remove()"):
            self.assertEqual(self._abp(line)[0], [], line)

    def test_unsupported_options_dropped(self):
        # `$csp` 已从本列表移除: ABP 3.1+ 官方支持 `$csp=`
        # (help.adblockplus.org "How to write filters" → csp=)
        for line in ("||a.com^$removeparam=utm", "||a.com^$redirect=noop.js",
                     "||a.com^$all", "||a.com^$cookie=x", "||a.com^$stealth",
                     "||a.com^$removeheader=x"):
            out, st = self._abp(line)
            self.assertEqual(out, [], line)
            self.assertEqual(st.dropped, 1, line)

    def test_important_stripped(self):
        out, st = self._abp("||a.com^$important,third-party")
        self.assertEqual(out, ["||a.com^$third-party"])
        self.assertEqual(st.converted, 1)

    def test_alias_renamed(self):
        self.assertEqual(self._abp("||a.com^$from=b.com")[0], ["||a.com^$domain=b.com"])
        self.assertEqual(self._abp("||a.com^$css")[0], ["||a.com^$stylesheet"])


def _result(cosmetic):
    res = mf.MergeResult()
    res.all_blocks = ["||ads.example.com^"]
    res.all_network = ["||track.example.com^$third-party"]
    res.all_cosmetic = list(cosmetic)
    res.all_exceptions = ["@@||good.example.com^"]
    res.adguard_dns = ["||ads.example.com^"]
    res.hosts = ["0.0.0.0 ads.example.com"]
    res.domains = ["ads.example.com"]
    res.whitelist = ["@@||ads.adsterra.com^"]
    res.stats = {"domains_unique": 1, "network_unique": 1, "cosmetic_unique": 3,
                 "exceptions_unique": 1, "whitelist_unique": 1,
                 "badfilter_targets": 0, "dropped": 0}
    return res


class TestWriteOutputs(unittest.TestCase):
    COS = [
        "a.com#%#//scriptlet('set-constant', 'x', '1')",
        "a.com#$#.ad { display: none; }",
        "a.com##.banner",
    ]

    def test_variant_files_written_and_clean(self):
        with tempfile.TemporaryDirectory() as td:
            mf.write_outputs(_result(self.COS), td, title="t", now="x",
                             max_part_bytes=10_000_000)
            with open(os.path.join(td, "ubo.txt"), encoding="utf-8") as f:
                ubo = f.read().splitlines()
            with open(os.path.join(td, "abp.txt"), encoding="utf-8") as f:
                abp = f.read().splitlines()
            self.assertEqual(ubo[0], "[Adblock Plus 2.0]")
            self.assertEqual(abp[0], "[Adblock Plus 2.0]")
            self.assertIn("a.com##+js(set-constant, x, 1)", ubo)
            self.assertFalse([ln for ln in ubo if "#%#" in ln], "ubo.txt 残留 #%#")
            self.assertFalse([ln for ln in abp if "#$#" in ln or "#%#" in ln
                              or "+js(" in ln or "##^" in ln],
                             "abp.txt 残留 AdGuard/uBO 专有语法")
            self.assertIn("a.com##.banner", abp)

            with open(os.path.join(td, "stats.json"), encoding="utf-8") as f:
                stats = json.load(f)
            for key in ("ubo_rules", "abp_rules", "ubo_dialect", "abp_dialect",
                        "ubo_parts", "abp_parts"):
                self.assertIn(key, stats)
            # 规则行 = 非空、非注释 (`!`), 但 `[$path]` 这类前置修饰符规则仍算规则
            n_ubo = len([ln for ln in ubo
                         if ln and not ln.startswith("!") and ln != "[Adblock Plus 2.0]"])
            n_abp = len([ln for ln in abp
                         if ln and not ln.startswith("!") and ln != "[Adblock Plus 2.0]"])
            self.assertEqual(stats["ubo_rules"], n_ubo)
            self.assertEqual(stats["abp_rules"], n_abp)
            self.assertEqual(stats["ubo_dialect"]["converted"], 1)

    def test_variant_parts_and_cleanup(self):
        """阈值很小 → ubo/abp 各自分卷; 阈值放大后旧分卷必须清掉。"""
        with tempfile.TemporaryDirectory() as td:
            mf.write_outputs(_result(self.COS), td, title="t", now="x",
                             max_part_bytes=200)
            self.assertTrue([f for f in os.listdir(td) if f.startswith("ubo-part-")])
            self.assertTrue([f for f in os.listdir(td) if f.startswith("abp-part-")])
            mf.write_outputs(_result(self.COS), td, title="t", now="x",
                             max_part_bytes=10_000_000)
            self.assertEqual([f for f in os.listdir(td) if f.startswith("ubo-part-")], [])
            self.assertEqual([f for f in os.listdir(td) if f.startswith("abp-part-")], [])


class OfficialSyntaxTest(unittest.TestCase):
    """逐条对齐三份官方文档 (uBO wiki / AdGuard KB / ABP cheatsheet+帮助中心)。

    每条都注明官方出处, 避免"凭经验改"导致的方言误判。
    """

    def test_ubo_noop_option_kept(self):
        # uBO wiki Static-filter-syntax:175 `- [_](#_-aka-noop) (aka "noop")`
        keep, st = dialects.to_ubo(["@@||a.com^$_,domain=b.com"])
        self.assertEqual(keep, ["@@||a.com^$_,domain=b.com"])
        self.assertEqual(st.dropped, 0)

    def test_ubo_webrtc_dropped(self):
        # wiki:212 `~~$webrtc~~` (删除线 = 已不支持)
        keep, st = dialects.to_ubo(["||a.com^$webrtc"])
        self.assertEqual(keep, [])
        self.assertEqual(st.reasons, {"option:webrtc": 1})

    def test_abp_csp_kept(self):
        # ABP 3.1+: "Injects a Content Security Policy header into the response"
        line = "$csp=script-src 'none',domain=a.com"
        keep, st = dialects.to_abp([line])
        self.assertEqual(keep, [line])
        self.assertEqual(st.dropped, 0)

    def test_abp_rewrite_kept(self):
        # ABP 3.5+: `$rewrite=abp-resource:name`
        line = "||a.com/t.js^$rewrite=abp-resource:blank-js,domain=a.com"
        keep, _ = dialects.to_abp([line])
        self.assertEqual(keep, [line])

    def test_abp_alias_renamed_to_documented_form(self):
        # cheatsheet 选项表只列 document/elemhide/generichide/xmlhttprequest/subdocument
        keep, st = dialects.to_abp(["||a.com^$doc,ehide,xhr,frame"])
        self.assertEqual(keep, ["||a.com^$document,elemhide,xmlhttprequest,subdocument"])
        self.assertEqual(st.converted, 1)

    def test_abp_ext_css_exception_uses_hash_at(self):
        # cheatsheet: `exception.example.com#@#div:-abp-has(> div > img.advert)`
        keep, st = dialects.to_abp(["a.com#@?#div:-abp-has(.ad)"])
        self.assertEqual(keep, ["a.com#@#div:-abp-has(.ad)"])
        self.assertEqual(st.converted, 1)

    def test_abp_specifichide_dropped(self):
        # `$specifichide` 是 uBO 专有, ABP 只有 elemhide/generichide
        keep, st = dialects.to_abp(["@@||a.com^$specifichide"])
        self.assertEqual(keep, [])
        self.assertEqual(st.reasons, {"option:specifichide": 1})

    def test_abp_noop_option_dropped_not_passthrough(self):
        """`$_` 不在 ABP 选项表 → 必须走选项校验丢弃, 不能因"_不是合法 token"
        而整行原样放过 (那会让 ABP 静默丢弃这条规则)。"""
        keep, st = dialects.to_abp(["||a.com^$_,domain=b.com"])
        self.assertEqual(keep, [])
        self.assertEqual(st.reasons, {"option:_": 1})

    def test_unbalanced_scriptlet_args_dropped(self):
        """源 scriptlet 参数里括号不配对 → 转成 `##+js(...)` 后 uBO 也解析不了
        (实测约 137 条) → 丢弃, 不把死规则写进 ubo.txt。"""
        line = "a.com#%#//scriptlet('prevent-addEventListener', 'mousedown', ')]}){return')"
        keep, st = dialects.to_ubo([line])
        self.assertEqual(keep, [])
        self.assertEqual(st.reasons, {"unbalanced-scriptlet-args": 1})
        # 括号配对的参数照常转换
        ok = "a.com#%#//scriptlet('set-constant', 'x', 'function(){return 1}')"
        keep2, _ = dialects.to_ubo([ok])
        self.assertEqual(keep2,
                         ["a.com##+js(set-constant, x, function(){return 1})"])

    def test_upstream_unbalanced_js_dropped(self):
        """上游自带的 `##+js(...)` 也存在括号不配对 (实测 36 条), 同样丢弃。"""
        keep, st = dialects.to_ubo(["zdrive.to##+js(prevent-addEventListener, popstate, location[_0)"])
        self.assertEqual(keep, [])
        self.assertEqual(st.reasons, {"unbalanced-scriptlet-args": 1})
        good = "a.com##+js(adjust-setInterval, .html(), *, 0.001)"
        self.assertEqual(dialects.to_ubo([good])[0], [good])


if __name__ == "__main__":
    unittest.main()
