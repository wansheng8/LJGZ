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

    def test_abp_contains_rewritten(self):
        # uBO 官方解析器 normalizedOperators (static-filtering-parser.js:3330-3336)
        # 认识 -abp-contains / contains；但 `##…:-abp-contains(…)` 实测 flags=4，
        # 故统一改写成 :has-text( 再输出（ubo_parse_probe 实测有效）
        for body in ("div:contains(Ad)", "div:-abp-contains(Ad)"):
            out, st = self._ubo(f"a.com#?#{body}")
            self.assertEqual(out, ["a.com##div:has-text(Ad)"], body)
            self.assertEqual(st.converted, 1, body)
            self.assertEqual(st.dropped, 0, body)

    def test_abp_properties_still_dropped(self):
        out, st = self._ubo("a.com#?#div:-abp-properties(color: red)")
        self.assertEqual(out, [])
        self.assertEqual(st.reasons.get("abp-extended-pseudo"), 1)

    def test_ubo_procedural_bad_dropped(self):
        # uBO 解析器实测 flags=4：has-text 文本参数带引号（We're）、:is() 内嵌 :has()
        for body in ("div:contains(We're)", "div:is(span:has(b))"):
            out, st = self._ubo(f"a.com#?#{body}")
            self.assertEqual(out, [], body)
            self.assertEqual(st.reasons.get("abp-extended-pseudo"), 1, body)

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


class TestAbpSnippetMirror(unittest.TestCase):
    """uBO/AdGuard scriptlet → ABP `#$#snippet` 镜像 (反广告拦截反制进 abp.txt)。"""

    def test_ubo_json_prune_to_abp_snippet(self):
        out, _ = dialects.to_abp(
            ["youtube.com##+js(json-prune, playerResponse.adPlacements playerResponse.playerAds)"])
        self.assertEqual(out, ["youtube.com#$#json-prune 'playerResponse.adPlacements playerResponse.playerAds'"])

    def test_alias_acs_maps_to_abp_name(self):
        out, _ = dialects.to_abp(["a.com##+js(acs, document.createElement)"])
        self.assertEqual(out, ["a.com#$#abort-current-inline-script document.createElement"])

    def test_prevent_window_open_alias(self):
        out, _ = dialects.to_abp(["a.com##+js(nowoif, popjump, 1)"])
        self.assertEqual(out, ["a.com#$#prevent-window-open popjump 1"])

    def test_unsupported_scriptlet_stays_dropped(self):
        out, st = dialects.to_abp(["a.com##+js(trusted-edit-inbound-object, x)"])
        self.assertEqual(out, [])
        self.assertIn("not-abp-syntax", st.reasons)

    def test_exception_plus_js_dropped(self):
        out, st = dialects.to_abp(["a.com#@#+js(json-prune, x)"])
        self.assertEqual(out, [])
        self.assertIn("not-abp-syntax", st.reasons)

    def test_adguard_scriptlet_to_abp_snippet(self):
        out, _ = dialects.to_abp(["a.com#%#//scriptlet('json-prune', 'ads')"])
        self.assertEqual(out, ["a.com#$#json-prune ads"])

    def test_arg_with_single_quote_dropped(self):
        out, _ = dialects.to_abp(["a.com##+js(json-prune, it's)"])
        self.assertEqual(out, [])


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
        """ABP 的 `#$#` 是 **snippet** 分隔符 (cheatsheet "Snippet filters"),
        不是 AdGuard 的 CSS 注入 → `sel{decl}` 形态必须丢弃, 不能当 snippet 放行。"""
        out, st = self._abp("a.com#$#.ad { display: none !important; }")
        self.assertEqual(out, [])
        self.assertEqual(st.reasons.get("abp-css-injection-unsupported"), 1)

    def test_abp_snippet_kept(self):
        """cheatsheet: *"For a snipet filter, the separator is `#$#`"*,
        例 `example.com,example.net#$#log Hello world!` —— snippet 形态必须保留,
        旧代码把它们当"语义冲突"整批丢弃 (全量实测 2,874 条)。"""
        line = "a.com#$#abort-on-property-read ads"
        out, st = self._abp(line)
        self.assertEqual(out, [line])
        self.assertEqual(st.converted, 1)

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
            # uBO 解析器原生识别 `#%#//scriptlet(...)`, 只禁止裸 JS 注入形态
            bad_pct = [ln for ln in ubo if "#%#" in ln and "//scriptlet(" not in ln]
            self.assertFalse(bad_pct, "ubo.txt 残留非 //scriptlet 形式的 #%#")
            self.assertFalse([ln for ln in abp if "#$#" in ln or "#%#" in ln
                              or "+js(" in ln or "##^" in ln],
                             "abp.txt 残留 AdGuard/uBO 专有语法")
            self.assertIn("a.com##.banner", abp)

            with open(os.path.join(td, "stats.json"), encoding="utf-8") as f:
                stats = json.load(f)
            for key in ("ubo_rules", "abp_rules", "ubo_dialect", "abp_dialect",
                        ):
                self.assertIn(key, stats)
            # 规则行 = 非空、非注释 (`!`), 但 `[$path]` 这类前置修饰符规则仍算规则
            n_ubo = len([ln for ln in ubo
                         if ln and not ln.startswith("!") and ln != "[Adblock Plus 2.0]"])
            n_abp = len([ln for ln in abp
                         if ln and not ln.startswith("!") and ln != "[Adblock Plus 2.0]"])
            self.assertEqual(stats["ubo_rules"], n_ubo)
            self.assertEqual(stats["abp_rules"], n_abp)
            self.assertEqual(stats["ubo_dialect"]["converted"], 1)

    def test_empty_arg_scriptlet_survives_into_ubo_only(self):
        """空串参数 scriptlet 在写盘层转成 `##+js(..., )` 进 ubo.txt, 不进 abp.txt。"""
        cos = self.COS + [
            "b.com#%#//scriptlet('set-constant', 'flags.ads', '')",
        ]
        with tempfile.TemporaryDirectory() as td:
            mf.write_outputs(_result(cos), td, title="t", now="x",
                             max_part_bytes=10_000_000)
            with open(os.path.join(td, "ubo.txt"), encoding="utf-8") as f:
                ubo = f.read().splitlines()
            with open(os.path.join(td, "abp.txt"), encoding="utf-8") as f:
                abp = f.read().splitlines()
            self.assertIn("b.com##+js(set-constant, flags.ads, )", ubo)
            self.assertFalse([ln for ln in abp if "flags.ads" in ln])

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

    def test_abp_third_party_aliases_renamed(self):
        """ABP 解析器只认 `third-party` / `~third-party`
        (adblockpluscore lib/filters/index.js:214 `case "THIRD-PARTY"`)。
        `3p` / `1p` / `first-party` 在 ABP 里是 filter_unknown_option →
        abp.txt 实测 1,594 条被判非法 (2026-12-24 adblockpluscore 0.11.1)。
        """
        keep, st = dialects.to_abp(["||a.com^$script,3p,domain=b.com"])
        self.assertEqual(keep, ["||a.com^$script,third-party,domain=b.com"])
        self.assertEqual(st.converted, 1)
        keep, _ = dialects.to_abp(["$image,1p,domain=b.com"])
        self.assertEqual(keep, ["$image,~third-party,domain=b.com"])
        keep, _ = dialects.to_abp(["$image,~3p,domain=b.com"])
        self.assertEqual(keep, ["$image,~third-party,domain=b.com"])
        keep, _ = dialects.to_abp(["$image,~1p,domain=b.com"])
        self.assertEqual(keep, ["$image,third-party,domain=b.com"])
        keep, _ = dialects.to_abp(["||a.com^$first-party"])
        self.assertEqual(keep, ["||a.com^$~third-party"])

    def test_abp_object_subrequest_to_object(self):
        """ABP 4.x 的 contentTypes 只剩 OBJECT, `object-subrequest` 已移除
        (lib/contentTypes.js 无该键) → 原名会被判 filter_unknown_option。"""
        keep, _ = dialects.to_abp(["||a.com/x.swf$object-subrequest"])
        self.assertEqual(keep, ["||a.com/x.swf$object"])

    def test_abp_idn_domain_punycoded(self):
        """ABP 只认 punycode 域 (lib/filters/index.js:268-269
        `filter_invalid_domain`); `$domain=` 里的非 ASCII 域要转。"""
        keep, _ = dialects.to_abp(["||a.com/w/$domain=example.com|скачатьофис.рф"])
        self.assertEqual(keep, ["||a.com/w/$domain=example.com|xn--80aayfwofft0a1d.xn--p1ai"])

    def test_abp_generic_url_too_short_dropped(self):
        """ABP 的通用 URL 规则最短长度 4, 以 `|` 开头 +1, `||` 再 +1
        (lib/filters/index.js:39 `MIN_GENERIC_URL_FILTER_PATTERN_LENGTH`,
        :254-264 `filter_url_not_specific_enough`)。"""
        keep, st = dialects.to_abp(["||ad.", "||gg.", "||longenough.com^"])
        self.assertEqual(keep, ["||longenough.com^"])
        self.assertEqual(st.reasons, {"abp-generic-too-short": 2})

    def test_abp_generic_ext_css_dropped(self):
        """ABP 的 `#?#` 必须绑域名 (adblockpluscore: filter_elemhideemulation_nodomain)。"""
        keep, st = dialects.to_abp(["#?##adbd.overdiv", "a.com#?#div:-abp-has(.ad)"])
        self.assertEqual(keep, ["a.com#?#div:-abp-has(.ad)"])
        self.assertEqual(st.reasons, {"abp-elemhideemulation-nodomain": 1})

    def test_abp_semantic_duplicate_after_rename_dropped(self):
        """`~3p` 归一成 `~third-party` 后, 可能与既有规则只差选项顺序 →
        语义重复 (tools/rule_lint.py `_sem_key` 同口径), 只留先到的那条。"""
        keep, st = dialects.to_abp([
            "||a.com/x$subdocument,~third-party",
            "||a.com/x$~3p,subdocument",
        ])
        self.assertEqual(keep, ["||a.com/x$subdocument,~third-party"])
        self.assertEqual(st.reasons, {"abp-semantic-duplicate": 1})

    def test_scriptlet_inner_unbalanced_parens_kept(self):
        """参数内部括号不配对 ≠ 非法规则。

        uBO 自己的判定是贪婪正则 `/^\\+js\\(.*\\)$/`
        (src/js/static-filtering-parser.js:2393) 与 `/^\\/\\/scriptlet\\(.*\\)$/`
        (:2401) —— 只要整行以 `)` 收尾, 参数里的括号不参与配对。
        node 跑 uBO 解析器对全量 276 条此类上游规则实测 0 error, 故回收。
        """
        line = "a.com#%#//scriptlet('prevent-addEventListener', 'mousedown', ')]}){return')"
        keep, st = dialects.to_ubo([line])
        self.assertEqual(keep, ["a.com##+js(prevent-addEventListener, mousedown, )]}){return)"])
        self.assertEqual(st.reasons, {})
        # 括号配对的参数照常转换
        ok = "a.com#%#//scriptlet('set-constant', 'x', 'function(){return 1}')"
        keep2, _ = dialects.to_ubo([ok])
        self.assertEqual(keep2,
                         ["a.com##+js(set-constant, x, function(){return 1})"])

    def test_upstream_unbalanced_js_kept(self):
        """上游自带的 `##+js(...)` 参数内括号不配对同样按 uBO 口径保留。"""
        keep, st = dialects.to_ubo(["zdrive.to##+js(prevent-addEventListener, popstate, location[_0)"])
        self.assertEqual(keep,
                         ["zdrive.to##+js(prevent-addEventListener, popstate, location[_0)"])
        self.assertEqual(st.reasons, {})
        good = "a.com##+js(adjust-setInterval, .html(), *, 0.001)"
        self.assertEqual(dialects.to_ubo([good])[0], [good])

    def test_truncated_scriptlet_still_dropped(self):
        """被截断 (无闭合 `)`) 的 scriptlet 仍判 invalid / 丢弃。"""
        from ljgz.parser import parse_line
        self.assertEqual(parse_line("a.com##+js(prevent-setTimeout, show(").kind, "invalid")
        keep, st = dialects.to_ubo(["a.com#%#//scriptlet('prevent-setTimeout', 'show('"])
        self.assertEqual(keep, [])
        self.assertEqual(st.reasons, {"unbalanced-scriptlet-args": 1})

    def test_adguard_html_filter_to_ubo(self):
        """AdGuard `$$` HTML 过滤 → uBO `##^`。

        依据: AdGuard KB "HTML filtering rules" (`example.org$$script[tag-content="banner"]`,
        `$$div:contains(banner)`, 例外 `example.com$@$...`); uBO wiki
        Static-filter-syntax:1371-1372 (`##^` 语法) 与 :1388 (`:contains` 已废弃,
        内部转成 `:has-text`)。等价改写才保留, 无对应语法的丢弃。
        """
        cases = {
            'example.org$$script[tag-content="banner"]':
                "example.org##^script:has-text(banner)",
            "example.com$$div:contains(banner)":
                "example.com##^div:has-text(banner)",
            "example.org$$.badstuff": "example.org##^.badstuff",
            'example.org$$script[data-src="banner"]':
                'example.org##^script[data-src="banner"]',
        }
        for src, want in cases.items():
            keep, st = dialects.to_ubo([src])
            self.assertEqual(keep, [want], src)
            self.assertEqual(st.reasons, {}, src)

    def test_adguard_html_filter_dropped_when_unsupported(self):
        # uBO 没有 `$@$` 例外 / wildcard / min-length / max-length 语法 → 丢弃
        dropped = {
            "example.com$@$script[tag-content=\"banner\"]": "adguard-html-filter-exception",
            "@@||example.org^$$script[tag-content=\"banner\"]": "adguard-html-filter-exception",
            'example.com$$div[wildcard="*banner*"]': "adguard-html-filter-unsupported",
            'example.com$$div[min-length="400"]': "adguard-html-filter-unsupported",
            '$$div[tag-content="banner"]': "generic-html-filter-ignored",
        }
        for src, why in dropped.items():
            keep, st = dialects.to_ubo([src])
            self.assertEqual(keep, [], src)
            self.assertEqual(st.reasons, {why: 1}, src)
        # ABP 没有 HTML 过滤语法 → 一律丢弃
        keep, st = dialects.to_abp(['example.org$$script[tag-content="banner"]'])
        self.assertEqual(keep, [])
        self.assertEqual(st.reasons, {"not-abp-html-filter": 1})

    def test_empty_string_arg_roundtrip_kept_positional(self):
        """AdGuard 的空字符串参数 (`''`) 剥引号后成为空 token —— 全量实测 624 条
        (形如 `trusted-set-cookie, n, v, ''`)。

        用 uBO 自己的解析器 (src/js/static-filtering-parser.js `AstFilterParser`,
        master) 实测: `##+js(set-constant, P, )` 解析为 `['set-constant', 'P', '']`,
        与 AdGuard 的"空字符串"语义一致 → 转换无损, 不需要保留 AG 原行。
        """
        cases = [
            "v.qq.com#%#//scriptlet('set-constant', "
            "'CreativePlayerwebPlugin.AD_EVENT.AD_DESTROY', '')",
            "1337x.pro#%#//scriptlet('trusted-replace-node-text', 'script', "
            "'window.open', '/window.open/g', '')",
        ]
        keep, st = dialects.to_ubo(cases)
        self.assertEqual(keep, [
            "v.qq.com##+js(set-constant, "
            "CreativePlayerwebPlugin.AD_EVENT.AD_DESTROY, )",
            "1337x.pro##+js(trusted-replace-node-text, script, window.open, /window.open/g, )",
        ])
        self.assertEqual((st.converted, st.kept), (2, 0))
        # 参数无损的同类规则照旧转换, 形态一致
        plain = "a.com#%#//scriptlet('set-constant', 'x', 'false')"
        self.assertEqual(dialects.to_ubo([plain])[0],
                         ["a.com##+js(set-constant, x, false)"])
        # ABP 没有 scriptlet 机制, 这类规则不进 abp.txt
        a_keep, a_st = dialects.to_abp([cases[0]])
        self.assertEqual(a_keep, [])
        self.assertEqual(a_st.reasons, {"not-abp-syntax": 1})

    def test_scriptlet_empty_slot_not_shifted(self):
        """空参数在 uBO 里是位置相关的 (中段空位 = 空字符串占位), 切分时
        不能把空 token 丢掉, 否则后续参数整体左移、语义静默改变。

        实测 uBO 解析器: `##+js(adjust-setTimeout, , , 0.02)` →
        `['adjust-setTimeout', '', '', '0.02']`; 若丢空位变成
        `##+js(adjust-setTimeout, 0.02)` → `['adjust-setTimeout', '0.02']`。
        """
        line = "b.com#%#//scriptlet('adjust-setTimeout', '', '', '0.02')"
        keep, st = dialects.to_ubo([line])
        self.assertEqual(keep, ["b.com##+js(adjust-setTimeout, , , 0.02)"])
        self.assertEqual((st.converted, st.kept), (1, 0))


class TestSnippetToUbo(unittest.TestCase):
    """`#$#snippetName args` 是 ABP 的 snippet (cheatsheet "Snippet filters"),
    uBO 无此机制 → 改写成 `##+js(name, args)`; 旧代码原样保留, 全量 2,874 条
    被 uBO 解析器判 error (死规则)。"""

    def test_snippet_to_js(self):
        out, st = dialects.to_ubo(["a.com#$#abort-on-property-read ads"])
        self.assertEqual(out, ["a.com##+js(abort-on-property-read, ads)"])
        self.assertEqual(st.converted, 1)

    def test_snippet_exception_to_js(self):
        out, _ = dialects.to_ubo(["a.com#@$#abort-on-property-read ads"])
        self.assertEqual(out, ["a.com#@#+js(abort-on-property-read, ads)"])

    def test_css_injection_still_kept_for_ubo(self):
        """`sel{decl}` 是 AdGuard CSS 注入, uBO 会内部转换 → 原样保留。"""
        line = "a.com#$#.ad { display: none }"
        self.assertEqual(dialects.to_ubo([line])[0], [line])

    def test_snippet_multi_domain(self):
        out, _ = dialects.to_ubo(
            ["1111.baidu.com,bdimg.com,tieba.com#$#abort-on-property-read "
             "Object.prototype.loadImage"])
        self.assertEqual(out, ["1111.baidu.com,bdimg.com,tieba.com##+js("
                               "abort-on-property-read, Object.prototype.loadImage)"])



class TestUboOfficialParserDrops(unittest.TestCase):
    """uBO 官方解析器 (src/js/static-filtering-parser.js, 2026-12-26 实测 86 条 error)
    判 error 的形态必须在 to_ubo 丢弃, 否则 ubo.txt 里躺着客户端不解析的死规则。"""

    def test_important_on_exception_dropped(self):
        keep, st = dialects.to_ubo(["@@||a.com^$important"])
        self.assertEqual(keep, [])
        self.assertIn("ubo-important-exception", st.reasons)

    def test_document_with_value_dropped(self):
        keep, st = dialects.to_ubo(["@@||a.com/x$subdocument,document=b.com"])
        self.assertEqual(keep, [])
        self.assertIn("ubo-document-value", st.reasons)

    def test_denyallow_without_domain_dropped(self):
        keep, st = dialects.to_ubo(["/^advert/$denyallow=sm.cn"])
        self.assertEqual(keep, [])
        self.assertIn("ubo-denyallow-without-domain", st.reasons)

    def test_denyallow_with_domain_kept(self):
        line = "/^advert/$denyallow=sm.cn,domain=example.com"
        keep, st = dialects.to_ubo([line])
        self.assertEqual(keep, [line])

    def test_matchcase_nonregex_dropped(self):
        keep, st = dialects.to_ubo(["||a.com/x.js$match-case"])
        self.assertEqual(keep, [])
        self.assertIn("ubo-nonregex-matchcase", st.reasons)

    def test_matchcase_regex_kept(self):
        line = "/ads\\d+/$match-case"
        keep, _ = dialects.to_ubo([line])
        self.assertEqual(keep, [line])

    def test_css_media_injection_dropped(self):
        line = "a.com#$#@media (max-width: 500px) { .ad { display: none !important; } }"
        keep, st = dialects.to_ubo([line])
        self.assertEqual(keep, [])
        self.assertIn("ubo-css-media", st.reasons)

    def test_css_injection_attr_media_kept(self):
        line = 'boxingscene.com#$#main > div.sticky[class*="@media"] { top: 0 !important; }'
        keep, _ = dialects.to_ubo([line])
        self.assertEqual(keep, [line])

    def test_matches_property_dropped(self):
        keep, st = dialects.to_ubo(["a.com##div:matches-property(offsetWidth=160)"])
        self.assertEqual(keep, [])
        self.assertIn("ubo-matches-property", st.reasons)

    def test_abp_pseudo_dropped(self):
        keep, st = dialects.to_ubo(["a.com##.x:-abp-contains(Gesponsert)"])
        self.assertEqual(keep, [])
        self.assertIn("ubo-abp-pseudo", st.reasons)

    def test_abp_contains_in_extended_rewritten(self):
        keep, _ = dialects.to_ubo(["a.com#?#.x:abp-contains(y)"])
        self.assertEqual(keep, ["a.com##.x:has-text(y)"])

    def test_junk_url_suffix_dropped(self):
        keep, st = dialects.to_ubo(["||a.com/x.js! url: https://example.com/list.txt"])
        self.assertEqual(keep, [])
        self.assertIn("upstream-junk", st.reasons)


if __name__ == "__main__":
    unittest.main()
