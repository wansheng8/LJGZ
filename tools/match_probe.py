#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""匹配回归探针: 用策划的正/负样本验证发布前规则集的最终判定。

对应质量门禁矩阵中的"匹配回归门禁" (write_outputs 之后、Pages 发布之前)。
覆盖四类语义:

  1. 域名锚定 + 子域继承: `||doubleclick.net^` 必须命中 ad.doubleclick.net
  2. 例外规则: `@@||d^$document` 只放行该域, 不放行其它子域
  3. URL 模式: `||d^/banner/*`、`/ads.js`、`^*track^*`、`/regex/`
  4. 页面层: `host##.ad`、`##.ad`(通用)、`host##+js(name)`

语法依据 (官方原文):
  · `^` "separator character is any character, but a letter, a digit, or one
    of the following: `_` `-` `.` `%`. The end of the address is also
    accepted as separator." —— AdGuard Knowledge Base, `ag.html:220`
  · `||` "Domain name anchor — The following text must be the domain name of
    the address." / `*` "Wildcard character — This stands for any number of
    characters." / `^` "The address must either end here or a separator
    character like ? or / has to follow." —— ABP help, `abp2.html:1043-1106`

数据集格式 (tests/data/regressions.tsv)::

    # 注释
    <url> <TAB> <资源类型> <TAB> <block|allow> [<TAB> 备注]
    <url> :: <selector>  <TAB> cosmetic  <TAB> <block|allow> [<TAB> 备注]
    <url> :: <scriptlet> <TAB> scriptlet <TAB> <block|allow> [<TAB> 备注]

`cosmetic` / `scriptlet` 样本用 ` :: ` 把 URL 与选择器/脚本名分开。这两类
只验证"产物里确实有(或确实没有)对应的页面层规则, 且 host 归属正确",
不做 CSS 求值 —— 离线无法判断元素是否真的隐藏在页面上。

用法::

    python tools/match_probe.py output/all.txt tests/data/regressions.tsv
退出码: 0 全部命中; 1 存在误判; 2 输入/IO 错误。
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from urllib.parse import urlsplit

_DOMAIN_RULE = re.compile(r"^\|\|([a-z0-9.-]+)\^?(?:\$(.*))?$", re.IGNORECASE)

# 资源类型别名 (uBO/ABP 常见写法)
_ALIAS = {
    "doc": "document",
    "xhr": "xmlhttprequest",
    "frame": "subdocument",
    "iframe": "subdocument",
}
_TYPES = {
    "script", "image", "stylesheet", "object", "subdocument",
    "xmlhttprequest", "websocket", "webrtc", "ping", "beacon", "other",
    "document", "font", "media", "popup", "popunder",
}
# 可离线判定的修饰符: 资源类型 + 优先级/来源, 其余 (=值/stealth/csp/…)
# 一律跳过, 避免把无法求值的语义误当成简单域名拦截。
_EVAL_MODS = _TYPES | {"all", "important", "third-party", "3p",
                       "first-party", "1p"}

# `^` 的官方定义见模块 docstring。注意 `.` `%` `-` `_` 不算分隔符,
# 所以 `||example.com^` 不能命中 `https://example.com.evil.com/`。
_SEP_CLASS = r"[^A-Za-z0-9_.%\-]"
_SEP_TAIL = "(?:" + _SEP_CLASS + "|$)"

# URL 规则预筛: 每条规则提取若干字面 4-gram, 样本按自身 4-gram 反查候选。
# 没有这一步, 120 样本 × 数十万规则的正则扫描要几分钟。
_GRAM_N = 4
_MAX_GRAMS = 8

_COSMETIC_RE = re.compile(r"^(?P<host>[^#]*)#(?P<sep>@?[?%$]?)#(?P<body>.*)$")
_JSN = re.compile(r"^\+js\(\s*([A-Za-z0-9_-]+)")
_AG_SCRIPTLET = re.compile(r"^//scriptlet\(\s*['\"]([^'\"]+)['\"]")


def _norm_type(t: str) -> str:
    t = t.strip().lower()
    return _ALIAS.get(t, t)


def _tokens(mods: str):
    return [t.strip() for t in mods.split(",") if t.strip()]


def _mod_keys(mods: str):
    return {t.lstrip("~").strip().lower() for t in _tokens(mods.lower())}


def _split_rule(line: str):
    """返回 (is_exception, host, modifiers) —— 仅域名锚定规则。"""
    exc = line.startswith("@@")
    body = line[2:] if exc else line
    m = _DOMAIN_RULE.match(body)
    if not m:
        return None
    host = m.group(1).lower().strip(".")
    if not host or "*" in host:
        return None
    mods = (m.group(2) or "").strip()
    toks = _tokens(mods.lower())
    if any("=" in t for t in toks):
        return None
    if not _mod_keys(mods) <= _EVAL_MODS:
        return None
    return exc, host, mods


def _split_url_rule(line: str):
    """返回 (is_exception, pattern, modifiers) —— 非域名锚定的 URL 模式规则。"""
    exc = line.startswith("@@")
    body = line[2:] if exc else line
    if not body or body.startswith(("#", "!", "[")):
        return None
    # 域名锚定交给 _split_rule (走 host 快表)
    if body.startswith("||"):
        m = _DOMAIN_RULE.match(body)
        if m:
            return None
    mods = ""
    if "$" in body:
        # 只切最后一个 $ 之后且看起来像修饰符的部分, 避免误切 URL 里的 $
        head, _, tail = body.rpartition("$")
        toks = _tokens(tail.lower())
        if toks and _mod_keys(tail) <= _EVAL_MODS and all(
                re.fullmatch(r"~?[a-z0-9-]+", t.lstrip("~")) for t in toks):
            body, mods = head, tail
    if not body or len(body) > 200:
        return None
    return exc, body, mods


def _url_regex(pattern: str):
    """ABP URL 模式 → 正则; 无法确定编译时返回 None。"""
    s = pattern
    head = ""
    if s.startswith("||"):
        s = s[2:]
        # 域名锚定: scheme:// + 任意子域前缀
        head = r"^[a-z][a-z0-9+.\-]*:(?://)?(?:[^/?#]*\.)?"
    elif s.startswith("|"):
        s = s[1:]
        head = "^"
    tail = ""
    if s.endswith("|"):
        s = s[:-1]
        tail = "$"
    if not s:
        return None
    parts = []
    for ch in s:
        if ch == "*":
            parts.append(".*")
        elif ch == "^":
            parts.append(_SEP_TAIL)
        else:
            parts.append(re.escape(ch))
    try:
        return re.compile(head + "".join(parts) + tail, re.IGNORECASE)
    except re.error:
        return None


def _grams(pattern: str):
    """从模式里提取字面 4-gram (被 * / ^ 切开的片段)。"""
    out = set()
    for frag in re.split(r"[*^|]", pattern):
        low = frag.lower()
        for i in range(len(low) - _GRAM_N + 1):
            out.add(low[i:i + _GRAM_N])
            if len(out) >= _MAX_GRAMS:
                return out
    return out


def _applies(mods: str, rtype: str) -> bool:
    """修饰符集合是否作用于该资源类型 (只处理已通过 _split_* 的规则)。"""
    included, excluded = set(), set()
    for t in _tokens(mods.lower()):
        neg = t.startswith("~")
        key = _norm_type(t.lstrip("~"))
        # important / third-party 等不是资源类型, 不能收窄适用类型
        if key == "all" or key not in _TYPES:
            continue
        (excluded if neg else included).add(key)
    rtype = _norm_type(rtype)
    if rtype in excluded:
        return False
    if not included:
        return True
    if "all" in included:
        return True
    return rtype in included


class RuleSet:
    """发布产物里的可评估规则集 (网络层 + 页面层)。"""

    def __init__(self):
        self.dom_blocks = {}         # host -> [(mods, important)]
        self.dom_exceptions = {}
        self._u_rules = []           # (regex, exc, mods, important)
        self._gram = {}              # 4gram -> [idx]
        self._gramless = []          # 无可用 gram 的 URL 规则 idx
        self.css = {}                # host -> set(selector); "" = 通用
        self.css_exc = {}
        self.js = {}                 # host -> set(scriptlet 名)
        self.js_exc = {}
        self.rules = 0               # 可评估网络规则数
        self.cosmetic_rules = 0

    # -- 载入 -----------------------------------------------------------------
    def load(self, path: str) -> "RuleSet":
        try:
            with open(path, "r", encoding="utf-8-sig") as fh:
                lines = fh.readlines()
        except UnicodeDecodeError:
            with open(path, "r", encoding="latin-1") as fh:
                lines = fh.readlines()
        for line in lines:
            s = line.strip()
            if not s or s.startswith(("!", "[")):
                continue
            # 页面层规则优先: `##.ad` 这类通用规则本身以 # 开头, 不能先用
            # "以 # 开头 = 跳过" 过滤掉 (那会静默丢掉所有通用元素隐藏规则)。
            if "#" in s and self._load_cosmetic(s):
                continue
            parsed = _split_rule(s)
            if parsed:
                exc, host, mods = parsed
                self.rules += 1
                imp = "important" in _mod_keys(mods)
                table = self.dom_exceptions if exc else self.dom_blocks
                table.setdefault(host, []).append((mods, imp))
                continue
            uparsed = _split_url_rule(s)
            if not uparsed:
                continue
            exc, pattern, mods = uparsed
            regex = _url_regex(pattern)
            if regex is None:
                continue
            self.rules += 1
            idx = len(self._u_rules)
            self._u_rules.append(
                (regex, exc, mods, "important" in _mod_keys(mods)))
            grams = _grams(pattern)
            if not grams:
                self._gramless.append(idx)
            for g in grams:
                self._gram.setdefault(g, []).append(idx)
        return self

    def _load_cosmetic(self, s: str) -> bool:
        """页面层规则: `host##sel` / `##sel` / `host##+js(name)` / `#%#//scriptlet`。"""
        m = _COSMETIC_RE.match(s)
        if not m:
            return False
        host = m.group("host").strip().lower()
        if "*" in host or "~" in host or "," in host:
            return False              # 多域/排除域: 暂不建模
        sep = m.group("sep") or ""
        body = m.group("body").strip()
        if not body:
            return False
        exc = sep.startswith("@")
        scriptlet = None
        js = _JSN.match(body) or _AG_SCRIPTLET.match(body)
        if js:
            scriptlet = js.group(1)
        elif body.startswith("//scriptlet("):
            return True               # 参数无法解析, 不建模但已消费
        if scriptlet:
            table = self.js_exc if exc else self.js
            table.setdefault(host, set()).add(scriptlet)
            self.cosmetic_rules += 1
            return True
        if sep.startswith("%") or sep.startswith("$"):
            return True               # 裸 JS / CSS 注入: 不建模
        table = self.css_exc if exc else self.css
        table.setdefault(host, set()).add(body)
        self.cosmetic_rules += 1
        return True

    # -- 判定 -----------------------------------------------------------------
    @staticmethod
    def _match_host(host: str, table: dict, rtype: str):
        """沿域名后缀向上查找, 返回 (命中, important)。"""
        parts = host.split(".")
        hit, imp = False, False
        for k in range(len(parts)):
            suffix = ".".join(parts[k:])
            for mods, is_imp in table.get(suffix, ()):
                if _applies(mods, rtype):
                    hit = True
                    imp = imp or is_imp
        return hit, imp

    def _match_url(self, url: str, rtype: str, want_exc: bool):
        low = url.lower()
        idxs = set(self._gramless)
        for i in range(len(low) - _GRAM_N + 1):
            bucket = self._gram.get(low[i:i + _GRAM_N])
            if bucket:
                idxs.update(bucket)
        hit, imp = False, False
        for idx in idxs:
            regex, exc, mods, is_imp = self._u_rules[idx]
            if exc != want_exc or not _applies(mods, rtype):
                continue
            if regex.search(url):
                hit = True
                imp = imp or is_imp
        return hit, imp

    def verdict(self, url: str, rtype: str = "document") -> str:
        host = (urlsplit(url).hostname or "").lower().strip(".")
        if not host:
            return "allow"
        d_b, d_b_imp = self._match_host(host, self.dom_blocks, rtype)
        d_e, d_e_imp = self._match_host(host, self.dom_exceptions, rtype)
        u_b, u_b_imp = self._match_url(url, rtype, False)
        u_e, u_e_imp = self._match_url(url, rtype, True)
        blocked, b_imp = d_b or u_b, (d_b and d_b_imp) or (u_b and u_b_imp)
        allowed, e_imp = d_e or u_e, (d_e and d_e_imp) or (u_e and u_e_imp)
        if allowed and e_imp:
            return "allow"          # important 例外压过 important 拦截
        if blocked and b_imp:
            return "block"
        if allowed:
            return "allow"
        return "block" if blocked else "allow"

    def _host_chain(self, host: str):
        if not host:
            return []
        parts = host.split(".")
        return [".".join(parts[k:]) for k in range(len(parts))]

    def cosmetic_verdict(self, url: str, selector: str) -> str:
        host = (urlsplit(url).hostname or "").lower().strip(".")
        chain = self._host_chain(host)
        present = any(selector in self.css.get(h, ()) for h in chain)
        present = present or selector in self.css.get("", ())
        removed = any(selector in self.css_exc.get(h, ()) for h in chain)
        return "block" if (present and not removed) else "allow"

    def scriptlet_verdict(self, url: str, name: str) -> str:
        host = (urlsplit(url).hostname or "").lower().strip(".")
        chain = self._host_chain(host)
        present = any(name in self.js.get(h, ()) for h in chain)
        removed = any(name in self.js_exc.get(h, ()) for h in chain)
        return "block" if (present and not removed) else "allow"


def _load_dataset(path: str):
    samples = []
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            lines = fh.readlines()
    except OSError as exc:
        raise SystemExit("无法读取 %s: %s" % (path, exc))
    for lineno, line in enumerate(lines, 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        cols = [c.strip() for c in s.split("\t")]
        if len(cols) < 3:
            raise SystemExit("%s:%d: 需要 <url>\\t<type>\\t<block|allow>"
                             % (path, lineno))
        target, rtype, expected = cols[0], cols[1].lower(), cols[2].lower()
        if expected not in ("block", "allow"):
            raise SystemExit("%s:%d: expected 必须是 block 或 allow"
                             % (path, lineno))
        samples.append((lineno, target, rtype, expected,
                        cols[3] if len(cols) > 3 else ""))
    return samples


def _evaluate(rules: RuleSet, target: str, rtype: str) -> str:
    if rtype in ("cosmetic", "css"):
        url, _, selector = target.partition(" :: ")
        return rules.cosmetic_verdict(url.strip(), selector.strip())
    if rtype in ("scriptlet", "js"):
        url, _, name = target.partition(" :: ")
        return rules.scriptlet_verdict(url.strip(), name.strip())
    return rules.verdict(target, rtype)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="匹配回归探针 (网络层 + 页面层)")
    ap.add_argument("rules", help="产物规则文件 (如 output/all.txt)")
    ap.add_argument("dataset", help="回归数据集 (TSV)")
    ap.add_argument("--json", dest="json_path", help="把结果写入 JSON")
    args = ap.parse_args(argv)

    try:
        rules = RuleSet().load(args.rules)
    except OSError as exc:
        raise SystemExit("无法读取 %s: %s" % (args.rules, exc))
    samples = _load_dataset(args.dataset)
    failures = []
    for lineno, target, rtype, expected, note in samples:
        got = _evaluate(rules, target, rtype)
        if got != expected:
            failures.append({
                "line": lineno, "url": target, "type": rtype,
                "expected": expected, "got": got, "note": note,
            })

    print("匹配回归: %d 样本 | 通过 %d | 失败 %d | "
          "可评估网络规则 %d | 页面层规则 %d"
          % (len(samples), len(samples) - len(failures),
             len(failures), rules.rules, rules.cosmetic_rules))
    for f in failures:
        print("  [fail] %s (%s): 期望 %s, 实际 %s — %s"
              % (f["url"], f["type"], f["expected"], f["got"], f["note"]))
    if args.json_path:
        with open(args.json_path, "w", encoding="utf-8") as fh:
            json.dump({"rules": args.rules, "samples": len(samples),
                       "evaluable_rules": rules.rules,
                       "cosmetic_rules": rules.cosmetic_rules,
                       "failures": failures}, fh, ensure_ascii=False, indent=2)
        print("JSON 已写入 " + args.json_path)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
