#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""匹配回归探针: 用策划的正/负样本验证发布前规则集的最终判定。

对应质量门禁矩阵中的"匹配回归门禁" (write_outputs 之后、Pages 发布之前)。
探针只模拟域名锚定规则 (`||d^`) 与例外 (`@@||d^`), 覆盖三类语义:

  · 域名锚定 + 子域继承: `||doubleclick.net^` 必须命中 ad.doubleclick.net;
  · 例外规则: `@@||d^$document` 只放行该域, 不放行其它子域;
  · $important: important 拦截压过普通例外, important 例外压过 important 拦截。

带 `=值`、`$stealth`、`$generichide` 等无法离线判定的修饰符一律跳过
(保守: 不把未知语义当成拦截/放行), 样本也应避开这类规则。

数据集格式 (tests/data/regressions.tsv):
    # 注释
    <url> <TAB> <资源类型> <TAB> <block|allow> [<TAB> 备注]
资源类型: document / script / image / stylesheet / xmlhttprequest / subdocument …

用法:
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


def _norm_type(t: str) -> str:
    t = t.strip().lower()
    return _ALIAS.get(t, t)


def _tokens(mods: str):
    return [t.strip() for t in mods.split(",") if t.strip()]


def _split_rule(line: str):
    """返回 (is_exception, host, modifiers) 或 None (非域名锚定/不可判定)。"""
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
    keys = {t.lstrip("~") for t in toks}
    if not keys <= _EVAL_MODS:
        return None
    return exc, host, mods


def _applies(mods: str, rtype: str) -> bool:
    """修饰符集合是否作用于该资源类型 (只处理已通过 _split_rule 的规则)。"""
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
    """域名锚定规则集: host → [(modifiers, important)]。"""

    def __init__(self):
        self.blocks = {}         # host -> [(mods, important)]
        self.exceptions = {}     # host -> [(mods, important)]
        self.rules = 0           # 成功载入的可评估域名规则数

    def load(self, path: str) -> "RuleSet":
        try:
            with open(path, "r", encoding="utf-8-sig") as fh:
                lines = fh.readlines()
        except UnicodeDecodeError:
            with open(path, "r", encoding="latin-1") as fh:
                lines = fh.readlines()
        for line in lines:
            s = line.strip()
            if not s or s.startswith(("!", "[", "#")):
                continue
            parsed = _split_rule(s)
            if not parsed:
                continue
            exc, host, mods = parsed
            self.rules += 1
            imp = "important" in {t.lstrip("~") for t in _tokens(mods.lower())}
            table = self.exceptions if exc else self.blocks
            table.setdefault(host, []).append((mods, imp))
        return self

    @staticmethod
    def _match(host: str, table: dict, rtype: str):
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

    def verdict(self, url: str, rtype: str = "document") -> str:
        host = (urlsplit(url).hostname or "").lower().strip(".")
        if not host:
            return "allow"
        blocked, b_imp = self._match(host, self.blocks, rtype)
        allowed, e_imp = self._match(host, self.exceptions, rtype)
        if allowed and e_imp:
            return "allow"          # important 例外压过 important 拦截
        if blocked and b_imp:
            return "block"
        if allowed:
            return "allow"
        return "block" if blocked else "allow"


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
        url, rtype, expected = cols[0], cols[1].lower(), cols[2].lower()
        if expected not in ("block", "allow"):
            raise SystemExit("%s:%d: expected 必须是 block 或 allow"
                             % (path, lineno))
        samples.append((lineno, url, rtype, expected,
                        cols[3] if len(cols) > 3 else ""))
    return samples


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="域名锚定匹配回归探针")
    ap.add_argument("rules", help="产物规则文件 (如 output/all.txt)")
    ap.add_argument("dataset", help="回归数据集 (TSV)")
    ap.add_argument("--json", dest="json_path", help="把结果写入 JSON")
    args = ap.parse_args(argv)

    rules = RuleSet().load(args.rules)
    samples = _load_dataset(args.dataset)
    failures = []
    for lineno, url, rtype, expected, note in samples:
        got = rules.verdict(url, rtype)
        if got != expected:
            failures.append({
                "line": lineno, "url": url, "type": rtype,
                "expected": expected, "got": got, "note": note,
            })

    print("匹配回归: %d 样本 | 通过 %d | 失败 %d | 可评估域名规则 %d"
          % (len(samples), len(samples) - len(failures),
             len(failures), rules.rules))
    for f in failures:
        print("  [fail] %s (%s): 期望 %s, 实际 %s — %s"
              % (f["url"], f["type"], f["expected"], f["got"], f["note"]))
    if args.json_path:
        with open(args.json_path, "w", encoding="utf-8") as fh:
            json.dump({"rules": args.rules, "samples": len(samples),
                       "failures": failures}, fh, ensure_ascii=False, indent=2)
        print("JSON 已写入 " + args.json_path)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
