#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""离线覆盖率跑分: 用固定样本对照 all.txt, 输出确定性的评分 JSON。

这不是第三方实跑分数, 而是"该拦的是否还在拦、不该拦的是否被误伤"的回归体检。
每次更新后由 CI 执行; 失败只告警, 不阻断发布。

评分公式:
  score = must_block_hit × 0.4 + must_not_ok × 0.25 + proxy_hit × 0.1 + selector_hit × 0.25
"""
import argparse
import json
import os
import re
import sys

from html.parser import HTMLParser

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_EXPECT = os.path.join(HERE, "benchmarks", "expectations.json")


# ---------------------------------------------------------------------------
# 域名/修饰符/例外提取
# ---------------------------------------------------------------------------

def load_rules(path):
    """返回 (纯域名拦截, 带拦截修饰符的域名, 整域例外, 精确主机例外)。

    - 纯域名: ||d^ / ||d / ||d^|, 无修饰符。
    - 带修饰符: ||d^$..., 只收真正会拦截请求的规则;
      $removeparam / $cookie / $csp / $header / $rewrite 等
      不改变是否拦截的修饰符不能算命中。
    - 整域例外: @@||d^ (无修饰符 / $all / $important), 含子域。
    - 精确例外: @@|d^| (无修饰符 / $important), 只放行该主机。
    """
    pure, mod, exc, exact = set(), set(), set(), set()
    pure_imp, exact_imp = set(), set()
    non_block = {
        "removeparam", "cookie", "csp", "header", "removeheader",
        "badfilter", "rewrite", "replace", "uritransform", "permissions", "jsinject",
        "urlblock", "specifichide", "shide", "generichide", "ghide",
        "elemhide", "ehide", "genericblock",
    }
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith(("!", "[Adblock", "#")):
                continue
            if line.startswith("@@"):
                # `@@||d$important` / `@@||d^|` 与 `@@||d^` 同为整域例外;
                # 只认带 `^` 的写法会漏掉这两种合法形式。
                m = re.match(r"^@@\|\|([a-z0-9.-]+)\^?\|?(\$.*)?$", line, re.I)
                if m:
                    mods = {t.strip().lower()
                            for t in (m.group(2) or "").lstrip("$").split(",")
                            if t.strip()}
                    if not mods or mods <= {"all", "important"}:
                        exc.add(m.group(1).lower())
                    continue
                m = re.match(r"^@@\|([a-z0-9.-]+)\^?\|?(\$.*)?$", line, re.I)
                if m:
                    mods = {t.strip().lower()
                            for t in (m.group(2) or "").lstrip("$").split(",")
                            if t.strip()}
                    if not mods or mods <= {"important"}:
                        d = m.group(1).lower()
                        exact.add(d)
                        if "important" in mods:
                            exact_imp.add(d)
                continue
            # `||d$mods` (不带 ^) 同样是合法规则; 漏掉会把整域 $important
            # 拦截当成未命中 (产物里现有 315 条这种写法)。
            m = re.match(r"^\|\|([a-z0-9.-]+)\^?\|?(\$.*)$", line, re.I)
            if m:
                keys = {t.split("=", 1)[0].lstrip("~").strip().lower()
                        for t in m.group(2).lstrip("$").split(",") if t.strip()}
                # $badfilter 规则本身不拦截; 即使带类型修饰符 (如
                # $script,badfilter) 也只是取消别的规则, 不能算作命中。
                if "badfilter" in keys:
                    continue
                # 只要含 $removeparam/$csp 等非拦截修饰符, 这条规则就不是
                # 拦截规则 (即使同时写了 $script 之类的类型收窄)。
                if keys & non_block:
                    continue
                # 只有 $important / $all (且没有 domain=/类型收窄) 等价于
                # “整域所有请求都拦”; 带 $script 等类型的是窄规则。
                if not keys or keys <= {"important", "all"}:
                    d = m.group(1).lower()
                    pure.add(d)
                    if "important" in keys:
                        pure_imp.add(d)
                else:
                    mod.add(m.group(1).lower())
                continue
            m = re.match(r"^\|\|([a-z0-9.-]+)\^?\|?$", line, re.I)
            if m:
                pure.add(m.group(1).lower())
    # 非 important 的精确例外压不过 $important 拦截 (与 merge_filters
    # DNS 优先级一致); 否则这里会误判为"未拦"。
    exact = {d for d in exact if d not in pure_imp or d in exact_imp}
    return pure, mod, exc, exact

def _suffixes(domain):
    """自身及各级上级域, 从最长到最短 (不含单标签 TLD)。"""
    parts = domain.lower().split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]


def is_blocked_any(domain, pure, mod, exc, exact=()):
    """同 is_blocked, 但带拦截修饰符的域名规则也算命中。

    exc 是整域例外 (含子域); exact 是精确主机例外 (只放行该主机)。
    """
    d = domain.lower()
    if d in exact:
        return False
    suffixes = _suffixes(d)
    # 例外优先: 任一上级域在例外集中即放行, 与 merge_filters._excepted 一致
    if any(s in exc for s in suffixes):
        return False
    return any(s in pure or s in mod for s in suffixes)


def is_blocked(domain, pure, exc, exact=()):
    """||d^ 会连带拦截子域: 自身或任一上级域命中即视为已拦; 例外同理。"""
    d = domain.lower()
    if d in exact:
        return False
    suffixes = _suffixes(d)
    if any(s in exc for s in suffixes):
        return False
    return any(s in pure for s in suffixes)


# ---------------------------------------------------------------------------
# DOM 选择器匹配 (最小实现, 与 tests/test_adblock_tester.py 保持一致)
# ---------------------------------------------------------------------------

class _TagCollector(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))

    def handle_startendtag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def _parse_css_sel(selector):
    """分解成 (tag, classes, attr_exprs)。只覆盖 .class / #id / [attr=/!=~=^=$=*=/]
    / 标签 等最常见的 ABP 选择器语法, 忽略 :has() :not() 等进程式扩展 ——
    benchmark 只验证基础命中, 进程式已由 test_adblock_tester 单独覆盖。"""
    m = re.match(r"^([\w-]+)?((?:[.#][\w-]+)*)((?:\[[^\]]+\])*)$", selector)
    if not m:
        return None
    # #id 保留 # 前缀供 _sel_matches 区分, .class 去掉点
    tokens = re.findall(r"([.#][\w-]+)", m.group(2) or "")
    return (m.group(1),
            [t[1:] if t.startswith(".") else t for t in tokens],
            re.findall(r"\[([^\]]+)\]", m.group(3) or ""))


def _match_attr_expr(attrs, expr):
    """[attr] / [attr=v] / [attr*=v] / [attr^=v] / [attr$=v] 的最小实现。"""
    for op in ("*=", "^=", "$=", "~=", "|=", "="):
        if op in expr:
            k, v = [x.strip().strip('"').strip("'") for x in expr.split(op, 1)]
            break
    else:
        # 只有 key —— 存在性判断
        return expr in attrs
    val = attrs.get(k)
    if val is None:
        return False
    if op == "=":
        return val == v
    if op == "*=":
        return v in val
    if op == "^=":
        return val.startswith(v)
    if op == "$=":
        return val.endswith(v)
    if op == "~=":
        return v in val.split()
    if op == "|=":
        return val == v or val.startswith(v + "-")
    return False


def _sel_matches(tag, attrs, parsed):
    stag, classes, attrs_exprs = parsed
    if stag and tag != stag:
        return False
    for c in classes:
        if c.startswith("#"):
            if attrs.get("id") != c[1:]:
                return False
        else:
            if c not in (attrs.get("class") or "").split():
                return False
    for e in attrs_exprs:
        if not _match_attr_expr(attrs, e):
            return False
    return True


def parse_snapshot(path):
    """加载 HTML 快照返回 [(tag, attr_dict), ...]。"""
    with open(path, encoding="utf-8", errors="replace") as f:
        html = f.read()
    col = _TagCollector()
    col.feed(html)
    return col.tags


def selector_hit_count(snapshot_tags, selector):
    parsed = _parse_css_sel(selector)
    if parsed is None:
        return -1  # 选择器语法不可解析
    n = 0
    for tag, d in snapshot_tags:
        if _sel_matches(tag, d, parsed):
            n += 1
    return n


# ---------------------------------------------------------------------------
# 主评估
# ---------------------------------------------------------------------------

def _rate(hit, total):
    return round(hit * 100.0 / total, 1) if total else 0.0


def evaluate(all_path, expect_path=DEFAULT_EXPECT, snapshot=None):
    pure, mod, exc, exact = load_rules(all_path)
    errors = []
    with open(expect_path, encoding="utf-8") as f:
        exp = json.load(f)

    must_block = [d.lower() for d in exp.get("must_block", [])]
    must_not = [d.lower() for d in exp.get("must_not_block", [])]
    blocked = [d for d in must_block
               if is_blocked_any(d, pure, mod, exc, exact)]
    # 安全率只统计“整域拦截”; 路径/类型/domain= 的窄规则不算整域误伤。
    false_pos = [d for d in must_not if is_blocked(d, pure, exc, exact)]

    proxy_total = proxy_hit = 0
    snapshot_json = exp.get("proxy_snapshot")
    if snapshot_json:
        snap = os.path.join(HERE, snapshot_json)
        if os.path.exists(snap):
            with open(snap, encoding="utf-8") as f:
                cases = [d.lower() for _, d in json.load(f)]
            exclude = {d.lower() for d in exp.get("proxy_exclude", [])}
            targets = [d for d in cases if d not in exclude]
            proxy_total = len(targets)
            proxy_hit = sum(1 for d in targets
                            if is_blocked_any(d, pure, mod, exc, exact))
        else:
            errors.append("proxy_snapshot 不存在: " + snap)

    block_rate = _rate(len(blocked), len(must_block))
    safe_rate = _rate(len(must_not) - len(false_pos), len(must_not))
    proxy_rate = _rate(proxy_hit, proxy_total)

    # --- 元素隐藏选择器断言 (P3 新增) ---
    selector_hits = selector_total = 0
    selector_results = []
    snap_tags = None
    selector_rules = exp.get("must_block_selectors", [])
    snap_path = snapshot or exp.get("snapshot")
    if selector_rules and snap_path:
        full = os.path.join(HERE, snap_path) if not os.path.isabs(snap_path) else snap_path
        if not os.path.exists(full):
            errors.append("selector snapshot 不存在: " + full)
        if os.path.exists(full):
            snap_tags = parse_snapshot(full)
            for item in selector_rules:
                sel = item["selector"]
                expected_min = item.get("expect_min", 1)
                got = selector_hit_count(snap_tags, sel)
                selector_total += 1
                if got < 0:
                    errors.append("选择器无法解析: " + sel)
                if got >= expected_min:
                    selector_hits += 1
                    selector_results.append({"selector": sel,
                                             "got": got,
                                             "expect_min": expected_min,
                                             "ok": True})
                else:
                    selector_results.append({"selector": sel,
                                             "got": got,
                                             "expect_min": expected_min,
                                             "ok": False})
    selector_rate = _rate(selector_hits, selector_total)

    # 加权总分: 域名拦截 0.4 + 域名安全 0.25 + proxy 0.1 + 选择器命中 0.25
    score = round(block_rate * 0.4 + safe_rate * 0.25
                  + proxy_rate * 0.1 + selector_rate * 0.25, 1)

    return {
        "score": score,
        "coverage": {
            "rate": block_rate,
            "hit": len(blocked),
            "total": len(must_block),
            "missing": [d for d in must_block if d not in blocked],
        },
        "safety": {
            "rate": safe_rate,
            "false_positives": false_pos,
            "total": len(must_not),
        },
        "proxy_missed": {
            "rate": proxy_rate,
            "hit": proxy_hit,
            "total": proxy_total,
        },
        "selectors": {
            "rate": selector_rate,
            "hit": selector_hits,
            "total": selector_total,
            "miss": [r for r in selector_results if not r["ok"]],
            "all": selector_results,
        },
        "errors": errors,
        "rules": {
            "pure_domains": len(pure),
            "modifier_domains": len(mod),
            "exceptions": len(exc),
        },
    }


def main(argv=None):
    ap = argparse.ArgumentParser(prog="benchmark", description="离线覆盖率跑分")
    ap.add_argument("--all", default=os.path.join(HERE, "output", "all.txt"))
    ap.add_argument("--expectations", default=DEFAULT_EXPECT)
    ap.add_argument("--snapshot", default=None,
                    help="HTML 快照路径 (默认从 expectations.snapshot 取)")
    ap.add_argument("--out", default=None, help="结果 JSON 路径 (默认只打印)")
    args = ap.parse_args(argv)

    result = evaluate(args.all, args.expectations, snapshot=args.snapshot)
    text = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True)
    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    print(text)
    return 1 if result.get("errors") else 0


if __name__ == "__main__":
    sys.exit(main())
