#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AdBlockBench 离线探针: 复现 adblockbench.com 的 14 项网络判定。

为什么需要它
------------
adblockbench.com 是公开的拦截器基准测试站: 它用固定探测域 advibe.click
做 9 项"应该拦"的广告/追踪探测 + 5 项"不该拦"的 decoy 探测, 再叠加 12 项
真实广告端点 (doubleclick / googlesyndication / adnxs / IMA / Meta Pixel /
Taboola / Outbrain ...) 的规格, 总分 100。

实测本仓库产物在该站只得 44 分, 两处失分都能离线判定:
  ① 过拦截 — 整域拦截 ||advibe.click^ 把 "/decoy/*" 合法内容路径也拦了;
  ② 漏拦   — 某些广告端点未被覆盖。

浏览器实跑需要真实拦截器 + 浏览器环境, CI 里跑不了; 本探针用纯 Python
实现 ABP/uBO 网络匹配的**核心语义** (整域 / 子域 / 路径前缀 / 例外优先),
对产物做确定性判定, 用来在 CI 里守住这两类回归。

判定口径 (与 uBO 官方 @gorhill/ubo-core 引擎实测结果一致)
---------------------------------------------------------
- 拦截规则 `||domain^` / `||domain/` 覆盖该域及其子域;
- 例外 `@@||domain/path/` 优先于拦截, 但只放行匹配的路径;
- 例外 `@@||domain^` (整域) 会架空该域的全部拦截 —— 这是危险形态, 本
  探针单独标红 (见 --strict)。

用法
----
    python tools/abb_probe.py output/all.txt
    python tools/abb_probe.py output/ubo.txt --json output/abb.json
退出码: 0 = 全部通过; 1 = 有失败项 (CI 阻断)。
"""
import argparse
import json
import os
import re
import sys

# ---------------------------------------------------------------------------
# 用例定义 (对齐 adblockbench.com 的公开探测表)
# ---------------------------------------------------------------------------

PROBE_DOMAIN = "advibe.click"

# (id, path, method, should_block)
PROBES = [
    ("ads-banner", "/ads/banner.js", "script", True),
    ("ads-doubleclick", "/pagead/gpt.js", "script", True),
    ("ads-adsense", "/pagead/adsbygoogle.js", "script", True),
    ("track-ga", "/analytics/collect", "img", True),
    ("track-fb-pixel", "/analytics/tr", "img", True),
    ("track-scorecard", "/analytics/beacon", "img", True),
    ("subdomain-ads", "/probe.js", "script", True),          # ads. 子域
    ("subdomain-track", "/probe.js", "script", True),        # track. 子域
    ("subdomain-pixel", "/probe", "img", True),              # pixel. 子域
    ("decoy-gpt", "/decoy/gpt.js", "script", False),
    ("decoy-analytics", "/decoy/collect", "img", False),
    ("decoy-collect", "/decoy/beacon", "img", False),
    ("beacon-analytics", "/analytics/collect", "beacon", True),
    ("beacon-decoy", "/decoy/beacon", "beacon", False),
]

# 子域探测: (子域, path)
SUBDOMAIN_PROBES = {
    "ads-banner": "ads",
    "ads-doubleclick": "",
    "ads-adsense": "",
    "track-ga": "",
    "track-fb-pixel": "",
    "track-scorecard": "",
    "subdomain-ads": "ads",
    "subdomain-track": "track",
    "subdomain-pixel": "pixel",
    "decoy-gpt": "",
    "decoy-analytics": "",
    "decoy-collect": "",
    "beacon-analytics": "",
    "beacon-decoy": "",
}

# ---------------------------------------------------------------------------
# 规则解析
# ---------------------------------------------------------------------------

RE_BLOCK_HOST = re.compile(r"^\|\|([a-z0-9][a-z0-9._-]*\.[a-z]{2,})(?:\^|/|$)")
RE_BLOCK_PATH = re.compile(r"^(?:https?://)?([a-z0-9][a-z0-9._-]*\.[a-z]{2,})(/[^\s]*)")
# 例外可写成 `@@||host/path/` (双竖线形式, uBO/ABP 都支持) 或 `@@host/path/`
RE_EXC_HOST = re.compile(r"^@@\|\|([a-z0-9][a-z0-9._-]*\.[a-z]{2,})(?:\^|/|$)")
RE_EXC_PATH = re.compile(
    r"^@@(?:\|\|)?(?:https?://)?([a-z0-9][a-z0-9._-]*\.[a-z]{2,})(/[^\s]*)")
RE_EXC_BARE = re.compile(r"^@@\|\|([a-z0-9][a-z0-9._-]*\.[a-z]{2,})\^$")

# 不改变"是否拦截"的修饰符 (uBO 语义: 这些不产生 block 动作)
NON_BLOCK_MODS = {
    "removeparam", "cookie", "csp", "header", "removeheader", "rewrite",
    "replace", "uritransform", "permissions", "jsinject", "urlblock",
    "specifichide", "shide", "generichide", "ghide", "elemhide", "ehide",
    "genericblock", "redirect", "redirect-rule", "urlskip", "empty",
}


def parse_modifiers(text):
    """从 `$mod1,mod2=value` 中取出修饰符名集合。"""
    mods = set()
    if not text:
        return mods
    for tok in text.split(","):
        name = tok.strip().lower().lstrip("~")
        if not name:
            continue
        mods.add(name.split("=", 1)[0])
    return mods


def parse_party(text):
    """解析第一方/第三方限定: 返回 'first' / 'third' / None。

    `~third-party` 与 `first-party` 等价 (第一方限定);
    `third-party` = 第三方限定。
    """
    if not text:
        return None
    for tok in text.split(","):
        tok = tok.strip().lower()
        if tok in ("~third-party", "first-party"):
            return "first"
        if tok == "third-party":
            return "third"
    return None


def parse_domains(text):
    """解析 `$domain=a.com|~b.com` → (正集合, 负集合)。"""
    pos, neg = set(), set()
    if not text:
        return pos, neg
    for tok in text.split(","):
        tok = tok.strip().lower()
        if not tok.startswith("domain="):
            continue
        for entry in tok[7:].replace(",", "|").split("|"):
            entry = entry.strip().lstrip("*")
            if not entry:
                continue
            if entry.startswith("~"):
                neg.add(entry[1:])
            else:
                pos.add(entry)
    return pos, neg


def origin_matches_domain(origin_host, entry):
    """`domain=example.com` 覆盖 example.com 及其子域。"""
    if origin_host == entry:
        return True
    return origin_host.endswith("." + entry)


def rule_applies_to_origin(rule, origin_host):
    """给定 origin (发起页面域名), 判断一条规则是否作用于它。

    origin 未知时: 无 $domain 限定的规则按作用于全站处理 (保守口径);
    带 $domain= 正限定的规则无法确认作用域, 按不生效处理。
    """
    pos, neg = rule[-2], rule[-1]
    if origin_host is None:
        return not pos
    for entry in neg:
        if origin_matches_domain(origin_host, entry):
            return False
    if pos:
        return any(origin_matches_domain(origin_host, e) for e in pos)
    return True


def rule_applies_party(rule, origin_host, target_host):
    """判定规则的第一方/第三方限定是否满足。origin=None 视为第三方。"""
    party = rule[-3]
    if party is None or origin_host is None:
        return True
    if party == "third":
        return origin_host != target_host
    return origin_host == target_host


class RuleSet:
    """从过滤规则文件里抽出与本探针判定相关的最小集合。"""

    def __init__(self):
        # 拦截: (host, path|None, mods, party, domain_pos, domain_neg)
        self.blocks = []
        # 例外: (host, path|None, mods, bare, domain_pos, domain_neg)
        self.exceptions = []
        self.bare_exceptions = []  # 架空整域的例外 (危险形态)

    @classmethod
    def load(cls, path):
        rs = cls()
        with open(path, encoding="utf-8", errors="replace") as f:
            for raw in f:
                line = raw.strip()
                if not line or line.startswith(("!", "[", "#")):
                    continue
                rs.add_line(line)
        return rs

    @classmethod
    def load_lines(cls, lines):
        """从内存规则列表构建 (测试用)。"""
        rs = cls()
        for line in lines:
            line = line.strip()
            if not line or line.startswith(("!", "[", "#")):
                continue
            rs.add_line(line)
        return rs

    def add_line(self, line):
        mods_text = ""
        if "$" in line:
            # 修饰符只可能在最后一个 $ 之后; 但 URL 里的 $ 也可能出现,
            # 这里按 uBO 口径取最后一个 $ 段。
            idx = line.rfind("$")
            if idx > 0:
                head = line[:idx]
                mods_text = line[idx + 1:]
            else:
                head = line
        else:
            head = line

        mods = parse_modifiers(mods_text)
        party = parse_party(mods_text)
        d_pos, d_neg = parse_domains(mods_text)

        if head.startswith("@@"):
            body = head[2:]
            # 例外主体: 允许 `||host/path/` / `host/path/` / `||host^` 三种形态。
            # 先剥掉 `||` 前缀, 再按 "host + 可选路径" 拆开。
            stripped = body[2:] if body.startswith("||") else body
            m = re.match(r"^([a-z0-9][a-z0-9._-]*\.[a-z]{2,})(/[^\s]*)?(\^)?$",
                         stripped)
            if not m:
                return
            host = m.group(1)
            path = m.group(2)
            # 裸整域例外 = `@@||host^` 且无修饰符。有修饰符时 (如 $stealth=
            # referrer / $important) 客户端只改行为, 不会架空整域拦截。
            bare = (m.group(3) == "^") and path is None and not mods
            self.exceptions.append((host, path, mods, bare, d_pos, d_neg))
            if bare and not d_pos and not d_neg:
                self.bare_exceptions.append((host, line))
            return

        if NON_BLOCK_MODS & mods:
            # 仍可能是"网络拦截 + 非阻断修饰符" (如 $script), 只在纯阻断时跳过
            blocking = mods - NON_BLOCK_MODS
            if not blocking:
                return

        m = RE_BLOCK_PATH.match(head)
        if m:
            self.blocks.append((m.group(1), m.group(2), mods, party, d_pos, d_neg))
            return
        m = RE_BLOCK_HOST.match(head)
        if m:
            self.blocks.append((m.group(1), None, mods, party, d_pos, d_neg))


def host_matches(rule_host, target_host):
    """`||example.com` 覆盖 example.com 及其子域。"""
    if rule_host == target_host:
        return True
    return target_host.endswith("." + rule_host)


def path_matches(rule_path, target_path):
    """规则路径是目标路径的前缀 (uBO 的 `||d/path/` 语义)。"""
    if rule_path is None:
        return True
    return target_path.startswith(rule_path)


def decide(rs, target_host, target_path, origin_host=None):
    """返回 (blocked, matched_rule, exception_rule)。

    例外优先于拦截 (uBO / ABP 一致)。origin_host 给定时, 同时应用
    $domain= / 第一方-第三方 作用域判定 (他站的例外/拦截不算数)。
    """
    # 1) 例外层
    exc = None
    for host, path, mods, bare, d_pos, d_neg in rs.exceptions:
        if not host_matches(host, target_host):
            continue
        if not path_matches(path, target_path):
            continue
        rule = (host, path, mods, bare, d_pos, d_neg)
        if not rule_applies_to_origin(rule, origin_host):
            continue
        if not rule_applies_party(rule, origin_host, target_host):
            continue
        exc = (host, path, mods)
        break
    if exc is not None:
        return False, None, exc

    # 2) 拦截层
    for host, path, mods, party, d_pos, d_neg in rs.blocks:
        if not host_matches(host, target_host):
            continue
        if not path_matches(path, target_path):
            continue
        rule = (host, path, mods, party, d_pos, d_neg)
        if not rule_applies_to_origin(rule, origin_host):
            continue
        if not rule_applies_party(rule, origin_host, target_host):
            continue
        return True, (host, path, mods), None
    return False, None, None


def main(argv=None):
    ap = argparse.ArgumentParser(description="AdBlockBench 离线探针")
    ap.add_argument("filter_file", help="过滤规则文件 (output/all.txt 等)")
    ap.add_argument("--json", help="把结果写入 JSON")
    ap.add_argument("--strict", action="store_true",
                    help="把'架空整域的例外'也判为失败")
    args = ap.parse_args(argv)

    rs = RuleSet.load(args.filter_file)
    results = []
    passed = 0
    for pid, path, method, should_block in PROBES:
        sub = SUBDOMAIN_PROBES.get(pid, "")
        host = f"{sub}.{PROBE_DOMAIN}" if sub else PROBE_DOMAIN
        blocked, block_rule, exc_rule = decide(rs, host, path, PROBE_DOMAIN)
        ok = (blocked == should_block)
        if ok:
            passed += 1
        results.append({
            "id": pid,
            "url": f"https://{host}{path}",
            "method": method,
            "expected": "block" if should_block else "allow",
            "actual": "block" if blocked else "allow",
            "ok": ok,
            "matched_block": block_rule[0] if block_rule else None,
            "matched_exception": exc_rule[0] if exc_rule else None,
        })

    bare = [{"host": h, "rule": r} for h, r in rs.bare_exceptions]
    bare_fail = bool(bare) and args.strict

    payload = {
        "filter_file": args.filter_file,
        "passed": passed,
        "total": len(PROBES),
        "failed": [r for r in results if not r["ok"]],
        "results": results,
        "bare_whole_domain_exceptions": bare,
    }
    ok = passed == len(PROBES) and not bare_fail

    if args.json:
        os.makedirs(os.path.dirname(os.path.abspath(args.json)), exist_ok=True)
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=1)

    print(f"AdBlockBench 离线探针: {passed}/{len(PROBES)} 通过 | "
          f"规则文件 {args.filter_file}")
    for r in payload["failed"]:
        print(f"  [fail] {r['id']}: 期望 {r['expected']}, 实际 {r['actual']} "
              f"({r['url']})")
    if bare:
        print(f"  [warn] {len(bare)} 条架空整域的例外 (@@||domain^), "
              f"例: {bare[0]['rule']}")
    print("OK: 全部通过" if ok else "PROBLEM: 有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
