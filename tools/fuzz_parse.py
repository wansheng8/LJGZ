#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""夜间模糊测试: 对容错解析器与合并器注入语法变异输入。

对应质量门禁矩阵中的"模糊测试门禁" (夜间异步)。以合法规则为种子做
确定性微变异 (修饰符取值边界、通配符位置偏移、锚定符缺失或冗余),
断言:

  · parse_line 对任意输入不抛异常, 且返回 Rule;
  · 返回的 kind 始终是已知类别, 不能出现拼写/未初始化状态;
  · K_DOMAIN 的每个域名都通过严格域名校验;
  · 同一输入重复解析结果稳定 (无隐藏状态依赖);
  · 变异批量输入喂给 Merger 不崩溃。

发现的边界用例应反哺 tests/test_rule_lint.py 与 AST 门禁的测试集。

用法:
    python tools/fuzz_parse.py --iterations 50000
退出码: 0 未发现崩溃/不变量破坏; 1 发现失败。
"""
from __future__ import annotations

import argparse
import os
import random
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import merge_filters as mf  # noqa: E402

# 种子覆盖八类分诊入口: 域名锚点 / 例外 / 网络修饰符 / 正则 / hosts /
# 元素隐藏 / scriptlet / 全局修饰规则。
SEEDS = [
    "||ads.example.com^$script,image,domain=a.com|~b.com",
    "||example.com^$all",
    "||tracker.test^$important",
    "example.com##.ad > div:not(.x)",
    "example.com#@#.ad",
    "a.com##+js(set, foo, bar)",
    "@@||good.example.com^$document",
    "@@||ok.test^$important",
    "||a.com^$redirect=nooptext",
    "||a.com^$removeparam=/^utm_/",
    "||a.com^$badfilter",
    "/banner\\d+\\/ad/$script",
    "0.0.0.0 ads.example.com",
    "::1 tracker.example.com # hosts",
    "$cookie=/^_ga/",
    "||*.wild.test^",
    "||deep.sub.example.com^",
]

ALPHABET = "|@#$^*/\\,()[]\"'~ abc123.-_+"

KINDS = {
    mf.K_COMMENT, mf.K_PREPROC, mf.K_HEADER, mf.K_COSMETIC, mf.K_DOMAIN,
    mf.K_NETWORK, mf.K_EXCEPTION, mf.K_INVALID,
}


def mutate(base: str, rng: random.Random) -> str:
    chars = list(base)
    for _ in range(rng.randint(1, 6)):
        op = rng.choice(("insert", "delete", "replace"))
        pos = rng.randrange(len(chars) + 1)
        if op == "insert":
            chars.insert(pos, rng.choice(ALPHABET))
        elif op == "delete" and chars:
            del chars[min(pos, len(chars) - 1)]
        elif chars:
            chars[min(pos, len(chars) - 1)] = rng.choice(ALPHABET)
    return "".join(chars)


def _check(line: str) -> str:
    """返回错误描述; 空串表示该输入通过全部不变量。"""
    try:
        rule = mf.parse_line(line)
    except Exception as exc:                      # noqa: BLE001
        return "parse_line 抛异常: %r (%s)" % (exc, line[:160])
    if not isinstance(rule, mf.Rule):
        return "parse_line 返回非 Rule: %r (%s)" % (type(rule), line[:160])
    if rule.kind not in KINDS:
        return "未知 kind=%r (%s)" % (rule.kind, line[:160])
    if rule.kind == mf.K_DOMAIN:
        for d in rule.domains:
            if not mf._is_domain(d):
                return "K_DOMAIN 含非法域名 %r (%s)" % (d, line[:160])
        if not rule.domains:
            return "K_DOMAIN 未产出域名 (%s)" % line[:160]
    again = mf.parse_line(line)
    if (again.kind, again.pattern, again.dropped) != (
            rule.kind, rule.pattern, rule.dropped):
        return "重复解析结果不稳定 (%s)" % line[:160]
    return ""


def run(iterations: int, seed: int, batch: int) -> int:
    rng = random.Random(seed)
    merger = mf.Merger()
    batch_lines = []
    accepted = invalid = 0
    for i in range(iterations):
        line = mutate(rng.choice(SEEDS), rng)
        err = _check(line)
        if err:
            print("::error title=fuzz_parse::" + err)
            return 1
        rule = mf.parse_line(line)
        if rule.kind == mf.K_INVALID:
            invalid += 1
        else:
            accepted += 1
        batch_lines.append(line)
        if len(batch_lines) >= batch:
            try:
                merger.add_lines(batch_lines, source="fuzz")
            except Exception as exc:              # noqa: BLE001
                print("::error title=fuzz_parse::Merger 抛异常: %r (第 %d 轮)"
                      % (exc, i))
                return 1
            merger = mf.Merger()                  # 控制内存, 每批重置
            batch_lines = []
    if batch_lines:
        try:
            merger.add_lines(batch_lines, source="fuzz")
        except Exception as exc:                  # noqa: BLE001
            print("::error title=fuzz_parse::Merger 抛异常: %r" % (exc,))
            return 1
    print("fuzz OK: %d 次变异 | 可解析 %d | 不可解析 %d | seed=%d"
          % (iterations, accepted, invalid, seed))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="解析器/合并器确定性模糊测试")
    ap.add_argument("--iterations", type=int, default=5000)
    ap.add_argument("--seed", type=int, default=20261210)
    ap.add_argument("--batch", type=int, default=500)
    args = ap.parse_args(argv)
    if args.iterations <= 0:
        print("--iterations 必须为正数", file=sys.stderr)
        return 2
    return run(args.iterations, args.seed, max(1, args.batch))


if __name__ == "__main__":
    sys.exit(main())
