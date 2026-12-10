#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""流水线前置门禁: AST 不可解析率 + 上游完整性。

对应质量门禁矩阵中的两项 (在 `merge_filters.py` 产出 stats.json 之后执行):

  · AST 解析门禁 — `upstream_invalid / upstream_candidates` 超过阈值即失败。
    这是硬性语法红线: 规则在形式文法上不成立, 客户端会整行丢弃。
  · 上游完整性门禁 — `integrity_warnings` 非空即失败。广告列表的典型损坏
    是在行边界截断: 语法完全合法、AST/Linter 都发现不了, 只能靠与上一版
    逐源规则数对比来拦截。

用法:
    python tools/pipeline_gate.py output/stats.json
    python tools/pipeline_gate.py output/stats.json --max-invalid-rate 0.01
退出码: 0 通过; 1 门禁失败; 2 输入/IO 错误。
"""
from __future__ import annotations

import argparse
import json
import sys

REQUIRED = (
    "upstream_lines", "upstream_candidates", "upstream_invalid",
    "upstream_invalid_rate", "source_rule_counts", "integrity_warnings",
)


def evaluate(stats: dict, max_invalid_rate: float,
             max_integrity_warnings: int = 0,
             max_invalid: int = -1) -> list:
    """返回错误信息列表; 空列表表示通过。"""
    errors = []
    missing = [k for k in REQUIRED if k not in stats]
    if missing:
        errors.append("stats.json 缺少字段: " + ", ".join(missing)
                      + " (产物可能来自旧版本流水线)")
        return errors

    candidates = stats["upstream_candidates"]
    invalid = stats["upstream_invalid"]
    if not isinstance(candidates, int) or candidates <= 0:
        errors.append("upstream_candidates 非正数, AST 门禁无法评估")
        return errors
    if not isinstance(invalid, int) or invalid < 0:
        errors.append("upstream_invalid 不是非负整数, AST 门禁无法评估")
        return errors
    rate = invalid / candidates
    try:
        reported = float(stats["upstream_invalid_rate"])
    except (TypeError, ValueError):
        errors.append("upstream_invalid_rate 不是数字")
        reported = None
    # 报告值与计数不自洽 → 指标被篡改/写错, 不能当成通过
    if reported is not None and abs(rate - reported) > 1e-6:
        errors.append("upstream_invalid_rate=%.6f 与计数 %.6f 不一致"
                      % (reported, rate))
    if rate > max_invalid_rate:
        errors.append(
            "AST 不可解析率 %.4f%% (%d/%d) 超过门限 %.4f%%"
            % (rate * 100, invalid, candidates, max_invalid_rate * 100))
    if max_invalid >= 0 and invalid > max_invalid:
        errors.append("AST 不可解析行数 %d 超过门限 %d"
                      % (invalid, max_invalid))

    counts = stats["source_rule_counts"]
    if not isinstance(counts, dict) or not counts:
        errors.append("source_rule_counts 为空, 无法做逐源完整性审计")
    warnings = stats["integrity_warnings"]
    if not isinstance(warnings, list):
        errors.append("integrity_warnings 必须是列表")
    elif len(warnings) > max_integrity_warnings:
        for w in warnings:
            errors.append(
                "上游疑似截断: %s 规则数 %s → %s (下降 %.1f%%)"
                % (w.get("name"), w.get("previous"), w.get("current"),
                   float(w.get("drop_ratio", 0)) * 100))
    return errors


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="AST 不可解析率与上游完整性门禁")
    ap.add_argument("stats", help="merge_filters.py 产出的 stats.json")
    ap.add_argument("--max-invalid-rate", type=float, default=0.02,
                    help="AST 不可解析率上限 (默认 0.02 = 2%%)")
    ap.add_argument("--max-invalid", type=int, default=-1,
                    help="AST 不可解析行数绝对上限 (默认不限)")
    ap.add_argument("--max-integrity-warnings", type=int, default=0,
                    help="允许的疑似截断源数量 (默认 0)")
    args = ap.parse_args(argv)

    try:
        with open(args.stats, "r", encoding="utf-8") as fh:
            stats = json.load(fh)
    except (OSError, ValueError) as exc:
        print("无法读取 %s: %s" % (args.stats, exc), file=sys.stderr)
        return 2
    if not isinstance(stats, dict):
        print("%s 不是 JSON 对象" % args.stats, file=sys.stderr)
        return 2

    errors = evaluate(stats, args.max_invalid_rate,
                      args.max_integrity_warnings, args.max_invalid)
    try:
        rate_pct = float(stats.get("upstream_invalid_rate", 0)) * 100
    except (TypeError, ValueError):
        rate_pct = -1.0
    print("AST: 不可解析 %s/%s (%.4f%%) | 上游源 %d"
          % (stats.get("upstream_invalid", "-"),
             stats.get("upstream_candidates", "-"),
             rate_pct,
             len(stats.get("source_rule_counts") or {})))
    if errors:
        for err in errors:
            print("::error title=pipeline_gate::" + err)
        return 1
    print("pipeline gate OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
