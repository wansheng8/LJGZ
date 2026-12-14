# -*- coding: utf-8 -*-
"""发布门禁: 源级分级 + 产物体积相对下限。

为什么单独成模块: 这两个判定此前分散在 `merge_filters.py` 的退出码和
`update.yml` 的 `python -c "assert ..."` 里, 口径不一致且无法测试。
集中到一处后, 本地、CI、测试用的是同一份规则。

源级门禁规则 (稳定优先):

================================================  ==========
情形                                              结果
================================================  ==========
critical 源失败 (无缓存兜底)                       阻断
普通源失败数 ≤ MAX_NONCRITICAL_FAILED              放行 + 警告
普通源失败数 > MAX_NONCRITICAL_FAILED              阻断
critical 源失败但走了缓存 (stale)                  放行 + 警告
================================================  ==========

关键设计: 只有 critical 源能单独决定成败。新增的普通源再怎么抖, 最坏结果
是它自己被跳过或用缓存, 发布不受影响 —— 这正是"后续增加上游链接"的场景。

体积门禁: 产物总规则数不得低于上一版的 `min_volume_ratio` (默认 90%)。
绝对下限 (旧口径 50 万条) 会在"容忍了失败源"之后静默放行大幅缩水。
"""
from __future__ import annotations

import argparse
import json
import sys

MAX_NONCRITICAL_FAILED = 3
DEFAULT_MIN_VOLUME_RATIO = 0.9
_TOTAL_KEYS = ("domains_unique", "network_unique", "cosmetic_unique",
               "exceptions_unique")


def total_rules(stats: dict) -> int:
    """产物总规则数 (与 CI 旧口径一致)。"""
    return sum(int(stats.get(k) or 0) for k in _TOTAL_KEYS)


def source_gate_verdict(stats: dict,
                        max_noncritical_failed: int = MAX_NONCRITICAL_FAILED
                        ) -> dict:
    """源级发布判定: 返回 {ok, blockers, warnings, ...}。"""
    sources = stats.get("sources") or []
    if not sources:
        # 兼容旧版 stats.json (没有逐源明细): 退回"任何失败都算阻断"。
        failed = int(stats.get("sources_failed") or 0)
        blockers = [] if failed == 0 else [
            f"stats.json 无逐源明细, 且有 {failed} 个源失败 (旧口径一律阻断)"]
        return {"ok": not blockers, "blockers": blockers, "warnings": [],
                "critical_failed": [], "noncritical_failed": [], "stale": []}

    critical_failed, noncritical_failed, stale = [], [], []
    for src in sources:
        name = src.get("name") or "?"
        status = src.get("status") or "?"
        if status == "stale" or src.get("stale"):
            stale.append(name)
        elif status != "ok":
            (critical_failed if src.get("critical") else
             noncritical_failed).append(name)

    blockers, warnings = [], []
    if critical_failed:
        blockers.append(
            "核心源下载失败 (无缓存兜底): " + ", ".join(critical_failed))
    if len(noncritical_failed) > max_noncritical_failed:
        blockers.append(
            f"普通源失败 {len(noncritical_failed)} 个, 超过上限 "
            f"{max_noncritical_failed} (疑似整体网络/上游故障): "
            + ", ".join(noncritical_failed))
    elif noncritical_failed:
        warnings.append(
            f"普通源失败 {len(noncritical_failed)} 个 (已跳过): "
            + ", ".join(noncritical_failed))
    if stale:
        warnings.append("以下源使用了缓存内容 (stale): " + ", ".join(stale))
    return {
        "ok": not blockers,
        "blockers": blockers,
        "warnings": warnings,
        "critical_failed": critical_failed,
        "noncritical_failed": noncritical_failed,
        "stale": stale,
    }


def volume_gate_verdict(stats: dict, prev_stats: dict = None,
                        min_volume_ratio: float = DEFAULT_MIN_VOLUME_RATIO
                        ) -> dict:
    """产物体积判定: 相对上一版不低于 min_volume_ratio。"""
    cur = total_rules(stats)
    blockers, warnings = [], []
    prev = total_rules(prev_stats or {})
    if cur <= 0:
        blockers.append("产物规则数为 0")
    elif prev <= 0:
        warnings.append("无上一版规则数基线, 跳过体积比较")
    else:
        ratio = cur / prev
        if ratio < min_volume_ratio:
            blockers.append(
                f"产物规则数 {cur:,} 仅为上一版 {prev:,} 的 {ratio:.1%}, "
                f"低于下限 {min_volume_ratio:.0%}")
        elif ratio < 1:
            warnings.append(f"产物规则数较上一版下降至 {ratio:.1%}")
    return {"ok": not blockers, "blockers": blockers, "warnings": warnings,
            "current": cur, "previous": prev}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="ljgz.gate",
        description="发布门禁: 源级分级 + 产物体积相对下限")
    ap.add_argument("stats", nargs="?", default="output/stats.json",
                    help="本次 stats.json (默认 output/stats.json)")
    ap.add_argument("--prev", default=None,
                    help="上一版 stats.json (缺省则跳过体积比较)")
    ap.add_argument("--max-noncritical-failed", type=int,
                    default=MAX_NONCRITICAL_FAILED,
                    help=f"普通源失败上限 (默认 {MAX_NONCRITICAL_FAILED})")
    ap.add_argument("--min-volume-ratio", type=float,
                    default=DEFAULT_MIN_VOLUME_RATIO,
                    help=f"体积相对下限 (默认 {DEFAULT_MIN_VOLUME_RATIO})")
    ap.add_argument("--json", default=None, help="把判定结果写入该文件")
    args = ap.parse_args(argv)

    try:
        with open(args.stats, "r", encoding="utf-8") as fh:
            stats = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"::error::读取 {args.stats} 失败: {exc}", file=sys.stderr)
        return 1
    prev_stats = {}
    if args.prev:
        try:
            with open(args.prev, "r", encoding="utf-8") as fh:
                prev_stats = json.load(fh)
        except (OSError, ValueError):
            prev_stats = {}     # 基线缺失不阻断 (首次运行/产物被清理)

    src_v = source_gate_verdict(stats, args.max_noncritical_failed)
    vol_v = volume_gate_verdict(stats, prev_stats, args.min_volume_ratio)
    blockers = src_v["blockers"] + vol_v["blockers"]
    warnings = src_v["warnings"] + vol_v["warnings"]

    for msg in warnings:
        print(f"[warn] {msg}")
    for msg in blockers:
        print(f"::error::{msg}", file=sys.stderr)
    print(f"源: ok={sum(1 for s in stats.get('sources') or [] if s.get('status') == 'ok')}"
          f" / stale={len(src_v['stale'])} / failed={len(src_v['critical_failed']) + len(src_v['noncritical_failed'])}")
    print(f"产物规则数: {vol_v['current']:,} (上一版 {vol_v['previous']:,})")

    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"sources": src_v, "volume": vol_v}, fh,
                      ensure_ascii=False, indent=2)
    return 0 if not blockers else 1


if __name__ == "__main__":
    sys.exit(main())
