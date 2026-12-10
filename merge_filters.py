#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
merge_filters — 广告过滤规则收集·转换·合并·去重引擎
====================================================

兼容入口与公共门面：核心实现已拆分为 `ljgz` 包（`parser` / `merger` / `fetcher` / `output`），
本文件保留 CLI 入口（`run` / `main` / `_selftest`）并重导出全部公共及测试符号。
"""
from __future__ import annotations

import json as _json
import os
import sys
from typing import Dict

from ljgz import __version__
from ljgz.fetcher import *  # noqa: F401, F403
from ljgz.fetcher import _load_config_data  # noqa: F401
from ljgz.merger import *  # noqa: F401, F403
from ljgz.merger import _OFFICIAL_MODS  # noqa: F401
from ljgz.output import *  # noqa: F401, F403
from ljgz.output import _chunk_by_bytes, _header_lines  # noqa: F401
from ljgz.parser import *  # noqa: F401, F403
from ljgz.parser import _is_domain, _split_modifiers, _split_mods_raw  # noqa: F401

# ---------------------------------------------------------------------------
# 6. 主流程: run() + CLI
# ---------------------------------------------------------------------------

# 上游完整性: 单源可解析规则数较上一版下跌超过该比例, 视为疑似截断。
# 广告列表的典型损坏是"行边界截断" —— 语法仍合法, AST / Linter 都发现不了,
# 只能靠与上一版规则数对比在下载入口拦截。阈值留足正常增删空间。
_INTEGRITY_DROP_RATIO = 0.3
_INTEGRITY_MIN_RULES = 200


def _load_prev_stats(outdir: str) -> dict:
    """读取上一版 stats.json (无文件/损坏时返回空 dict, 首次运行不误报)。"""
    path = os.path.join(outdir, "stats.json")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = _json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def upstream_integrity_warnings(prev_stats: dict, current: dict) -> list:
    """对比逐源可解析规则数, 返回疑似截断的源。

    current: {源名: 本次可解析规则行数}
    判据: 上一版该源 ≥ _INTEGRITY_MIN_RULES 且本次跌幅 > _INTEGRITY_DROP_RATIO。
    新源 / 上版无记录 / 小源不参与比较, 避免把配置变更误判成截断。
    """
    prev = (prev_stats or {}).get("source_rule_counts") or {}
    warnings = []
    for name, cur in sorted(current.items()):
        old = prev.get(name)
        if not isinstance(old, int) or old < _INTEGRITY_MIN_RULES:
            continue
        if cur < old * (1 - _INTEGRITY_DROP_RATIO):
            warnings.append({
                "name": name,
                "previous": old,
                "current": cur,
                "drop_ratio": round(1 - cur / old, 3),
            })
    return warnings


def run(config_path: str, *, outdir: str, transport=None,
        retries: int = 3, retry_delay: float = 2.0,
        max_workers: int = 6) -> dict:
    """下载全部源 → 解析合并 → 写出输出。返回运行报告 dict。

    下载阶段并行 (ThreadPoolExecutor, 默认 6 worker): 串行时 22 源 × 最坏
    94s/源 ≈ 35 分钟, 会顶爆 CI 的 job timeout (30min) 被取消 (2026-10-05
    schedule run 实测 15min cancelled 即此类); 并行 6 路后最坏 ≈ 7 分钟。
    合并阶段仍串行 (Merger 非线程安全), 按源序保序填充报告。
    """
    import concurrent.futures

    sources = load_sources(config_path)
    prev_stats = _load_prev_stats(outdir)   # 上游完整性基线 (上一版产物)
    texts: Dict[str, str] = {}       # url → 下载文本
    failed = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = {pool.submit(fetch_text, src["url"], transport=transport,
                            retries=retries, retry_delay=retry_delay): src
                for src in sources}
        for fut in concurrent.futures.as_completed(futs):
            src = futs[fut]
            try:
                text = fut.result()
                if not text.strip():
                    raise FetchError("源返回空内容")
                texts[src["url"]] = text
            except FetchError as e:
                failed.append({"name": src["name"], "error": str(e)})
                print(f"[warn] 源下载失败, 跳过: {src['name']} — {e}",
                      file=sys.stderr)

    if not texts:
        raise FetchError("所有上游源均下载失败, 拒绝生成空列表")

    merger = Merger()
    ok = []
    source_rule_counts = {}                 # 源名 → 可解析规则行数 (完整性基线)
    source_invalid_counts = {}              # 源名 → AST 不可解析行数
    for src in sources:                          # 按源序合并, 报告保序
        if src["url"] not in texts:
            continue
        n_before = len(merger._dom_imp) + len(merger._net) + \
            len(merger._cosmetic) + len(merger._exc)
        summary = merger.add_lines(texts[src["url"]].splitlines(),
                                   source=src["name"])
        n_after = len(merger._dom_imp) + len(merger._net) + \
            len(merger._cosmetic) + len(merger._exc)
        source_rule_counts[src["name"]] = summary["rules"]
        if summary["invalid"]:
            source_invalid_counts[src["name"]] = summary["invalid"]
        ok.append({
            "name": src["name"],
            "rules_added": n_after - n_before,
            "rules_parsed": summary["rules"],
            "lines": summary["lines"],
            "invalid": summary["invalid"],
        })

    # 本地补充规则 (config 的 extra_rules) — 最后合入, 优先级最高
    extras = load_extra_rules(config_path)
    if extras:
        merger.add_lines(extras, source="local-additions")
    # 自研 scriptlet — 优先级也是最高, 放在最后
    scriptlets = load_scriptlet_file(config_path)
    if scriptlets:
        merger.add_lines(scriptlets, source="local-scriptlets")

    res = merger.finalize()
    total_rules = sum(res.stats.get(k, 0) for k in (
        "domains_unique", "network_unique", "cosmetic_unique", "exceptions_unique"))
    if total_rules == 0:
        raise FetchError("合并结果为空 (全部源都没有可解析规则), 拒绝发布空列表")
    # 源统计并入 stats.json (订阅中心/徽章动态化数据源)
    res.stats["sources_total"] = len(sources)
    res.stats["sources_ok"] = len(ok)
    res.stats["sources_failed"] = len(failed)
    # 逐源 AST / 完整性指标: 供 pipeline_gate 与人工审计定位具体源。
    # 只记录网络源, 本地补充规则不参与上游截断判定。
    res.stats["source_rule_counts"] = source_rule_counts
    res.stats["source_invalid_counts"] = source_invalid_counts
    integrity = upstream_integrity_warnings(prev_stats, source_rule_counts)
    res.stats["integrity_warnings"] = integrity
    for w in integrity:
        print("[warn] 上游疑似截断: %(name)s 规则数 %(previous)d → %(current)d "
              "(下降 %(drop_ratio).1f%%)" % {
                  **w, "drop_ratio": w["drop_ratio"] * 100},
              file=sys.stderr)
    res.stats["scriptlet_rules"] = sum(
        1 for ln in res.all_cosmetic
        if any(m in ln for m in SCRIPTLET_MARKERS))
    title = str(_load_config_data(config_path).get("title") or "AdFilter Merge")
    paths = write_outputs(res, outdir, title=title)

    return {
        "paths": paths,
        "sources_ok": len(ok),
        "sources_failed": len(failed),
        "sources_detail": ok + failed,
        "stats": res.stats,
        "now_bjt": now_bjt(),
    }


def main(argv=None) -> int:
    import argparse

    ap = argparse.ArgumentParser(
        prog="merge_filters",
        description="广告过滤规则收集·转换·合并·去重引擎 (北京时间)")
    ap.add_argument("--config", default="config.json",
                    help="配置文件 (config.json 或 config.yaml)")
    ap.add_argument("--outdir", default=None,
                    help="输出目录 (默认: 配置文件中的 output.dir 或 ./output)")
    ap.add_argument("--test", action="store_true",
                    help="仅运行内置自检 (解析/合并样例), 不下载不写文件")
    args = ap.parse_args(argv)

    if args.test:
        return _selftest()

    outdir = args.outdir
    if not outdir:
        with open(args.config, "r", encoding="utf-8") as f:
            text = f.read()
        if args.config.endswith((".yaml", ".yml")):
            try:
                import yaml
                data = yaml.safe_load(text)
            except ImportError:
                raise SystemExit("YAML 配置需要 pyyaml")
        else:
            data = _json.loads(text)
        outdir = (data.get("output") or {}).get("dir") or "output"

    report = run(args.config, outdir=outdir)
    print(_json.dumps({
        "sources_ok": report["sources_ok"],
        "sources_failed": report["sources_failed"],
        "stats": report["stats"],
        "now_bjt": report["now_bjt"],
        "paths": report["paths"],
    }, ensure_ascii=False, indent=2))
    return 0 if report["sources_failed"] == 0 else 1


def _selftest() -> int:
    """快速冒烟: 若干代表性行进解析+合并, 断言分类结果, 失败返回非零。"""
    sample = [
        "||example.com^", "0.0.0.0 ads.example.com", "js.io",
        "||ads.com^$script", "@@||good.com^$document", "a.com##.ad",
        # 路径规则不得被当成 /regex/ 截断
        "/a/display.php?$script",
        # 例外层的 $badfilter 必须抵消目标例外, 自身也不输出
        "@@||cancel.com^$document", "@@||cancel.com^$document,badfilter",
        "! comment", "[Adblock Plus 2.0]", "", "junk line",
    ]
    m = Merger()
    m.add_lines(sample)
    res = m.finalize()
    print(_json.dumps(res.stats, ensure_ascii=False, indent=2))
    print(f"domains={res.domains}")

    problems = []
    missing_domains = {"example.com", "ads.example.com", "js.io"} - set(res.domains)
    if missing_domains:
        problems.append("域名缺失: " + ", ".join(sorted(missing_domains)))
    for raw in ("||ads.com^$script", "/a/display.php?$script"):
        if raw not in res.all_network:
            problems.append("网络规则缺失: " + raw)
    if "a.com##.ad" not in res.all_cosmetic:
        problems.append("元素隐藏规则缺失: a.com##.ad")
    if "@@||good.com^$document" not in res.all_exceptions:
        problems.append("例外规则缺失: @@||good.com^$document")
    if "@@||cancel.com^$document" in res.all_exceptions:
        problems.append("$badfilter 未取消目标例外")
    if any("badfilter" in e.lower() for e in res.all_exceptions):
        problems.append("产物残留 badfilter 例外行")
    if "||example.com^" not in res.adguard_dns:
        problems.append("adguard 产物缺少域名拦截: ||example.com^")
    if "@@||good.com^$document" in res.adguard_dns:
        problems.append("$document 例外不应进入 DNS 产物")
    if res.whitelist:
        problems.append("无 DNS 可兑现例外时白名单应为空: " + repr(res.whitelist))

    if problems:
        print("selftest FAILED:\n  " + "\n  ".join(problems))
        return 1
    print("selftest OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
