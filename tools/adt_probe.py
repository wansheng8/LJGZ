#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""AdblockTester 离线探针: 复现 adblocktesters.com 的 27 项网络判定与计分。

为什么需要它
------------
adblocktesters.com 是公开拦截器测试站: 注入 <script src=目标> 并以 onerror
(或 3s 超时) 判定"已拦截", onload 判定"放行"; 27 项探测分属 6 个类别,
总分 = Σ(类别拦截率 × 类别权重) / Σ(权重), 权重为
ad-networks 1.0 / trackers 1.0 / analytics 0.8 / social-media 0.7 /
annoyances 0.5 / malware 1.2。

实测本仓库产物 24/27 (≈91 分): 三个"社交挂件"端点 —— FB SDK、
platform.twitter.com/widgets.js、widget.intercom.io —— 主流上游
(EasyList / EasyPrivacy / fanboy-social / AdGuard social) 出于兼容性
(登录/嵌入功能) 一律不拦, 需要本仓库补域名限定规则。

判定口径 (与 uBO 官方 @gorhill/ubo-core 引擎实测结果一致)
---------------------------------------------------------
- 拦截规则 `||domain^` / `||domain/` 覆盖该域及其子域;
- 例外 `@@||...` 优先于拦截;
- `$domain=` 限定与第一方/第三方限定参与判定 (他站的例外不算数)。

用法
----
    python tools/adt_probe.py output/all.txt
    python tools/adt_probe.py output/ubo.txt --json output/adt.json
退出码: 0 = 全部通过; 1 = 有失败项 (CI 阻断)。
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from abb_probe import RuleSet, decide  # noqa: E402

ORIGIN_HOST = "adblocktesters.com"

# (id, category, target_url) — 对齐 chunk_080bv3u~bxf3y.js 的 w=[...] 数组
# (2026-12-16 提取; 27 项全部 method=script)
TESTS = [
    ("google-adsense", "ad-networks",
     "pagead2.googlesyndication.com", "/pagead/js/adsbygoogle.js"),
    ("doubleclick", "ad-networks",
     "securepubads.g.doubleclick.net", "/tag/js/gpt.js"),
    ("amazon-ads", "ad-networks",
     "z-na.amazon-adsystem.com", "/widgets/onejs"),
    ("media-net", "ad-networks",
     "contextual.media.net", "/dmedianet.js"),
    ("outbrain", "ad-networks",
     "widgets.outbrain.com", "/outbrain.js"),
    ("taboola", "ad-networks",
     "cdn.taboola.com", "/libtrc/loader.js"),
    ("criteo", "ad-networks",
     "static.criteo.net", "/js/ld/ld.js"),
    ("google-analytics", "trackers",
     "www.google-analytics.com", "/analytics.js"),
    ("google-analytics-4", "trackers",
     "www.googletagmanager.com", "/gtag/js"),
    ("facebook-pixel", "trackers",
     "connect.facebook.net", "/en_US/fbevents.js"),
    ("hotjar", "trackers",
     "static.hotjar.com", "/c/hotjar-000000.js"),
    ("mixpanel", "analytics",
     "cdn.mxpnl.com", "/libs/mixpanel-2-latest.min.js"),
    ("segment", "analytics",
     "cdn.segment.com", "/analytics.js/v1/test/analytics.min.js"),
    ("heap", "analytics",
     "cdn.heapanalytics.com", "/js/heap-000000.js"),
    ("amplitude", "analytics",
     "cdn.amplitude.com", "/libs/amplitude-8.18.1-min.gz.js"),
    ("matomo", "analytics",
     "cdn.matomo.cloud", "/test.matomo.cloud/matomo.js"),
    ("facebook-sdk", "social-media",
     "connect.facebook.net", "/en_US/sdk.js"),
    ("twitter-widgets", "social-media",
     "platform.twitter.com", "/widgets.js"),
    ("linkedin-insights", "social-media",
     "snap.licdn.com", "/li.lms-analytics/insight.min.js"),
    ("pinterest", "social-media",
     "s.pinimg.com", "/ct/core.js"),
    ("tiktok-pixel", "social-media",
     "analytics.tiktok.com", "/i18n/pixel/sdk.js"),
    ("fingerprintjs", "trackers",
     "cdn.jsdelivr.net", "/npm/@fingerprintjs/fingerprintjs@3/dist/fp.min.js"),
    ("intercom", "annoyances",
     "widget.intercom.io", "/widget/test"),
    ("drift", "annoyances",
     "js.driftt.com", "/include/test/test.js"),
    ("hubspot", "annoyances",
     "js.hs-scripts.com", "/test.js"),
    ("coinhive", "malware",
     "coinhive.com", "/lib/coinhive.min.js"),
    ("cryptoloot", "malware",
     "crypto-loot.com", "/lib/miner.min.js"),
]

# 类别权重 (与站点 j=[...] 数组一致)
WEIGHTS = {
    "ad-networks": 1.0,
    "trackers": 1.0,
    "analytics": 0.8,
    "social-media": 0.7,
    "annoyances": 0.5,
    "malware": 1.2,
}


def score(results):
    """按站点公式计分: Σ(拦截率×权重)/Σ(权重) × 100。"""
    by_cat = {}
    for r in results:
        by_cat.setdefault(r["category"], []).append(r)
    num = den = 0.0
    breakdown = []
    for cat, weight in WEIGHTS.items():
        items = by_cat.get(cat, [])
        if not items:
            continue
        rate = sum(1 for r in items if r["blocked"]) / len(items) * 100
        num += rate * weight
        den += weight
        breakdown.append({
            "category": cat,
            "blocked": sum(1 for r in items if r["blocked"]),
            "total": len(items),
            "percentage": round(rate, 1),
            "weight": weight,
        })
    return round(num / den, 1) if den else 0.0, breakdown


def main(argv=None):
    ap = argparse.ArgumentParser(description="AdblockTester 离线探针")
    ap.add_argument("filter_file", help="过滤规则文件 (output/all.txt 等)")
    ap.add_argument("--json", help="把结果写入 JSON")
    ap.add_argument("--min-score", type=float, default=100.0,
                    help="最低分要求 (默认 100, 即 27/27)")
    args = ap.parse_args(argv)

    rs = RuleSet.load(args.filter_file)
    results = []
    for tid, cat, host, path in TESTS:
        blocked, block_rule, exc_rule = decide(rs, host, path, ORIGIN_HOST)
        results.append({
            "id": tid,
            "category": cat,
            "url": f"https://{host}{path}",
            "blocked": blocked,
            "ok": True,
            "matched_block": block_rule[0] if block_rule else None,
            "matched_exception": exc_rule[0] if exc_rule else None,
        })

    total, breakdown = score(results)
    failed = [r for r in results if not r["blocked"]]
    ok = (not failed) and total >= args.min_score

    payload = {
        "filter_file": args.filter_file,
        "score": total,
        "min_score": args.min_score,
        "passed": len(results) - len(failed),
        "total": len(results),
        "failed": failed,
        "results": results,
        "breakdown": breakdown,
    }
    if args.json:
        os.makedirs(os.path.dirname(os.path.abspath(args.json)), exist_ok=True)
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=1)

    print(f"AdblockTester 离线探针: {len(results) - len(failed)}/{len(results)} "
          f"通过, 模拟计分 {total} | 规则文件 {args.filter_file}")
    for r in failed:
        print(f"  [fail] [{r['category']}] {r['id']}: 未拦截 {r['url']}")
    print("OK: 全部通过" if ok else "PROBLEM: 有失败项")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
