#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把 stats.json 的逐源体检明细渲染成 GitHub Step Summary markdown。

用法::

    python tools/source_summary.py output/stats.json >> "$GITHUB_STEP_SUMMARY"
    python tools/source_summary.py output/stats.json          # 打屏预览

设计边界: 本工具**只渲染不判定**。是否阻断由 update.yml 的门禁决定,
这里的目标是"任何人扫一眼就知道哪个源出问题、慢在哪、要不要换源"。
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, List

_STATUS_ICON = {"ok": "✅", "failed": "❌"}


def _fmt_bytes(n: Any) -> str:
    if not isinstance(n, (int, float)) or n <= 0:
        return "-"
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f} MB"
    if n >= 1_000:
        return f"{n / 1_000:.0f} KB"
    return f"{int(n)} B"


def _fmt_ms(n: Any) -> str:
    if not isinstance(n, (int, float)) or n < 0:
        return "-"
    return f"{n / 1000:.1f}s"


def _row(src: Dict[str, Any]) -> str:
    status = src.get("status") or "?"
    icon = _STATUS_ICON.get(status, "⚠️")
    if src.get("stale"):
        icon = "🕒"
    note = src.get("error") or ""
    if src.get("stale"):
        note = "使用上次成功的缓存内容" + (f"; {note}" if note else "")
    if src.get("critical") and status != "ok":
        note = "**核心源** " + note
    cells = [
        icon,
        f"`{src.get('name') or '?'}`",
        str(src.get("http_code") or "-"),
        _fmt_bytes(src.get("bytes")),
        _fmt_ms(src.get("elapsed_ms")),
        str(src.get("attempts") if src.get("attempts") is not None else "-"),
        note.replace("|", "\\|") or "—",
    ]
    return "| " + " | ".join(cells) + " |"


_HEADER = ("| | 源 | HTTP | 体积 | 耗时 | 重试 | 备注 |\n"
           "|---|---|---|---|---|---|---|")


def render(stats: Dict[str, Any]) -> str:
    """stats.json → markdown。缺 sources[] 时为旧版产物, 输出提示而非报错。"""
    sources: List[Dict[str, Any]] = stats.get("sources") or []
    if not sources:
        return ("## 源体检\n\n"
                "> stats.json 里没有 `sources[]` 字段 (旧版产物或本地测试配置)。"
                "下次流水线运行后自动出现。\n")

    total = len(sources)
    failed = [s for s in sources if s.get("status") != "ok"]
    stale = [s for s in sources if s.get("stale")]
    ok = total - len(failed)
    slow = sorted((s for s in sources if isinstance(s.get("elapsed_ms"), (int, float))),
                  key=lambda s: s["elapsed_ms"], reverse=True)[:5]

    lines = ["## 源体检", ""]
    lines.append(f"- 源总数 **{total}** / 成功 **{ok}** / 失败 **{len(failed)}**")
    if stale:
        lines.append(f"- 本轮有 **{len(stale)}** 个源使用了缓存兜底")
    crit_failed = [s for s in failed if s.get("critical")]
    if crit_failed:
        names = ", ".join(f"`{s.get('name')}`" for s in crit_failed)
        lines.append(f"- ❗ **核心源失败**: {names} (发布应被阻断)")
    lines.append("")

    if failed:
        lines.append("### 失败 / 降级源")
        lines.append("")
        lines.append(_HEADER)
        lines.extend(_row(s) for s in failed)
        lines.append("")
    else:
        lines.append("### ✅ 全部源下载成功")
        lines.append("")

    if slow:
        lines.append("<details><summary>最慢的 5 个源</summary>")
        lines.append("")
        lines.append(_HEADER)
        lines.extend(_row(s) for s in slow)
        lines.append("")
        lines.append("</details>")
        lines.append("")

    lines.append(f"<details><summary>全部 {total} 个源</summary>")
    lines.append("")
    lines.append(_HEADER)
    lines.extend(_row(s) for s in sources)
    lines.append("")
    lines.append("</details>")
    lines.append("")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="source_summary",
        description="渲染 stats.json 的逐源体检表 (GitHub Step Summary / 打屏)")
    ap.add_argument("stats", nargs="?", default="output/stats.json",
                    help="stats.json 路径 (默认 output/stats.json)")
    args = ap.parse_args(argv)
    try:
        with open(args.stats, "r", encoding="utf-8") as fh:
            stats = json.load(fh)
    except FileNotFoundError:
        print(f"[warn] 找不到 {args.stats}, 跳过源体检表", file=sys.stderr)
        return 0
    except ValueError as exc:
        print(f"[warn] {args.stats} 不是合法 JSON: {exc}", file=sys.stderr)
        return 0
    if not isinstance(stats, dict):
        print(f"[warn] {args.stats} 顶层不是对象, 跳过", file=sys.stderr)
        return 0
    print(render(stats))
    return 0


if __name__ == "__main__":
    sys.exit(main())
