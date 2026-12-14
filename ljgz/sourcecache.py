# -*- coding: utf-8 -*-
"""源内容缓存: 下载失败时的兜底。

为什么需要: 上游一个源超时/429 就让整轮不发布, 属于"可用性被最差的那个源
拖垮"。缓存让失败退化成"这一轮用上次成功的内容", 发布继续, 同时在
stats.json 里标 `stale` 让人看得见。

为什么带时效: 无时效的缓存会把"源已经死了"永久伪装成"正常发布"。超过
``max_age_days`` 的缓存不再被接受, 该源退回 failed, 由门禁按 critical
决定是否阻断。

存储布局 (cache_dir 由 CI 的 actions/cache 持久化)::

    <cache_dir>/<slug>.txt    源内容 (原样保存, 便于人工查看)
    <cache_dir>/<slug>.json   {"name": ..., "saved_at": "2026-12-14T12:00:00Z",
                               "bytes": N}
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from datetime import datetime, timedelta, timezone
from typing import Optional

DEFAULT_MAX_AGE_DAYS = 7.0

_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")


def source_slug(name: str) -> str:
    """源名 → 稳定的文件名。中文/空格/斜杠都压成连字符。"""
    slug = _SLUG_RE.sub("-", name or "").strip("-.")
    return (slug or "source")[:80]


def _paths(cache_dir: str, name: str):
    slug = source_slug(name)
    return (os.path.join(cache_dir, slug + ".txt"),
            os.path.join(cache_dir, slug + ".json"))


def _atomic_write(path: str, data: str) -> None:
    """先写临时文件再 replace —— 并发/中断时不会留下半截缓存被下一轮读到。"""
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def save(cache_dir: str, name: str, text: str) -> None:
    """保存一次成功下载。失败只告警, 不能让缓存问题阻断发布。"""
    if not cache_dir or not text:
        return
    try:
        txt, meta = _paths(cache_dir, name)
        _atomic_write(txt, text)
        _atomic_write(meta, json.dumps({
            "name": name,
            "saved_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "bytes": len(text.encode("utf-8", "surrogatepass")),
        }, ensure_ascii=False))
    except OSError as exc:
        print(f"[warn] 源缓存写入失败 {name}: {exc}", file=os.sys.stderr)


def _age_days(stamp: str) -> Optional[float]:
    try:
        when = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None
    return (datetime.now(timezone.utc) - when) / timedelta(days=1)


def load(cache_dir: str, name: str,
         max_age_days: float = DEFAULT_MAX_AGE_DAYS) -> Optional[str]:
    """读缓存内容; 不存在/损坏/过期都返回 None (调用方按 failed 处理)。"""
    if not cache_dir:
        return None
    txt, meta = _paths(cache_dir, name)
    try:
        with open(meta, "r", encoding="utf-8") as fh:
            info = json.load(fh)
        age = _age_days(info.get("saved_at"))
        if age is None or age < 0 or age > max_age_days:
            return None
        with open(txt, "r", encoding="utf-8") as fh:
            data = fh.read()
    except (OSError, ValueError):
        return None
    return data or None


def load_max_age_from_env(default: float = DEFAULT_MAX_AGE_DAYS) -> float:
    """允许 CI 用环境变量调整缓存时效, 配置写错时退回默认值。"""
    raw = os.environ.get("LJGZ_SOURCE_CACHE_MAX_AGE_DAYS")
    if not raw:
        return default
    try:
        val = float(raw)
    except ValueError:
        return default
    return val if val > 0 else default
