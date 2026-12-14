# -*- coding: utf-8 -*-
"""源级契约 (critical/timeout/retries/max_bytes) 与源体检表的守护测试。

覆盖三件事:
1. `load_sources` 把可选策略位补全成完整契约, 配置写错要早失败;
2. `fetch_source` 永不抛异常, 失败/超限/HTML 页都落到 status 字段里;
3. `tools/source_summary.py` 能渲染体检表, 且对旧版 stats.json 优雅退化。
"""
from __future__ import annotations

import json
import os
import tempfile
import unittest

from ljgz.fetcher import (
    DEFAULT_MAX_BYTES,
    DEFAULT_RETRIES,
    DEFAULT_TIMEOUT,
    fetch_source,
    load_sources,
)
from tools.source_summary import main as summary_main
from tools.source_summary import render


def _write_config(sources, extra=None):
    d = tempfile.mkdtemp()
    cfg = {"title": "t", "sources": sources}
    cfg.update(extra or {})
    path = os.path.join(d, "config.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh)
    return path


class LoadSourcesContractTest(unittest.TestCase):
    def test_minimal_source_gets_defaults(self):
        """只写 name+url 的源必须拿到完整契约 (加源不用写策略位)。"""
        path = _write_config([{"name": "a", "url": "https://e.com/a.txt"}])
        src = load_sources(path)[0]
        self.assertEqual(src["name"], "a")
        self.assertIs(src["critical"], False)
        self.assertEqual(src["timeout"], DEFAULT_TIMEOUT)
        self.assertEqual(src["retries"], DEFAULT_RETRIES)
        self.assertEqual(src["max_bytes"], DEFAULT_MAX_BYTES)

    def test_overrides_are_kept(self):
        path = _write_config([{
            "name": "b", "url": "https://e.com/b.txt", "critical": True,
            "timeout": 8.5, "retries": 1, "max_bytes": 500000,
        }])
        src = load_sources(path)[0]
        self.assertIs(src["critical"], True)
        self.assertEqual(src["timeout"], 8.5)
        self.assertEqual(src["retries"], 1)
        self.assertEqual(src["max_bytes"], 500000)

    def test_bad_values_fail_loudly(self):
        """配置写错必须报错, 不能静默退回默认值。"""
        for bad in ({"critical": "yes"}, {"timeout": 0}, {"timeout": 999},
                    {"retries": 99}, {"max_bytes": 10}):
            with self.subTest(bad=bad):
                path = _write_config([{"name": "c", "url": "https://e.com/c.txt",
                                       **bad}])
                with self.assertRaises(ValueError):
                    load_sources(path)

    def test_bool_rejected_as_number(self):
        """JSON true 是 int 子类, 不能被当成 timeout 数值。"""
        path = _write_config([{"name": "d", "url": "https://e.com/d.txt",
                               "timeout": True}])
        with self.assertRaises(ValueError):
            load_sources(path)


def _src(**kw):
    base = {"name": "s", "url": "https://e.com/s.txt"}
    base.update(kw)
    return base


class FetchSourceTest(unittest.TestCase):
    def test_success_carries_health_fields(self):
        rep = fetch_source(_src(), transport=lambda u, t: "||ads.com^\n",
                           retry_delay=0)
        self.assertEqual(rep["status"], "ok")
        self.assertEqual(rep["http_code"], 200)
        self.assertEqual(rep["attempts"], 1)
        self.assertIs(rep["stale"], False)
        self.assertGreater(rep["bytes"], 0)
        self.assertIsNone(rep["error"])

    def test_never_raises_on_transport_error(self):
        def boom(url, timeout):
            raise OSError("connect timeout")
        rep = fetch_source(_src(retries=1), transport=boom, retry_delay=0)
        self.assertEqual(rep["status"], "failed")
        self.assertIsNone(rep["text"])
        self.assertIn("connect timeout", rep["error"])

    def test_html_error_page_rejected(self):
        """200 + HTML 是网关/登录墙的典型形态, 不能当成规则列表。"""
        html = "<!DOCTYPE html><html><head><title>502</title></head></html>"
        rep = fetch_source(_src(), transport=lambda u, t: html, retry_delay=0)
        self.assertEqual(rep["status"], "failed")
        self.assertIn("HTML", rep["error"])

    def test_empty_source_rejected(self):
        rep = fetch_source(_src(), transport=lambda u, t: "  \n\n",
                           retry_delay=0)
        self.assertEqual(rep["status"], "failed")
        self.assertIn("空内容", rep["error"])

    def test_oversize_rejected(self):
        big = "||x.com^\n" * 20000          # ~180KB
        rep = fetch_source(_src(max_bytes=100000),
                           transport=lambda u, t: big, retry_delay=0)
        self.assertEqual(rep["status"], "failed")
        self.assertIn("max_bytes", rep["error"])

    def test_retries_counted(self):
        calls = []

        def flaky(url, timeout):
            calls.append(url)
            raise OSError("temporary")
        rep = fetch_source(_src(retries=3), transport=flaky, retry_delay=0)
        self.assertEqual(len(calls), 3)
        self.assertEqual(rep["attempts"], 3)
        self.assertEqual(rep["status"], "failed")

    def test_critical_flag_passthrough(self):
        rep = fetch_source(_src(critical=True), transport=lambda u, t: "! x\n",
                           retry_delay=0)
        self.assertIs(rep["critical"], True)


class SourceSummaryTest(unittest.TestCase):
    def test_legacy_stats_without_sources(self):
        out = render({"sources_total": 45})
        self.assertIn("没有 `sources[]`", out)

    def test_failed_and_stale_listed(self):
        stats = {"sources": [
            {"name": "ok", "status": "ok", "http_code": 200, "bytes": 1234,
             "elapsed_ms": 120, "attempts": 1, "stale": False,
             "critical": False, "error": None},
            {"name": "dead", "status": "failed", "http_code": 404, "bytes": 0,
             "elapsed_ms": 100, "attempts": 1, "stale": False,
             "critical": True, "error": "HTTP 404 (不重试)"},
            {"name": "cached", "status": "failed", "http_code": None,
             "bytes": 0, "elapsed_ms": 50, "attempts": 3, "stale": True,
             "critical": False, "error": "timeout"},
        ]}
        out = render(stats)
        self.assertIn("失败 **2**", out)
        self.assertIn("缓存兜底", out)
        self.assertIn("核心源失败", out)
        self.assertIn("`dead`", out)
        self.assertIn("🕒", out)

    def test_missing_file_is_not_fatal(self):
        """stats.json 不存在时返回 0 —— 摘要步骤不该把流水线弄红。"""
        self.assertEqual(summary_main(["/nonexistent/stats.json"]), 0)


if __name__ == "__main__":
    unittest.main()
