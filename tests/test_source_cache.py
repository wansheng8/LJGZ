# -*- coding: utf-8 -*-
"""源内容缓存兜底: 单元 + 端到端。

端到端这条最要紧: 「第一轮成功 → 第二轮该源挂掉 → 仍然出包, 并标记 stale」
就是"上游抖动不再拖垮发布"的可执行证明。
"""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

import merge_filters as mf
from ljgz import sourcecache


class SourceCacheUnitTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def test_roundtrip(self):
        sourcecache.save(self.dir, "easylist 中文/源", "||a.com^\n")
        self.assertEqual(sourcecache.load(self.dir, "easylist 中文/源"),
                         "||a.com^\n")

    def test_slug_is_stable_and_safe(self):
        self.assertEqual(sourcecache.source_slug("a b/c"), "a-b-c")
        self.assertEqual(sourcecache.source_slug(""), "source")
        self.assertEqual(sourcecache.source_slug("../../etc/passwd"),
                         "etc-passwd")

    def test_expired_cache_not_used(self):
        sourcecache.save(self.dir, "s", "||a.com^\n")
        meta = os.path.join(self.dir, sourcecache.source_slug("s") + ".json")
        with open(meta, "r", encoding="utf-8") as fh:
            info = json.load(fh)
        old = datetime.now(timezone.utc) - timedelta(days=30)
        info["saved_at"] = old.strftime("%Y-%m-%dT%H:%M:%SZ")
        with open(meta, "w", encoding="utf-8") as fh:
            json.dump(info, fh)
        self.assertIsNone(sourcecache.load(self.dir, "s", max_age_days=7))

    def test_missing_meta_not_used(self):
        sourcecache.save(self.dir, "s", "||a.com^\n")
        os.unlink(os.path.join(self.dir, sourcecache.source_slug("s") + ".json"))
        self.assertIsNone(sourcecache.load(self.dir, "s"))

    def test_corrupt_meta_not_used(self):
        sourcecache.save(self.dir, "s", "||a.com^\n")
        meta = os.path.join(self.dir, sourcecache.source_slug("s") + ".json")
        with open(meta, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        self.assertIsNone(sourcecache.load(self.dir, "s"))

    def test_env_override(self):
        os.environ["LJGZ_SOURCE_CACHE_MAX_AGE_DAYS"] = "abc"
        try:
            self.assertEqual(sourcecache.load_max_age_from_env(7.0), 7.0)
            os.environ["LJGZ_SOURCE_CACHE_MAX_AGE_DAYS"] = "2"
            self.assertEqual(sourcecache.load_max_age_from_env(7.0), 2.0)
        finally:
            os.environ.pop("LJGZ_SOURCE_CACHE_MAX_AGE_DAYS", None)


class StaleFallbackEndToEndTest(unittest.TestCase):
    """源挂掉 → 用缓存内容继续发布, 且 stats 明确标出 stale。"""

    def _config(self):
        d = tempfile.mkdtemp()
        path = os.path.join(d, "config.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"title": "t", "sources": [
                {"name": "good", "url": "https://good.example/a.txt"},
                {"name": "flaky", "url": "https://flaky.example/b.txt"},
            ]}, fh)
        return path, d

    def test_second_round_uses_cache(self):
        cfg, d = self._config()
        cache = os.path.join(d, "cache")
        out1 = os.path.join(d, "out1")

        def ok(url, timeout=30):
            if "flaky" in url:
                return "||flaky-ads.example^\n"
            return "||good-ads.example^\n"

        rep1 = mf.run(cfg, outdir=out1, transport=ok, retries=1,
                      retry_delay=0, cache_dir=cache)
        self.assertEqual(rep1["sources_failed"], 0)
        self.assertEqual(rep1["stats"]["sources_stale"], 0)

        # 第二轮: flaky 源彻底不可达
        def bad(url, timeout=30):
            if "flaky" in url:
                raise OSError("connection reset")
            return "||good-ads.example^\n"

        out2 = os.path.join(d, "out2")
        rep2 = mf.run(cfg, outdir=out2, transport=bad, retries=1,
                      retry_delay=0, cache_dir=cache)
        self.assertEqual(rep2["sources_failed"], 0, "有缓存兜底就不算失败")
        self.assertEqual(rep2["stats"]["sources_stale"], 1)
        with open(os.path.join(out2, "stats.json"), encoding="utf-8") as fh:
            st = json.load(fh)
        flaky = [s for s in st["sources"] if s["name"] == "flaky"][0]
        self.assertEqual(flaky["status"], "stale")
        self.assertIs(flaky["stale"], True)
        self.assertIn("connection reset", flaky["error"])
        # 缓存内容确实进了产物
        with open(os.path.join(out2, "all.txt"), encoding="utf-8") as fh:
            body = fh.read()
        self.assertIn("flaky-ads.example", body)

    def test_no_cache_means_failed(self):
        cfg, d = self._config()

        def bad(url, timeout=30):
            raise OSError("down")
        with self.assertRaises(mf.FetchError):
            mf.run(cfg, outdir=os.path.join(d, "o"), transport=bad,
                   retries=1, retry_delay=0,
                   cache_dir=os.path.join(d, "empty-cache"))


if __name__ == "__main__":
    unittest.main()
