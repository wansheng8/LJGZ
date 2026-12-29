# -*- coding: utf-8 -*-
"""流水线门禁: AST 不可解析率、上游完整性、差分阈值与匹配回归探针。"""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir)))

import merge_filters as mf  # noqa: E402
from tools import (  # noqa: E402
    fuzz_parse,
    match_probe,
    pipeline_gate,
)
from tools import rule_lint as rl  # noqa: E402


def _tmpfile(lines):
    fd, path = tempfile.mkstemp(suffix=".txt", text=True)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    return path


class TestAstCounters(unittest.TestCase):
    def test_add_lines_reports_invalid_per_source(self):
        m = mf.Merger()
        summary = m.add_lines([
            "! comment",
            "||ads.example.com^",
            "@|bad-prefix.example.com^",     # 单个 @ → 不可解析
            "junk line",                      # 空格 → 不可解析
            "0.0.0.0 tracker.example.com",
        ], source="src-a")
        self.assertEqual(summary, {"lines": 5, "candidates": 4,
                                   "invalid": 2, "rules": 2})
        stats = m.finalize().stats
        self.assertEqual(stats["upstream_lines"], 5)
        self.assertEqual(stats["upstream_candidates"], 4)
        self.assertEqual(stats["upstream_invalid"], 2)
        self.assertAlmostEqual(stats["upstream_invalid_rate"], 0.5)
        self.assertEqual(stats["invalid_by_source"], {"src-a": 2})

    def test_dead_modifier_rule_not_counted_as_parsed(self):
        """修饰符被字面 $ 切坏的规则会被丢弃, 不能计入逐源可解析规则数。"""
        m = mf.Merger()
        summary = m.add_lines(["||blob.example/$web/*index.html$doc"],
                              source="src-b")
        self.assertEqual(summary["invalid"], 0)
        self.assertEqual(summary["rules"], 0)
        self.assertEqual(m._dead_mod_dropped, 1)


class TestUpstreamIntegrity(unittest.TestCase):
    def test_truncation_detected_but_small_and_new_sources_ignored(self):
        prev = {"source_rule_counts": {"big": 1000, "small": 10, "gone": 500}}
        current = {"big": 600, "small": 1, "new": 500}
        warns = mf.upstream_integrity_warnings(prev, current)
        self.assertEqual([w["name"] for w in warns], ["big"])
        self.assertEqual(warns[0]["previous"], 1000)
        self.assertEqual(warns[0]["current"], 600)
        self.assertAlmostEqual(warns[0]["drop_ratio"], 0.4)

    def test_no_previous_stats_is_not_a_warning(self):
        self.assertEqual(mf.upstream_integrity_warnings({}, {"a": 1}), [])


class TestTruncatedSourcesRetry(unittest.TestCase):
    def test_byte_drop_detected(self):
        prev = {"sources": [{"name": "adguard-tracking", "bytes": 20_000_000}]}
        reports = {"adguard-tracking": {"status": "ok", "bytes": 6_000_000}}
        self.assertEqual(mf.truncated_sources(reports, prev), ["adguard-tracking"])

    def test_normal_failed_and_small_ignored(self):
        prev = {"sources": [
            {"name": "normal", "bytes": 1_000_000},
            {"name": "fail", "bytes": 2_000_000},
            {"name": "small", "bytes": 50_000},
        ]}
        reports = {
            "normal": {"status": "ok", "bytes": 900_000},
            "fail": {"status": "failed", "bytes": 0},
            "small": {"status": "ok", "bytes": 10},
        }
        self.assertEqual(mf.truncated_sources(reports, prev), [])

    def test_no_prev_stats_no_flag(self):
        self.assertEqual(
            mf.truncated_sources({"a": {"status": "ok", "bytes": 1}}, {}), [])


class TestAllowShrinkSources(unittest.TestCase):
    def test_allow_shrink_skips_integrity_warning(self):
        srcs = [{"name": "a", "allow_shrink": True}, {"name": "b"}]
        self.assertEqual(mf.allowed_shrink_sources(srcs), {"a"})
        prev = {"source_rule_counts": {"a": 5000, "b": 5000}}
        cur = {"a": 1000, "b": 1000}
        allow = mf.allowed_shrink_sources(srcs)
        kept = [w["name"] for w in mf.upstream_integrity_warnings(prev, cur)
                if w["name"] not in allow]
        self.assertEqual(kept, ["b"])

    def test_load_sources_preserves_allow_shrink(self):
        cfg = {"title": "t", "sources": [{"name": "x",
                "url": "https://e.com/a.txt", "allow_shrink": True}]}
        fd, path = tempfile.mkstemp(suffix=".json", text=True)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(cfg, fh)
        try:
            srcs = mf.load_sources(path)
        finally:
            os.remove(path)
        self.assertTrue(srcs[0]["allow_shrink"])

    def test_allow_shrink_empty(self):
        self.assertEqual(mf.allowed_shrink_sources([]), set())
        self.assertEqual(mf.allowed_shrink_sources([{"name": "x"}]), set())


class TestPipelineGate(unittest.TestCase):
    def _stats(self, **over):
        stats = {
            "upstream_lines": 200,
            "upstream_candidates": 100,
            "upstream_rules": 99,
            "upstream_invalid": 1,
            "upstream_invalid_rate": 0.01,
            "source_rule_counts": {"a": 99},
            "integrity_warnings": [],
        }
        stats.update(over)
        return stats

    def test_ok(self):
        self.assertEqual(pipeline_gate.evaluate(self._stats(), 0.02), [])

    def test_invalid_rate_and_inconsistent_rate(self):
        errors = pipeline_gate.evaluate(
            self._stats(upstream_invalid=5, upstream_invalid_rate=0.05), 0.02)
        self.assertTrue(any("AST 不可解析率" in e for e in errors))
        errors = pipeline_gate.evaluate(
            self._stats(upstream_invalid=5, upstream_invalid_rate=0.01), 0.02)
        self.assertTrue(any("不一致" in e for e in errors))

    def test_missing_fields_and_truncation(self):
        errors = pipeline_gate.evaluate({"upstream_invalid": 0}, 0.02)
        self.assertTrue(any("缺少字段" in e for e in errors))
        errors = pipeline_gate.evaluate(self._stats(integrity_warnings=[
            {"name": "a", "previous": 1000, "current": 100, "drop_ratio": 0.9},
        ]), 0.02)
        self.assertTrue(any("疑似截断" in e for e in errors))

    def test_cli_exit_codes(self):
        good = _tmpfile([json.dumps(self._stats())])
        bad = _tmpfile([json.dumps(
            self._stats(upstream_invalid=10,
                        upstream_invalid_rate=0.1,
                        integrity_warnings=[{"name": "a", "previous": 9,
                                             "current": 1, "drop_ratio": 0.9}]))])
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(pipeline_gate.main([good]), 0)
                self.assertEqual(pipeline_gate.main([bad]), 1)
        finally:
            os.unlink(good)
            os.unlink(bad)


class TestMatchProbe(unittest.TestCase):
    def _ruleset(self, lines):
        path = _tmpfile(lines)
        try:
            return match_probe.RuleSet().load(path)
        finally:
            os.unlink(path)

    def test_domain_subdomain_and_exception(self):
        rs = self._ruleset([
            "||ads.example.com^",
            "@@||good.ads.example.com^$document",
            "||script-only.test^$script",
            "||skipped.test^$domain=a.com",
        ])
        self.assertEqual(rs.verdict("https://x.ads.example.com/a"), "block")
        self.assertEqual(rs.verdict("https://good.ads.example.com/"), "allow")
        self.assertEqual(
            rs.verdict("https://good.ads.example.com/a.js", "script"), "block")
        self.assertEqual(rs.verdict("https://script-only.test/", "document"), "allow")
        self.assertEqual(rs.verdict("https://script-only.test/a.js", "script"), "block")
        # 含 =值 的规则不参与离线判定, 不能误拦
        self.assertEqual(rs.verdict("https://skipped.test/"), "allow")

    def test_important_precedence(self):
        rs = self._ruleset([
            "||imp-block.test^$important",
            "@@||imp-block.test^$document",
            "||imp-exc.test^$important",
            "@@||imp-exc.test^$important",
        ])
        self.assertEqual(rs.verdict("https://imp-block.test/"), "block")
        self.assertEqual(rs.verdict("https://imp-exc.test/"), "allow")

    def test_dataset_file_is_valid(self):
        path = os.path.join(os.path.dirname(__file__), "data", "regressions.tsv")
        samples = match_probe._load_dataset(path)
        self.assertGreaterEqual(len(samples), 10)
        self.assertTrue(all(s[3] in ("block", "allow") for s in samples))


class TestDeltaGate(unittest.TestCase):
    def test_removal_ratio_gate(self):
        old = _tmpfile(["||a%d.example.com^" % i for i in range(10)])
        new = _tmpfile(["||a%d.example.com^" % i for i in range(5)])
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                strict = rl.main([new, "--baseline", old,
                                  "--max-removed-ratio", "0.2"])
                loose = rl.main([new, "--baseline", old,
                                 "--max-removed-ratio", "0.9"])
            self.assertEqual(strict, 1)
            self.assertEqual(loose, 0)
        finally:
            os.unlink(old)
            os.unlink(new)


class TestFuzzTool(unittest.TestCase):
    def test_short_fuzz_run(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(fuzz_parse.run(200, 7, 50), 0)


if __name__ == "__main__":
    unittest.main()
