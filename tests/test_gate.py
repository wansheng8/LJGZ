# -*- coding: utf-8 -*-
"""发布门禁判定: 源分级 (critical / 普通源) 与体积相对下限。"""
from __future__ import annotations

import unittest

from ljgz.gate import (
    source_gate_verdict,
    total_rules,
    volume_gate_verdict,
)


def _src(name, status="ok", critical=False, stale=False):
    return {"name": name, "status": status, "critical": critical,
            "stale": stale, "error": None if status == "ok" else "boom"}


def _stats(*sources, **vol):
    s = {"sources": list(sources)}
    s.update(vol)
    return s


class SourceGateTest(unittest.TestCase):
    def test_all_ok(self):
        v = source_gate_verdict(_stats(_src("a"), _src("b", critical=True)))
        self.assertTrue(v["ok"])
        self.assertEqual(v["blockers"], [])

    def test_critical_failure_blocks(self):
        v = source_gate_verdict(_stats(_src("core", "failed", critical=True)))
        self.assertFalse(v["ok"])
        self.assertIn("核心源", v["blockers"][0])
        self.assertEqual(v["critical_failed"], ["core"])

    def test_single_noncritical_failure_passes(self):
        """这是加新源的正常剧本: 新源挂掉, 发布照常。"""
        v = source_gate_verdict(_stats(_src("a"), _src("new", "failed")))
        self.assertTrue(v["ok"])
        self.assertEqual(v["noncritical_failed"], ["new"])
        self.assertTrue(any("已跳过" in w for w in v["warnings"]))

    def test_three_failures_still_pass(self):
        v = source_gate_verdict(_stats(*[_src(f"s{i}", "failed") for i in range(3)]))
        self.assertTrue(v["ok"])

    def test_four_failures_block(self):
        """失败面过大不再是"个别抖动", 而是系统性故障。"""
        v = source_gate_verdict(_stats(*[_src(f"s{i}", "failed") for i in range(4)]))
        self.assertFalse(v["ok"])
        self.assertIn("超过上限", v["blockers"][0])

    def test_stale_counts_as_ok_but_warned(self):
        v = source_gate_verdict(_stats(_src("a"),
                                       _src("core", "stale", critical=True,
                                            stale=True)))
        self.assertTrue(v["ok"], "critical 源走缓存兜底不该阻断")
        self.assertEqual(v["stale"], ["core"])
        self.assertTrue(any("缓存" in w for w in v["warnings"]))

    def test_threshold_is_configurable(self):
        st = _stats(*[_src(f"s{i}", "failed") for i in range(2)])
        self.assertTrue(source_gate_verdict(st, max_noncritical_failed=2)["ok"])
        self.assertFalse(source_gate_verdict(st, max_noncritical_failed=1)["ok"])

    def test_legacy_stats_without_detail(self):
        self.assertTrue(source_gate_verdict({"sources_failed": 0})["ok"])
        v = source_gate_verdict({"sources_failed": 2})
        self.assertFalse(v["ok"])
        self.assertIn("无逐源明细", v["blockers"][0])


class VolumeGateTest(unittest.TestCase):
    def test_total_rules(self):
        self.assertEqual(total_rules({"domains_unique": 3, "network_unique": 2,
                                      "cosmetic_unique": 1,
                                      "exceptions_unique": 4}), 10)

    def test_within_tolerance(self):
        cur = {"domains_unique": 950}
        prev = {"domains_unique": 1000}
        v = volume_gate_verdict(cur, prev)
        self.assertTrue(v["ok"])
        self.assertEqual(v["current"], 950)
        self.assertEqual(v["previous"], 1000)

    def test_drop_below_ninety_percent_blocks(self):
        v = volume_gate_verdict({"domains_unique": 800},
                                {"domains_unique": 1000})
        self.assertFalse(v["ok"])
        self.assertIn("80.0%", v["blockers"][0])

    def test_exactly_ninety_percent_passes(self):
        self.assertTrue(volume_gate_verdict({"domains_unique": 900},
                                            {"domains_unique": 1000})["ok"])

    def test_no_baseline_skips(self):
        v = volume_gate_verdict({"domains_unique": 500}, {})
        self.assertTrue(v["ok"])
        self.assertTrue(v["warnings"])

    def test_empty_product_blocks(self):
        self.assertFalse(volume_gate_verdict({"domains_unique": 0},
                                             {"domains_unique": 1000})["ok"])


class GateCliTest(unittest.TestCase):
    def test_cli_exit_code(self):
        import json
        import os
        import tempfile

        from ljgz.gate import main as gate_main

        d = tempfile.mkdtemp()
        ok = os.path.join(d, "ok.json")
        bad = os.path.join(d, "bad.json")
        with open(ok, "w", encoding="utf-8") as fh:
            json.dump(_stats(_src("a"), domains_unique=1000), fh)
        with open(bad, "w", encoding="utf-8") as fh:
            json.dump(_stats(_src("core", "failed", critical=True),
                             domains_unique=1000), fh)
        self.assertEqual(gate_main([ok]), 0)
        self.assertEqual(gate_main([bad]), 1)

    def test_cli_missing_file_fails(self):
        from ljgz.gate import main as gate_main
        self.assertEqual(gate_main(["/nonexistent/x.json"]), 1)


if __name__ == "__main__":
    unittest.main()
