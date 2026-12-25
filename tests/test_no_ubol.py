"""回归守卫: uBO Lite (MV3) 订阅已按用户决定移除, 仓库不得再出现 ubol 产物/字段/引用。"""

import json
import os
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class NoUbolArtifactTest(unittest.TestCase):
    def test_output_has_no_ubol(self):
        out = os.path.join(REPO, "output")
        if not os.path.isdir(out):
            self.skipTest("output/ 不在仓库里")
        bad = [f for f in os.listdir(out) if "ubol" in f.lower()]
        self.assertEqual([], bad, f"output/ 里出现 ubol 产物: {bad}")
        st_path = os.path.join(out, "stats.json")
        if os.path.exists(st_path):
            with open(st_path, encoding="utf-8") as fh:
                st = json.load(fh)
            badk = [k for k in st if "ubol" in k.lower()]
            self.assertEqual([], badk, f"stats.json 里出现 ubol 字段: {badk}")

    def test_code_docs_no_ubol_left(self):
        hits = []
        targets = ("ljgz", "tools", os.path.join(".github", "workflows"), "docs", "README.md")
        for rel in targets:
            p0 = os.path.join(REPO, rel)
            if os.path.isfile(p0):
                files = [p0]
            elif os.path.isdir(p0):
                files = [os.path.join(dp, f) for dp, _, fs in os.walk(p0) for f in fs]
            else:
                continue
            for f in files:
                if f.lower().endswith((".png", ".ico", ".jpg", ".zip")):
                    continue
                try:
                    with open(f, encoding="utf-8", errors="ignore") as fh:
                        t = fh.read()
                except OSError:
                    continue
                if "ubol" in t.lower():
                    hits.append(os.path.relpath(f, REPO))
        self.assertEqual([], hits[:5], f"仍有 ubol 引用: {hits[:5]}")


if __name__ == "__main__":
    unittest.main()
