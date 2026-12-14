# -*- coding: utf-8 -*-
"""文档卫生: BOM 不得重复累积, 已确认不可达的镜像链接不得回流。

背景: 提交 6d46b9e 号称清理 BOM, 实际只把 README 的 4 个 U+FEFF 变成 4 个
(本地工作区更多), 越清理越多。这条测试把"同一文件里 BOM 最多 1 个"锁死。
另: cdn.statically.io 与 raw.githack.com 实测连接失败 (HTTP 000), 文档里
再出现它们的订阅地址就是把用户送去一个连不上的链接。
"""
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)


def _read(name):
    with open(os.path.join(REPO, name), encoding="utf-8") as f:
        return f.read()


class DocsHygieneTest(unittest.TestCase):
    DOCS = ("README.md", "REPORT.md", "docs/index.html")

    def test_no_repeated_bom(self):
        for name in self.DOCS:
            path = os.path.join(REPO, name)
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8") as f:
                text = f.read()
            self.assertLessEqual(
                text.count("\ufeff"), 1,
                "%s 含 %d 个 U+FEFF (重复 BOM)" % (name, text.count("\ufeff")))

    def test_dead_mirrors_not_linked(self):
        """不可达镜像只能出现在“已移除”说明里, 不能出现在订阅地址中。"""
        for name in ("README.md", "docs/index.html"):
            text = _read(name)
            for bad in re.findall(r"https?://cdn\.statically\.io/gh/\S+", text):
                self.fail("%s 仍链到不可达镜像: %s" % (name, bad))
            for bad in re.findall(r"https?://raw\.githack\.com/\S+", text):
                self.fail("%s 仍链到不可达镜像: %s" % (name, bad))

    def test_jsdelivr_only_for_small_files(self):
        """jsDelivr 只允许出现在 whitelist.txt 这类小文件上 (20MB 上限)。"""
        readme = _read("README.md")
        for line in readme.splitlines():
            if "cdn.jsdelivr.net" not in line:
                continue
            self.assertIn("whitelist.txt", line,
                          "README 把 jsDelivr 用在大文件上: %r" % line[:120])


if __name__ == "__main__":
    unittest.main()
