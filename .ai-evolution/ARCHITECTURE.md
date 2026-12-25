# ARCHITECTURE (2026-12-24)

- `merge_filters.py` — 入口：拉取 48 源 → 合并去重 → 写产物（`ljgz/*`）。
- `ljgz/` — 核心：解析/合并/方言（`dialects.py`：to_ubo/to_abp）、输出（`output.py`：
  `write_outputs` / `_write_variant` / `_header_lines`）、统计。
- `tools/` — 校验：`rule_lint.py`、`pipeline_gate.py`、`match_probe.py`、`abb_probe.py`、`adt_probe.py`、
  `abp_testpages_check.py` 等。
- `tests/` — 498 项离线单测（unittest，无网络）。
- `.github/workflows/update.yml` — 定时+推送触发：测试 → 合并 → 门禁 → 基准探针 → 发布 Pages → 自动提交。
- `docs/` — syntax-matrix.md（客户端语法矩阵）、blocking-limits.md、index.html（订阅页）。
- 产物形态：整域块 `||d^` + 网络规则 + 元素隐藏 + scriptlet + 例外；分卷（all/ubo/abp-part-NN）≤20MB。
