# ITERATION_LOG

## iteration-001 — 2026-12-25 — 移除 uBO Lite (MV3) 订阅（用户决定）

**问题**：用户决定长期只用 uBlock Origin（完整版），uBOL (MV3) 订阅不再维护 →
`ubol.txt` / `ubol-part-01..03` 及全部相关代码/测试/文档/CI 守卫应删除。

**修改**：
- `ljgz/output.py`：删 `_ubol_extra()`、`write_outputs` 的 ubol 分支、stats 的 `ubol_parts/ubol_rules`
- 删 `tests/test_ubol_guidance.py`（8 项）；`tests/test_parts_lifecycle.py` 删 ubol 单测（1 项）→ 507→498
- `.github/workflows/update.yml`：删 ubol grep 守卫块 + `rule_lint output/ubol.txt`
- `README.md`：删 uBO Lite 卡片行/警告段/表格行；测试数 507→498；发布状态行去 ubol 字段
- `docs/index.html`：删 uBOL 卡片对象 + `renderParts('ubol.txt', …)`
- `docs/syntax-matrix.md`：删 uBOL 相关行（§6 行、解析器表行、源码落点行等）
- `docs/blocking-limits.md`：删 §3b（MV3 上限）与 §6（uBOL 0 条生效根因）
- 删除 `output/ubol.txt`、`output/ubol-part-01..03.txt`

**测试**：unittest 498 OK；ruff OK
**质量裁决**：PASS（待 CI 复验）
**下一轮**：T-002 等 CI，T-003 复查残留

## iteration-002 — 2026-12-25 — 清理 uBOL 残留 + README 发布状态同步 + 回归守卫

**任务**：
- T-003 复查 uBOL 残留 → 发现 `tests/test_adblocktesters.py` 注释残留 1 处 → 已改写
- 新增 `tests/test_no_ubol.py` 回归守卫（output/ 与 stats 无 ubol；代码/文档/工作流无 ubol 字样）
- README「发布状态」行从 run #486/`6b4b07f` 同步到 run #493/`bc45172`（新体积与 stats 数字，注明 uBO Lite 已移除）

**测试**：unittest 500（498+2）OK；ruff OK
**裁决**：PASS（待 CI #? 复验）

## iteration-003 — 2026-12-25 — 文档数字同步（测试数/发布状态）

- README 测试数 498→500（5 处，实际 500；迭代 002 加守卫后遗留的 ±2 漂移）
- README 发布状态行 → run #494/`ef21d67`（11:18）：ubo_rules 2,028,732、abp_rules 1,982,977、
  体积 61,456,485 / 57,092,760 / 62,428,254 B
- 扫描结论：stats 健康（upstream_invalid 90/3.47M=0.0026%、unknown_mods_total 0、integrity_warnings []）
- 测试 500 OK；ruff pass
