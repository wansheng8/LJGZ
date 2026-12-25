# SYSTEM_RULES — 本项目自主进化约束

- 只做**有证据**的修改；每个结论给出处（官方文档/官方解析器实测/文件行号）。
- 验证入口（缺一不可）：`python -m unittest discover -s tests`、`python -m ruff check .`、
  CI 门禁（pipeline_gate / rule_lint / match_probe / abb_probe / adt_probe）。
- 不通过"删测试/降门槛"过关。改动涉及产物形态的，必须同步：`config.json` → 代码 → 文档 → 测试。
- 产物由 CI（`.github/workflows/update.yml`）自动构建后提交，本地不手改 `output/`。
- 不写密钥/凭据；不 commit 临时脚本（临时文件放 %LOCALAPPDATA%/Temp/ljgz_scans）。
- 高风险改动（对外订阅形态、删除产物、改公开接口）须先向用户确认。
- 历史：2026-12-24 用户决定 **移除 uBO Lite (MV3) 产物 ubol.txt/分卷**，只保留 uBlock Origin（ubo.txt 等）。
