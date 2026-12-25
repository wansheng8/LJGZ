# CURRENT_STATE

- 分支：main（本地==origin，除本次迭代提交）
- 最近迭代：iteration-001（2026-12-25）→ 移除 uBO Lite (MV3) 产物
- 测试：498 项（unittest，删了 test_ubol_guidance.py 8 项 + test_parts_lifecycle ubol 1 项）
- ruff：pass
- 关键产物：all.txt / ubo.txt / abp.txt / adguard.txt / hosts.txt / domains.txt / whitelist.txt
  （ubol.txt 及 ubol-part-01..03 已删除）
- 上游源：48/48 ok
- extra_rules：228 条
- 已知遗留（见 NEXT_TASKS.md）：
  1. stats.json 里 ubol_* 字段将在下一轮 CI 构建后自然消失（当前本地残留可忽略）
  2. data.bilibili.com 因上游例外被放弃整域拦截（DNS 层缺一条）
  3. uBOL 相关文档清理（syntax-matrix §6 "MV3 硬上限" 表、blocking-limits §4 等已删/已改，残留需复查）
  4. 浏览器层订阅（ubo.txt）的 YouTube/贴片等属客户端能力，非规则问题
