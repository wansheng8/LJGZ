# CURRENT_STATE

- 分支：main（本地与 origin 同步）
- 最近迭代：iteration-006（2026-12-26）→ docs/index.html 删 partBox/renderParts 死代码；README「48 个上游」→ 43
- 测试：**490** 项（unittest，全过）；ruff pass
- 产物（单文件，不分卷）：all.txt 39.93MB / ubo.txt 38.95MB / abp.txt 34.59MB / adguard.txt 7.63MB / hosts.txt / domains.txt / whitelist.txt
- stats：ubo_rules 1,017,409 / abp_rules 971,472 / domains_unique 310,106 / network_unique 483,171 / cosmetic_unique 214,277
- 上游源：**43/43 ok**（停用 5 个重叠 DNS 大表：hagezi-tif / hagezi-pro-plus / adrules-dns / oisd-full / adguard-dns-filter，`enabled=false` 可逆）
- extra_rules：229 条
- uBO Lite 已整体移除（tests/test_no_ubol.py 守护）；分卷机制已取消
- 已知遗留（见 NEXT_TASKS.md）：
  1. `data.bilibili.com` 因上游例外被放弃整域拦截（DNS 层缺一条）
  2. 浏览器层订阅（ubo.txt）的 YouTube 贴片属同域，DNS 层拦不了
  3. 门禁过渡值待收紧：`--min-volume-ratio 0.45`（回 0.9）、`--max-removed-ratio 0.8`（回 0.2）——等新体积基线稳定 2-3 轮后
