# CURRENT_STATE

- 分支：main（本地与 origin 同步）
- 最近迭代：iteration-010（2026-12-29）→ ABP scriptlet→snippet 镜像 (uBO/AdGuard scriptlet → ABP #$#snippet, ABP snippet 库 45 + uBO 别名) — abp_rules 608,021→612,542 (converted 8,231→14,349); CI #525 全绿 → 构建 6856e01
- 测试：**515** 项（unittest，全过）；ruff pass
- 产物（单文件，不分卷）：all.txt 26.11MB / ubo.txt 25.13MB / abp.txt 20.83MB / adguard.txt 7.36MB (git blob, build 906e90a) / hosts.txt / domains.txt / whitelist.txt
- stats（build 6856e01, 2026-12-29）：ubo_rules 653,879 / abp_rules 612,542 / total 661,172
- 上游源：**43/43 ok**（停用 5 个重叠 DNS 大表：hagezi-tif / hagezi-pro-plus / adrules-dns / oisd-full / adguard-dns-filter，`enabled=false` 可逆）
- extra_rules：229 条
- uBO Lite 已整体移除（tests/test_no_ubol.py 守护）；分卷机制已取消
- 已知遗留（见 NEXT_TASKS.md）：
  1. `data.bilibili.com` 因上游例外被放弃整域拦截（DNS 层缺一条）
  2. 浏览器层订阅（ubo.txt）的 YouTube 贴片属同域，DNS 层拦不了
  3. 门禁过渡值待收紧：`--min-volume-ratio 0.45`（回 0.9）、`--max-removed-ratio 0.8`（回 0.2）——等新体积基线稳定 2-3 轮后
