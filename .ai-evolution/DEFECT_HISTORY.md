# DEFECT_HISTORY（历史缺陷 / 避免复发）

| 日期 | 缺陷 | 根因 | 修复 |
|---|---|---|---|
| 2026-12-14 | uBOL 装 ubo.txt 整批失败 | DNR 30k 上限：4 卷 53,835 条 > 30,000 被整批拒 | 曾产 ubol.txt（已于 2026-12-25 随 uBOL 移除） |
| 2026-12-24 | ABP 1,644 条 InvalidFilter | ABP 不认 3p/1p/object-subrequest、短通用 URL、非 ASCII domain | dialects ABP_RENAME/punycode/长度/去重（含 6 条守护测试） |
| 2026-12-24 | uBOL 用户规则 0 条生效 | regex 配额 1000 (session 749 + special 200 + 我们 214)、41/214 regexString 非法 (lookaround/2KB)、priority 10 < redirect 16 | 曾删 /regex/ + $important 补丁（uBOL 已移除） |
| 2026-12-24 | adblockbench 64→71、adblocktesters 79→94 | 缺 bait 类名/缺 $domain 层 | extra_rules 补 59 条 + $important 9 条 |
| 2026-12-25 | 红果/穿山甲 App 广告 DNS 不拦 | 上游源缺 pangolin-sdk-toutiao 等域名 | extra_rules 增 5 条（穿山甲 3 + cm./data.bilibili.com） |
| 2026-12-25 | 国外 SDK 缺 inmobi/appsflyer | 上游无整域、但有子域 | extra_rules 增 2 条（被例外折叠但子域 134/64 条已覆盖） |
