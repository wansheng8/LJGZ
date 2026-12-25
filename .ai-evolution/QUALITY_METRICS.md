# QUALITY_METRICS

| 指标 | iteration-000 (前) | iteration-001 (后) |
|---|---|---|
| unittest | 507 | 498（删 uBOL 专属 9 项） |
| ruff | pass | pass |
| 产物数 | 7+分卷 | 6+分卷（去 ubol） |
| 上游源 ok | 48/48 | 48/48 |
| extra_rules | 228 | 228 |
| 真实基准 | adblockbench 83/B、adblocktesters 94%（uBOL 浏览器） | 不再维护 uBOL——参考值 |

口径：测试数只统计离线 unittest；基准为 uBOL 时代实测（已不维护）。

iteration-002: unittest 500, ruff pass, ubol 残留(répo) = 0, README 状态行=run #493/bc45172
