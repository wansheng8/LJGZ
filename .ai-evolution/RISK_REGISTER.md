# RISK_REGISTER

| 风险 | 等级 | 说明 |
|---|---|---|
| CI 构建后 stats 仍有 ubol_* | 低 | 下一轮构建即消；可加断言防回归 |
| 文档残留 uBOL 引用 | 低 | grep 复查 |
| 移除 ubol 影响订阅页 JS | 已处理 | index js 语法已 node 校验；测试 498 通过 |
| AGH 同域广告无解 | 中 | 已告知用户：需浏览器层 ubo.txt |
