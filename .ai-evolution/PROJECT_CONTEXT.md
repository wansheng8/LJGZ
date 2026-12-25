# PROJECT_CONTEXT

LJGZ = 多上游广告过滤规则合并项目（Python + GitHub Actions）。
订阅产物（GitHub Pages https://wansheng8.github.io/LJGZ/）：
- all.txt — AdGuard 浏览器扩展（超集）
- ubo.txt — uBlock Origin（完整版，MV2/FF）
- abp.txt — Adblock Plus
- adguard.txt — AdGuard Home / AdGuard DNS（纯域名 + 少量 DNS 修饰符）
- hosts.txt / domains.txt — Pi-hole / NextDNS 等 DNS 层
- whitelist.txt — AGH 第二订阅（DNS 白名单）

上游源 48 个（config.json sources）+ 本地补充 extra_rules（当前 228 条，含基准站 bait 类名/探针、
国内/国外 App 广告 SDK 域名等）。
