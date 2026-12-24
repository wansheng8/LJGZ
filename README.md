<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=0:090218,45:3b0764,80:ff007f,100:00f0ff&height=180&section=header&text=LJGZ%20//%20CYBER%20FILTER%20NET&fontSize=28&fontColor=00f0ff&fontFamily=Courier&animation=fadeIn" width="100%" alt="LJGZ Cyberpunk Banner"/>

<a href="https://wansheng8.github.io/LJGZ/">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=700&size=19&duration=2600&pause=900&color=FF007F&center=true&vCenter=true&width=660&height=44&lines=%3E+BOOTING_NEURAL_FILTER_MATRIX...;%3E+ARBITRATION_ENGINE%3A+%5BONLINE+%2F%2F+ZERO_LEAK%5D;%3E+TARGETS%3A+uBO+%2F+AdGuard+%2F+Pi-hole+%2F+DNS;%3E+AUTO_SYNC+%40+08%3A00+%26+20%3A00+UTC%2B8" alt="Typing SVG"/>
</a>

<p>
  <img src="https://wansheng8.github.io/LJGZ/badge-rules.svg" alt="规则总数"/>
  <img src="https://wansheng8.github.io/LJGZ/badge-domains.svg" alt="拦截域名"/>
  <img src="https://wansheng8.github.io/LJGZ/badge-updated.svg" alt="北京时间更新"/>
  <img src="https://wansheng8.github.io/LJGZ/badge-cadence.svg" alt="更新节奏"/>
</p>
<p>
  <img src="https://wansheng8.github.io/LJGZ/badge-compat.svg" alt="兼容"/>
  <img src="https://github.com/wansheng8/LJGZ/actions/workflows/update.yml/badge.svg" alt="工作流"/>
</p>

**🌐 [广告过滤订阅终端](https://wansheng8.github.io/LJGZ/)** — 点开即复制，无需读文档

</div>

```text
root@night-city-ljgz:~# cat /etc/ljgz/manifest.conf
╔══════════════════════════════════════════════════════════════════════╗
║ KERNEL    :: ljgz (parser · merger · fetcher · output)               ║
║ PROTOCOL  :: ABP / uBO / AdGuard / Pi-hole / Hosts / Plain Domains   ║
║ TELEMETRY :: 350 Unit Tests · Ruff Lint · 100/100 Benchmark          ║
║ UPLINK    :: 08:00 & 20:00 UTC+8 (Auto-Build · Quality Gate · Pages) ║
╚══════════════════════════════════════════════════════════════════════╝
```

---

## `> 01 //` 快速订阅端点

| 场景 | 首选 (GitHub Pages) | 备选 (ghproxy 镜像；jsDelivr 仅白名单) | 备用 (Raw) |
|---|---|---|---|
| 🧩 **uBlock Origin**<br><sub>uBO 完整版 · Firefox / MV2 浏览器</sub> | [**ubo.txt**](https://wansheng8.github.io/LJGZ/ubo.txt)<br><sub>脚本注入已转 `##+js(...)` · 约 57MB</sub> | [ubo.txt](https://ghproxy.net/https://raw.githubusercontent.com/wansheng8/LJGZ/main/output/ubo.txt) | [ubo.txt](https://raw.githubusercontent.com/wansheng8/LJGZ/main/output/ubo.txt) |
| 🧩 **AdGuard 浏览器扩展**<br><sub>AdGuard for Chrome / Edge / Firefox</sub> | [**all.txt**](https://wansheng8.github.io/LJGZ/all.txt)<br><sub>AdGuard 方言超集 · 约 58MB</sub><br><sub>分卷：[1](https://wansheng8.github.io/LJGZ/all-part-01.txt) 起，卷数以订阅页为准</sub> | [all.txt](https://ghproxy.net/https://raw.githubusercontent.com/wansheng8/LJGZ/main/output/all.txt) | [all.txt](https://raw.githubusercontent.com/wansheng8/LJGZ/main/output/all.txt) |
| 🧩 **Adblock Plus**<br><sub>ABP 4.x · 不支持脚本注入</sub> | [**abp.txt**](https://wansheng8.github.io/LJGZ/abp.txt)<br><sub>已剥离 `#%#` / `##+js` / CSS 注入 · 保留 ABP snippet · 约 53MB</sub> | [abp.txt](https://ghproxy.net/https://raw.githubusercontent.com/wansheng8/LJGZ/main/output/abp.txt) | [abp.txt](https://raw.githubusercontent.com/wansheng8/LJGZ/main/output/abp.txt) |
| 🧩 **uBO Lite (MV3)**<br><sub>Chrome / Edge / QQ 浏览器 · 动态规则上限 30,000</sub> | [**ubol.txt**](https://wansheng8.github.io/LJGZ/ubol.txt)<br><sub>整域块 + 网络例外 + 域名级元素隐藏/scriptlet · ≈1,495,000 条 → 实测编译成 **13,700 条 DNR 规则**（预算 30,000）+ 155k 条 content-script 规则 · 约 40MB</sub><br><sub>分卷：`ubol-part-01` 起，卷数以订阅页为准</sub> | [ubol.txt](https://ghproxy.net/https://raw.githubusercontent.com/wansheng8/LJGZ/main/output/ubol.txt) | [ubol.txt](https://raw.githubusercontent.com/wansheng8/LJGZ/main/output/ubol.txt) |
| 🕳 **Pi-hole / hosts**<br><sub>Pi-hole · SwitchHosts · 路由器</sub> | [hosts.txt](https://wansheng8.github.io/LJGZ/hosts.txt) | [hosts.txt](https://ghproxy.net/https://raw.githubusercontent.com/wansheng8/LJGZ/main/output/hosts.txt) | [hosts.txt](https://raw.githubusercontent.com/wansheng8/LJGZ/main/output/hosts.txt) |
| 🏠 **AdGuard Home**<br><sub>AdGuard Home · AdGuard DNS</sub> | [adguard.txt](https://wansheng8.github.io/LJGZ/adguard.txt) | [adguard.txt](https://ghproxy.net/https://raw.githubusercontent.com/wansheng8/LJGZ/main/output/adguard.txt) | [adguard.txt](https://raw.githubusercontent.com/wansheng8/LJGZ/main/output/adguard.txt) |
| 📃 **纯域名列表**<br><sub>Cloudflare Gateway · NextDNS</sub> | [domains.txt](https://wansheng8.github.io/LJGZ/domains.txt) | [domains.txt](https://ghproxy.net/https://raw.githubusercontent.com/wansheng8/LJGZ/main/output/domains.txt) | [domains.txt](https://raw.githubusercontent.com/wansheng8/LJGZ/main/output/domains.txt) |
| ✅ **DNS 白名单**<br><sub>整域/精确例外 · 非通用兜底</sub> | [whitelist.txt](https://wansheng8.github.io/LJGZ/whitelist.txt) | [whitelist.txt](https://cdn.jsdelivr.net/gh/wansheng8/LJGZ@main/output/whitelist.txt) | [whitelist.txt](https://raw.githubusercontent.com/wansheng8/LJGZ/main/output/whitelist.txt) |

> [!IMPORTANT]
> **三种浏览器扩展各有专用文件，别再共用一个 `all.txt`。** `all.txt` 是 AdGuard 方言超集：AdGuard 扩展全支持；uBO 不认 `#%#` / `#$#` / `#?#`，ABP 不认 `##+js` / `##^` 且把 `#$#` 当 snippet —— 直接订阅 `all.txt` 会静默丢掉数万条规则。uBO 用 [ubo.txt](https://wansheng8.github.io/LJGZ/ubo.txt)，ABP 用 [abp.txt](https://wansheng8.github.io/LJGZ/abp.txt)。
>
> ⚠️ **uBO Lite（MV3）千万不要订阅 `ubo.txt` 或四卷分卷 —— 会整批安装失败、规则数归零。** uBOL 把导入列表编译成 `declarativeNetRequest` 动态规则，Chromium 的硬上限是 `MAX_NUMBER_OF_DYNAMIC_RULES = 30000`（[Chrome 扩展文档](https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest)）。用 uBOL 2026.1103.1743 自带编译器实测：`ubo-part-01..04` = 89 + 12,747 + 31,371 + 9,628 = **53,835 条 DNR 规则 > 30,000**，`updateDynamicRules` 被整体拒绝（先删旧规则再装新的），结果导入列表 **0 条生效**，浏览器里所有广告都会回来；其中 `ubo-part-03` 单独就 31,371 条，装不下。**uBOL 只订 `ubol.txt`**（整域块 + 网络例外 + 域名级元素隐藏/scriptlet，≈1,495,000 条 → 实测 **13,700 条 DNR 规则**，稳在 30,000 预算内；分卷 `ubol-part-01..03` 同理）。`adguard.txt` 是 AdGuard Home 的 DNS 版，内容近似但别混用。
>
> **发布状态（2026-12-24 20:09 实测，CI run #486 全绿后，commit `6b4b07f`）**：`ubo.txt` 200 / 61,379,178 B、`abp.txt` 200 / 57,015,731 B、`all.txt` 200 / 62,350,987 B、`ubol.txt` 200 / 42,370,765 B（**uBO Lite 专用，已剔除 /regex/ 规则**），Pages 已部署（48/48 源全 ok，线上 stats：`ubo_rules` 2,025,377、`abp_rules` 1,979,622、`ubol_rules` 1,494,431）；分卷 `ubo-part-01..04`、`abp-part-01..04`、`all-part-01..04`、`ubol-part-01..03` 同样已发布，每卷 < 20MB。客户端解析器实测：ubo-core 18/18；adblockpluscore 0 条非法；agtree 0 语法错误；ubol 分卷编译 12,787 条 DNR（2 / 3,140 / 9,645；含 49 条 regex，低于 1000 配额）；uBOL 面板：内置 25,070 + 导入 3,140 已装（第 3 卷 9,645 待合并）。实站（uBOL 浏览器，2026-12-24 20:00）：adblockbench **83/100（B）**、adblocktesters **94%（33/37）**；上一版为 71/C、79%。
> ⚠️ **jsDelivr 不要用于整份大文件**：`all.txt` / `adguard.txt` / `hosts.txt` / `domains.txt` 均超 20MB 上限，jsDelivr 返回 `403 File size exceeded the configured limit of 20 MB`（2026-12-14 实测）；`cdn.statically.io` 与 `raw.githack.com` 实测无法访问，已从文档删除。**分卷可用**：同一仓库 `ubo-part-01.txt`（18,827,075 B）/ `abp-part-01.txt`（18,827,104 B）/ `whitelist.txt` 实测 200（2026-12-14 14:58）—— 需要 jsDelivr 时请订阅分卷，别订阅整份。

> [!NOTE]
> **whitelist.txt 不是通用兜底。** 只收录上游 DNS 可兑现的整域/精确例外（当前约 20 条）；裸 `@@||d^` 与浏览器例外不会进来。误杀请优先在客户端加自定义例外。

## `> 02 //` 规模与覆盖

| 指标 | 当前值 |
|---|---|
| 上游源 | **48 个**（全部成功才发布） |
| 拦截域名 | **约 133 万**（精确值见 `output/stats.json` 的 `domains_lines`；= `domains.txt` 行数） |
| 规则总数 | **约 196 万**（四类之和；精确值见 `stats.json`，与 `all.txt` 头部 `! Rules` 一致） |
| uBO 专用 | **约 195 万条**（`ubo.txt`：脚本注入已归一到 `##+js(...)`） |
| ABP 专用 | **约 191 万条**（`abp.txt`：已剥离 AdGuard/uBO 专有语法） |
| 全格式文件 | **约 58MB**（`all.txt`；以实际文件为准，分卷见订阅页） |
| 更新时间 | **每日北京时间 08:00 / 20:00** |

口径说明：「拦截域名」= `domains_lines`，即去重后的主机名数量，与 `domains.txt` / `hosts.txt` 的规则行数一致（不含文件头注释），可直接对着文件数出来。「规则总数」四类之和 = `all.txt` 头部 `! Rules` 所报行数；其中 `domains_unique` 是**折叠后**的域名规则条数，比 `domains_lines` 少的正是被父域覆盖掉的子域。具体数值以 `output/stats.json` 为准，本文不逐字复刻。

覆盖广告、隐私追踪、恶意软件、钓鱼、挖矿、烦恼元素、移动广告与中文专项。

> [!NOTE]
> **主动增强（默认开启）**：FB 登录 SDK（`connect.facebook.net/en_US/sdk.js`）与 Twitter/X 嵌入挂件（`platform.twitter.com/widgets.js`）被**全局拦截**——这两个端点是纯追踪/嵌入组件，多数站点不依赖它们。副作用：「用 Facebook 登录」按钮与推文卡片将不渲染；若某站点因此异常，可在客户端为该站加自定义例外。上游各站点已有的 `@@` 例外不受影响。此增强按 2026-12-16 决策落地，并受 CI 门禁 3.6 守护（`tests/test_adblocktesters.py` 锁定形态）。

## `> 03 //` 核心管线架构

```mermaid
flowchart LR
    A["48 个上游<br/>EasyList · uBO · AdGuard · OISD · hagezi …"]
    B["并发下载<br/>6 线程 · 退避重试<br/>+ 上游完整性基线"]
    C["AST 解析门禁<br/>不可解析 → InvalidRule"]
    C2["parse_line()<br/>八类词法分诊"]
    D["Merger<br/>语义去重 · badfilter · 例外仲裁"]
    E["finalize()<br/>子域折叠 · type 消解 · 例外裁决"]
    E2["匹配回归<br/>data/regressions.tsv"]
    F["write_outputs()<br/>5 种订阅格式 + 徽章"]
    G["GitHub Actions<br/>静态/差分/语义门禁 → Pages"]

    A --> B --> C --> C2 --> D --> E --> E2 --> F --> G
```

| 阶段 | 代码 | 职责 |
|---|---|---|
| ① 下载 | `fetch_text()` | urllib 零依赖，并行 6 路，指数退避；400/401/403/404/405/406/410 不重试，429 等仍重试 |
| ② 解析 | `parse_line()` | 一行分成 8 类：注释 / 预指令 / 表头 / 元素隐藏 / 纯域名 / 网络规则 / `@@` 例外 / 无法解析（丢弃）；逐源统计不可解析率，超阈值由 `pipeline_gate.py` 阻断 |
| ③ 合并 | `Merger` | 精确去重 + 修饰符排序后语义去重，`$badfilter` 失效，`@@` 例外保护 |
| ④ 仲裁 | `finalize()` | 子域折叠、同域 type 规则消解、DNS 能力筛选 |
| ⑤ 输出 | `write_outputs()` | 5 种格式、stats.json、徽章 SVG |
| ⑥ 发布 | `update.yml` | 507 项测试 → ABP 订阅语法检查（阻断）→ 恢复源内容缓存 → 合并 → 源体检表（仅记录）→ AST/完整性 / 质量 / 静态 lint+差分 / 方言 / 分客户端 lint / 匹配回归（161 样本）/ 源分级+体积（均阻断）→ 跑分（仅错误阻断）→ 无变化跳过提交（定时跳过部署）→ commit/push → 部署 Pages |

## 产物

| 文件 | 格式 | 适用 | 说明 |
|---|---|---|---|
| `all.txt` | ABP / uBO / AdGuard | 浏览器扩展 | 全语法版，保留规则原文（少数例外/死规则/预处理处理见“会主动改写”表），**不做域名截断** |
| `all-part-NN.txt` | ABP 分卷 | 限制单文件体积的客户端 | `all.txt` 按约 18MB 切卷（卷数随体积变化），各卷自带完整头部；全部分卷一起订阅 == 完整版 |
| `ubo.txt` / `ubo-part-NN.txt` | uBlock Origin | uBO（完整版）；uBO Lite 见 `ubol.txt` | 在 `all.txt` 基础上按 uBO wiki 口径归一：`#%#//scriptlet()` → `##+js()`、`#?#` → `##`、`#@?#` → `#@#`、ABP snippet `#$#name args` → `##+js(name, args)`，丢弃 uBO 不认的 `#%#` 裸 JS、`$stealth`、`$cookie`、`$genericblock`、`$webrtc`、无域名的 `##+js()`；AdGuard CSS 注入 `#$#sel{decl}` 原样保留（uBO 会内部转换） |
| `ubol.txt` / `ubol-part-NN.txt` | uBlock Origin Lite (MV3) | uBOL 2026.1103.1743 | 整域块 `||d^` + 网络例外 `@@` + 上游 `$important` + **域名级**元素隐藏（`##` / `#@#`）+ 域名级 scriptlet（`##+js`）+ `$domain=` 站点限定网络规则。uBOL 把导入列表编译成 `declarativeNetRequest` 动态规则（上限 `MAX_NUMBER_OF_DYNAMIC_RULES = 30000`，`chrome_dnr.html:5848`）：整域块被合并成 22 条、例外/重要规则逐条（1 条 = 1 条 DNR），实测合计 **13,700 条 DNR**；元素隐藏与 scriptlet 走 content script/userscript（129,474 + 25,779 条，不占 DNR）。**不含** uBOL 不认的 `##^` / `#$#` / `#%#` / `#?#` 与通用（无域名）元素隐藏（uBOL 对非信任列表丢弃，`compile-filters.js:132-135`） |
| `abp.txt` / `abp-part-NN.txt` | Adblock Plus | ABP 4.x | 剥离 ABP 不支持的脚本/CSS 注入（`##+js`、`#%#`、`#@%#`、AdGuard CSS 注入 `#$#sel{decl}`、`#$?#`、`##^`）与 `$removeparam`/`$redirect`/`$all`/`$stealth`/`$cookie`；**保留 ABP 官方 snippet 语法 `domains#$#scriptletName args`**（cheatsheet "Snippet filters"）；别名归一为文档写法（`doc`→`document`、`xhr`→`xmlhttprequest`、`frame`→`subdocument`、`ehide`→`elemhide`、`ghide`→`generichide`），保留 `$csp`（ABP 3.1+）与 `$rewrite=abp-resource:`（ABP 3.5+） |
| `adguard.txt` | AdGuard Home | DNS 服务器 | 子域折叠 + `$dnstype` / `$denyallow` 等 DNS 修饰符规则 + 白名单 |
| `hosts.txt` | hosts | Pi-hole / 路由器 | `0.0.0.0 domain`，按主机名精确匹配（子域各自单独成条） |
| `domains.txt` | 纯域名 | Cloudflare / NextDNS | 一行一域，排序去重 |
| `whitelist.txt` | 整域 `@@\|\|d^$important` / 精确 `@@\|d^\|` 例外 | 误拦截放行 | 一行一域；整域例外含子域，精确例外只放行该主机；只覆盖上游 DNS 可兑现例外，不是通用兜底 |
| `stats.json` | JSON | 站点 / 调试 | 各分类计数，每次运行刷新 |
| `badge-*.svg` / `badge-*.json` | 徽章 | README / 站点 | 静态 SVG；`badge-rules` / `badge-domains` / `badge-updated` 另附 shields.io endpoint JSON |
| `benchmark.json` | JSON | 离线跑分 | 应拦 / 不应拦 / 漏拦覆盖率与总分 |
| `live-benchmark.json` / `.png` | JSON / 截图 | CI | 每周真实 Chromium 跑分，仅存 Actions Artifact |

## 引擎特性

> **输入按客户端语法分诊，输出按订阅场景分层。** 浏览器扩展拿到的 `all.txt` 保留规则原文；DNS 类产物只保留能被 `||domain^` 兑现的部分。凡是会改变行为的处理，下面逐条列出；未列出的处理不应存在。仍需注意：同一写法在不同客户端的语义并不相同（见下方“词法判定细节”第 2 条）。

### 语法支持矩阵

> 完整口径（逐条官方原文行号 + 已知缺口 + 订阅端点实测）见 [`docs/syntax-matrix.md`](docs/syntax-matrix.md)；改语法判断前先改那份表。
>
> **哪些问题改规则也修不掉**（同域一手广告 / 贴片、源抓取稳定性、客户端侧还能开什么）见 [`docs/blocking-limits.md`](docs/blocking-limits.md)——那份文档只写事实与机制，不承诺"再改改就能拦"。

| 输入写法 | 词法归类 | all.txt | adguard.txt | hosts / domains | whitelist.txt |
|---|---|:-:|:-:|:-:|:-:|
| `\|\|d^` / `\|\|d` / `\|\|d^\|` | 纯域名 | ✓（all.txt 保留原文） | ✓（归一为 `\|\|d^`） | ✓ | — |
| `\|\|d^$important` | 纯域名（带优先级） | ✓ | ✓ | ✓（降级，无优先级） | — |
| `\|\|d^$script,image,document,third-party…` | 网络规则 | ✓ | — | — | — |
| `\|\|d/path^`、子串、不含 DNS 修饰符的 `/regex/` | 网络规则 | ✓ | — | — | — |
| `$dnsrewrite` / `$dnstype` / `$client` / `$ctag` / `$denyallow` | DNS 网络规则 | ✓ | ✓ | — | — |
| `$badfilter` | 失效指令 | 剔除目标 | 剔除目标 | 剔除目标 | 剔除目标 |
| 裸域名 `d` / `*.d` / `0.0.0.0 d` / Pi-hole `(^\|\.)example\.com$`、`(\.\|^)example\.com$`、`^example\.com$` | 纯域名 | ✓ | ✓ | ✓ | — |
| `##` `#@#` `#?#` `#$#` `#$?#` `#%#` `#@$#` `#@%#` `#@?#` `#@$?#` `##+js()` `#%#//scriptlet()` `$$` `$@$` | 元素隐藏 / 注入 | ✓ | — | — | — |
| `[$domain=…]` / `[$path=…]` / `[$url=…]` 前缀的 `##` 规则 | 网络规则（原文保留） | ✓ | — | — | — |
| `@@\|\|d^$important` | DNS 相关例外 | ✓ | ✓ | 域名移出 | ✓ |
| `@@\|\|d^$document` / `$doc` | 浏览器例外（AdGuard/ABP 整站放行；uBO 不关闭过滤） | ✓ | — | — | — |
| `@@\|\|d^$script` 等其他例外 | 浏览器例外 | ✓ | — | — | — |
| `@@$document,sitekey=…` / `$elemhide` / `$generichide` / `$genericblock` / `$csp` / `$header` | 浏览器例外（不升级为 DNS 白名单） | ✓ | — | — | — |
| 裸 `@@\|\|d^`（无修饰符） | 丢弃 | — | — | — | — |
| `!#include` / `!#if` 等预处理 | 丢弃指令；`!#if` 两分支的规则都会进入，`!#include` 子文件不加载 | — | — | — | — |
| `!` / `#` 注释、`[Adblock Plus 2.0]` | 丢弃 | — | — | — | — |
| hosts 行中的裸 IP / `localhost` / `*.arpa` / 广播地址 token；单行裸 `.arpa` 域名 | 丢弃 | — | — | — | — |

**客户端支持度速查（同一写法并非三家都支持）**：

- `$all`：AdGuard、uBO 支持；ABP 不支持。
- `$document`（例外）：AdGuard/ABP 支持整站例外；uBO 不支持用它关闭过滤。
- `##+js()`：uBO 原生（无域名会被 uBO 忽略）；`#%#//scriptlet()`：AdGuard 原生。ABP 两者都不支持，AdGuard 文档也未列 `##+js`。
- `$$`：AdGuard HTML 过滤；`##^`：uBO 的 HTML 过滤（wiki「HTML filtering」）；ABP 文档里 `##^` 出现 0 次，按不支持处理。
- `$csp=`：三家都支持（ABP 3.1+ 起，见 help 页 `csp=`）；语义是改写响应头/注入 CSP，不是阻断请求。
- `$rewrite=abp-resource:`：ABP 3.5+ 专有（uBO 用 `$redirect`，AdGuard 用 `$redirect`/`$replace`）。
- `$genericblock`：AdGuard、ABP 支持；uBO wiki 明写 *"It is not supported."*
- `$webrtc`：uBO 已划掉、AdGuard 标注 *"no longer supported"*，仅 ABP cheatsheet 仍列。
- `$stealth` / `$cookie`：AdGuard 专有。
- `$reason` / `$strict-first-party` / `$strict-third-party`：AdGuard 专有（曾漏在 `_OFFICIAL_MODS` 外，已补）。

> 注：`[$domain=…]` / `[$path=…]` / `[$url=…]` 是 AdGuard 系客户端的元素隐藏前置修饰符写法（上游当前约 81 条）。`all.txt` 原样保留，ABP / uBO 不识别该前缀，会把整行当无效规则跳过，不影响同列表其他规则；另有一条上游原文 `[$path]f95zone.to##…` 缺 `=值`，属源列表笔误，任何客户端都不生效。这类行词法上被归为**网络规则**（`[$path` 中的 `$` 先被当作修饰符分隔符），因此落在 `all.txt` 的网络规则段而非元素隐藏段；原文完整，AdGuard 系客户端仍按前置修饰符生效。

> 注：`||d`（不带 `^`）在客户端是**前缀匹配**，会连带命中 `d.cn`、`d.evil.com` 这类更长的主机名，比 `||d^` 宽松；`||d^|` 尾部的 `|` 是地址结尾锚点，而 `^` 本身已能匹配 URL 结尾，语义冗余但完全合法。本项目在 `all.txt` 中保留 `||...` 原文（`||d` 仍写 `||d`），因此不会丢失 `d.evil.com` 覆盖；DNS 产物（adguard / hosts / domains）统一写 `||d^`。两者**不等价**，不能互相替代。

<details>
<summary><b>🔬 词法判定细节</b></summary>

1. **纯域名的判定条件** — `||d^` 形态 + 修饰符为空或仅 `$important`，且域名至少含一个点（`||com^` 这类单标签锚点不算域名，会退回网络规则）。`||1.2.3.4^` 这类 IP 锚点无法归并为域名（hosts / 纯域名里没有可兑现的形式），同样按网络规则保留在 `all.txt`。
2. **域写法归并（仅本项目内部）** — 产物去重时把 `||d^` / `d` / `0.0.0.0 d` / `*.d` / Pi-hole `(^|\.)d$` / `(\.|^)d$` / `^d$` 视为同一域名，但**客户端语义并不等价**：uBO 把裸域名当 `||d^`（含子域），ABP 当 URL 子串，AdGuard Home 的裸域名只匹配精确主机（不含子域），hosts 也是精确匹配。`all.txt` 输出 `||d^` 会把 hosts / AGH 的精确规则扩成子域拦截，ABP 的子串规则则被收窄。需要精确语义时请用 hosts / domains，或在 AGH 显式写 `|d^|`。
3. **元素隐藏分隔符** — 十个标记按"最长优先"取最早出现者；前缀必须是空 / `*` / 合法域名列表（支持 `~` 否定、`*.`、`/^re$/`、`google.*`、`domain/path`），否则整行退回网络规则。HTML 过滤 `domain$$sel` / `domain$@$sel` 单独识别。
4. **含空格的规则** — 首个 token 含 `$` 或以 `||` / `@@` / `|` 开头 → 按规则解析（支持 `$csp=script-src 'none'` 这类值内空格）；否则按 hosts 行扫描域名 token。
5. **正则只认 Pi-hole 两种形状** — 其他正则按网络规则原样保留，交给客户端解释，不参与域名归并；带 `$dnstype` / `$denyallow` 等 DNS 修饰符的 `/regex/` 会原样进入 `adguard.txt`。
6. **精确去重 + 语义去重** — 文本相同只留一条；修饰符按排序后比较（`$script,image` ≡ `$image,script`），顺序无关。
7. **$badfilter 语义键** — 键 = 模式 + 排序后修饰符。本项目按该键匹配；客户端通常要求 `badfilter` 位于修饰符末尾、且大小写与原文一致，否则可能静默不生效。

</details>

### 会主动改写规则的处理

| 触发 | 引擎动作 | 原因 |
|---|---|---|
| 裸整域例外 `@@\|\|d^` | 直接删除 | 会全盘架空该域的拦截，是"订阅了却拦不住"的首要原因（单轮实测 300+ 条，精确值见 `stats.dropped_bare_exceptions`） |
| `@@` 与 `\|\|d^` 冲突 | 浏览器层：例外优先（客户端自仲裁）；DNS 层：只有 `$important` 例外能移出该域 | `$document` / `$doc` 属于浏览器层：AdGuard/ABP 下会关闭该站全部过滤（含子请求），uBO 不支持用它关闭过滤；DNS 没有浏览器上下文，不能升级为整域放行 |
| DNS 例外命中（`@@\|\|d^$important`） | 从 hosts、domains、adguard 中移除该域及其子域并写入整域白名单；单竖线精确例外不删拦截，只在白名单写 `@@\|d^\|`（hosts/domains 无法表达单主机放行，保留拦截以保护子域）；all.txt 保留 `\|\|d^`，由客户端用同文件里的 `@@` 原文仲裁 | 两层各算各的：浏览器端 `$document` 是整站例外（AdGuard/ABP），DNS 端没有内容类型概念，不剔域会"声明放行却仍在拦"；删整域会连带放行子域（fail-open） |
| `@@\|\|d^$document` / `$doc` | 只原样进 all.txt；不剔 DNS 域、不进白名单 | 属浏览器层语义；升级成整域 DNS 放行会连带放开同域接口 / 图片。uBO 下该例外并不能关闭过滤 |
| DNS 白名单输出 | 整域例外写 `@@\|\|d^$important`（含子域）；精确例外写 `@@\|d^\|`（只放行该主机） | 两种锚点语义不同，不能互相改写：`|` 是 AdGuard Home 的主机名首/尾锚点，改成 `||` 会连带放行子域 |
| 父域已被拦 | 父域已有同等强度拦截时子域折叠；父域只有裸 `\|\|d^` 时，带 `$important` 的子域保留，不折叠 | 折叠不向父域提升 `$important`；提升会把整域升级为 important 拦截，连带压过兄弟子域的 `@@` 例外 |
| 已有 `\|\|d^` / `\|\|d^$important` | 同域纯类型窄规则 `\|\|d^$script` 等删除（拦截结果不变，省体积） | 见下方红线 |
| 域名含全数字 label（如 `9.9.9.9` 段） | 不折叠、不消解 | IP 段在 AdBlock 语义里有歧义，保守保留 |
| `$badfilter` 命中 | 目标规则从**全部**产物剔除 | 上游用来撤回错误规则的通用机制 |

**其余会改变输出的处理（同样必须知道）**：

- `||d` / `||d^|`：all.txt 保留原文，DNS 产物归一为 `||d^`（见上）。
- 裸域 / `*.d` / hosts / Pi-hole 正则：转成 `||d^`；一行多域 hosts 会展开为多条。
- `$all`：自动补一条去掉 `$all` 的镜像（见“雷区一”），属于新增规则。
- `!#if` / `!#else` / `!#endif`：只丢弃指令行，**两个分支的规则都会进入输出**；`!#include` 的子文件不会加载。
- `_____` / `reason=` 等非语义修饰符会被清洗；重复前缀（`domain=$domain=…`）会被修复。
- 死修饰符（值里含 `/ * 空格`）、可疑 payload、括号不配对的 scriptlet 会被丢弃。
- FQDN 尾点与域名大小写会归一。

**同域 type 消解红线**：只有修饰符**全部**属于纯请求类型 / 上下文（`script` `image` `stylesheet` `object` `subdocument` `xmlhttprequest` `websocket` `ping` `other` `font` `3p` `1p` …）才删。`document` / `doc` **不在**此列：AdGuard/ABP 下不带 `$document` 的裸 `||d^` 不拦地址栏直达的主文档，删掉 `||d^$document` 会漏拦整页。含 `=值`（`domain=` / `to=`）、`~` 否定、`redirect` / `rewrite`、`$all`、`$important`、`denyallow` 的规则一律保留——它们有独立语义，误删会漏拦。

### 雷区一：写了却不拦截（漏拦）

| 写法 | 为什么不生效 | 正确做法 |
|---|---|---|
| `\|\|d^$third-party` | 3p 依赖文档上下文（不是 Referer）；同站或无上下文时不触发；上游 `@@` 例外也可能反制 | 纯追踪域用 `\|\|d^$important`。本项目只在 `extra_rules` 禁止 `$third-party`，上游规则仍保留 |
| `\|\|d^$script` 指望 DNS 生效 | 只进 `all.txt`，adguard / hosts / domains 都不含 | DNS 场景用 `\|\|d^` |
| 裸 `@@\|\|d^` 想放行 | 会被"裸例外清理"删除，不是放行 | AdGuard/ABP 浏览器端写 `@@\|\|d^$document`（uBO 不支持该例外，需用“信任站点”）；DNS 端要放行必须 `@@\|\|d^$important` |
| `$badfilter` 目标写错 | 本项目按"模式 + 排序后修饰符"匹配；客户端通常要求 `badfilter` 位于修饰符末尾、大小写与原文一致 | 复制原规则，仅追加 `,badfilter`，并把 `badfilter` 放在最后 |
| 靠 `!#include` 拆文件 | 预处理指令被丢弃，不会展开；`!#if` 条件分支也会摊平（两边规则都进） | 合并进主源或 `extra_rules` |
| `$all` 以为全引擎生效 | AdGuard 与 uBO 1.20+ 支持；ABP 不支持该 token，会把**整行**判为无效丢弃 | 合并器自动补一条"去掉 `$all`"的镜像（主要给 ABP；不升级成 `$important`，站点 `@@` 仍可放行），上游原行保持不变 |
| 在 DNS 产物里找 `##+js()` | 元素隐藏 / 注入只进 `all.txt` | 浏览器扩展专用 |
| 自定义 Pi-hole 正则 `^ads\d+\.` | 非两种标准形状 → 当网络规则，DNS 不生效 | 用 `\|\|d^` 或纯域名 |
| `$removeparam` / `$cookie` / `$csp` | 保留在 `all.txt`，但 DNS / hosts 无法兑现 | 浏览器扩展专用 |

### 雷区二：拦得太多（误拦）

| 写法 | 后果 | 防护 |
|---|---|---|
| `\|\|com^`、`\|\|com/...` | 域名校验不过，但会作为网络规则**原样保留** → 浏览器端等于封掉整个 `.com` | 只来自上游畸形规则；自己写域必须 ≥2 标签 |
| `\|\|google.com^` 这类父域 | 子域全部折叠，所有子服务一起失联 | 先想清覆盖范围，能写子域就不写父域 |
| 滥用 `$important` | 压过上游所有**普通**例外，包括放行登录 / 支付的 `@@` | 只给纯追踪域；风险域见 `tests/test_safe_tracking_domains.py` 的 `FORBIDDEN` 清单 |
| `@@\|\|d^$script` 收窄放行 | 只放行脚本，同域图片 / 字体 / 接口照拦 → "能打开但样式或功能异常" | 放行整页用 `$document`（仅 AdGuard/ABP；uBO 用“信任站点”），放行资源用 `$image` 等显式列举 |
| scriptlet 语法错误 | 该条规则被客户端忽略（等于没写），不会让整份订阅失效 | 合并前强校验，见下节 |

### 校验与失败策略

- **scriptlet 强校验** — 本项目自研文件要求 `<域名>##+js(<内置名>, <参数>)` 或 `#%#//scriptlet(...)`（uBO 官方允许无域名的通用 `##+js(...)`，本项目为避免误伤不接收）。校验域名合法性、括号配对、scriptlet 名称非空。任一失败直接 `ValueError`，CI 阻断发布（比客户端更严格：客户端只会忽略该条）。订阅只能调用客户端内置 scriptlet，无法下发任意 JS；当前校验只查形状，**不保证名称确实存在**，拼错会静默失效。
- **源下载（源级契约 + 分级容错）** — `config.json` 里每个源除 `name` / `url` 外可声明 `critical` / `timeout` / `retries` / `max_bytes`，**不写就用全局默认（30s / 3 次 / 32MB）**，新增上游只改配置不动代码。失败先用 `.cache/sources` 里上一次成功的内容兜底并标 `stale`（CI 用 `actions/cache` 持久化，默认 7 天过期后不再接受）；只有 `critical` 源无兜底失败、或普通源失败超过 3 个才阻断发布，其余情况照常出包。400/401/403/404/405/406/410 不重试，429 等网络错误指数退避；响应超过 `max_bytes` 或返回 HTML 错误页一律拒绝，避免上游异常把产物污染成垃圾。
- **分卷** — 按行累积切卷，阈值 18,000,000 字节并预留 4096 字节头部余量，保证单卷不超过 18MB；每卷自带完整头部与 `[Adblock Plus 2.0]`，多卷全订阅 == 完整 `all.txt`，用于受限客户端；每轮清理过期分卷。
- **自检** — `python merge_filters.py --test` 跑内置冒烟用例；`python -m unittest discover -s tests` 跑 507 项离线测试，其中 `test_abp_testpages.py` 按 ABP 官方测试页语法（路径拦截、元素隐藏、扩展选择器、remove/inline-css、资源类型、例外、CSP、rewrite、sitekey、snippets）做回归，并对 `tests/data/abp-testcase-subscription.txt` 官网订阅快照做全量解析。
- **规则静态 lint** — `tools/rule_lint.py` 对产物逐条容错解析：不可解析行、未知/空/重复修饰符、hosts 格式、元素隐藏空选择器、死规则、重复/近似重复与冗余通配符，均带 `文件:行号`；支持 `--baseline` 做版本 diff 与例外覆盖回归检测。CI 把静态检查与版本差分合并成**一次** `output/all.txt` 全量解析（`--baseline` 模式下 `scan()` 本就包含完整静态检查，原先后跑两遍白烧约 25s），除未知修饰符（沿用 ≤10 阈值）外全部要求为 0。
- **AST 与上游完整性门禁** — `tools/pipeline_gate.py` 读取 `stats.json`：AST 不可解析率 > 2% 即阻断；逐源可解析规则数较上一版跌幅 > 30%（且上版 ≥200 条）视为疑似行边界截断（语法仍合法，只有完整性对比能发现），同样阻断。
- **差分门禁** — CI 用 `git show HEAD:output/all.txt` 作为上一版基线，`rule_lint --baseline` 要求新增例外覆盖既有拦截数 = 0、移除规则占比 ≤ 20%，防止版本间语义回退。
- **匹配回归门禁** — `tools/match_probe.py` 以 `tests/data/regressions.tsv` 的 **161** 条正负样本验证发布前规则集的最终判定：域名锚定与子域继承、`@@` 例外、`$important` 优先级、**URL 模式（子串 / 通配 / `^` 分隔符）**、**页面层 `host##selector` 与 `host##+js(name)` 的 host 归属**。匹配语义按官方口径实现：`^` 是分隔符，"any character, but a letter, a digit, or one of the following: `_` `-` `.` `%`"（AdGuard KB `ag.html:220`）；`||` = 域名锚定、`*` = 任意数量字符、`^` = "地址在此结束或跟一个分隔符"（ABP help `abp2.html:1043-1106`），官方 `/banner/*/img^` 示例的 block / not-block 列表逐条落成单元测试。任一误判即阻断发布。样本是策划数据：页面层样本只取长期稳定的知名站点（随机冷门站点的规则会被上游删除，那会把 CI 变成噪音源）；若确认上游撤掉了对应拦截/例外（而非引擎回退），应更新样本并在备注写明原因与日期，不要放宽门禁。
- **源分级与体积门禁** — `python -m ljgz.gate output/stats.json --prev <上一版>`：源侧只有 `critical` 源无兜底失败或普通源失败 > 3 个才阻断；体积侧要求规则总数 ≥ 上一版的 **90%**（旧的绝对下限 50 万条在容忍了失败源之后会静默放行大幅缩水）。判定口径集中在 `ljgz/gate.py`，本地与 CI 同一份规则，可单独复跑。
- **源体检表** — `tools/source_summary.py` 把 `stats.json` 的逐源明细渲染成 job summary：失败的源、走缓存兜底的源、最慢的 5 个源，不必翻日志。只记录不判定。
- **夜间模糊测试** — `.github/workflows/fuzz.yml` 每天北京时间 03:00 对 `parse_line()` / `Merger` 注入确定性语法变异（5 万次），断言不崩溃、类别合法、结果稳定；异步反馈，不阻塞日常更新。
- **零依赖** — 核心引擎纯 stdlib（`merge_filters.py` 入口 + `ljgz/` 包），无第三方运行依赖，`python merge_filters.py` 即跑；仅可选的 `tools/live_benchmark.py` 使用 Playwright。

<details>
<summary><b>🚀 自动更新与部署</b></summary>

- 工作流：`.github/workflows/update.yml`（cron `0 0 * * *` + `0 12 * * *` UTC = 北京 08:00 / 20:00，`TZ=Asia/Shanghai`）
- 流程：507 项测试 → ABP 官方测试订阅语法检查（拉官网最新版，新增未知语法即阻断；网络失败回退离线快照）→ 恢复源内容缓存（`actions/cache`）→ 下载 48 源 → 源体检表（仅记录）→ 合并 → AST/完整性 / 质量 / 静态 lint+差分 / 方言 / 分客户端 lint / 匹配回归 / 源分级+体积（均阻断）→ 跑分（仅错误阻断）→ 无变化跳过提交，有变化自动 commit + push → 部署 Pages（定时触发且无变化时跳过，push / 手动触发始终部署）
- 另有两个纯清理 cron（06:00 / 18:00 UTC），只删本工作流的旧 Actions 历史，保留最新 3 条
- 输出头部含 `! Last Modified: ... (北京时间 UTC+8)` 与 `! Expires: 12 hours`
- 徽章 SVG 由引擎每次运行重新生成，数字始终与最新合并一致

</details>

## 质量与反馈

- **自研 scriptlet** — `scriptlets/custom.txt` 只允许调用客户端内置 scriptlet（订阅无法下发任意 JS）；合并前校验域名、括号与名称形状；无域名的通用 scriptlet 会报错，语法错误直接失败；内置名是否存在仍需作者核对
- **双跑分** — 每次更新后跑离线覆盖率（`benchmark.py` → `benchmark.json`，阻断发布）；每周在真实 Chromium 中跑一次页面级跑分（`live-benchmark.yml`，非阻断）
- **反馈闭环** — Issue 选「误杀 / 漏拦」表单，机器人对照最新订阅自动初筛并回复、打标签

## 项目结构

```
merge_filters.py               # 核心引擎: 解析 → 合并 → 下载 → 输出 → 徽章 → CLI
benchmark.py                   # 离线覆盖率跑分 (应拦 / 不应拦 / 漏拦样本)
config.json                    # 上游列表配置 (DIY 入口)
scriptlets/custom.txt          # 自研 scriptlet 规则
benchmarks/expectations.json   # 跑分样本与排除项
tools/live_benchmark.py        # 真实 Chromium 页面级跑分
tools/triage_issue.py          # Issue 自动初筛
tools/abp_testpages_check.py   # ABP 官方测试订阅语法检查
tools/rule_lint.py             # 静态语法 / 语义 lint + 版本差分门禁
tools/pipeline_gate.py         # AST 不可解析率 + 上游完整性门禁
tools/match_probe.py           # 域名锚定匹配回归探针
tools/fuzz_parse.py            # 解析器 / 合并器确定性模糊测试
docs/index.html                # 在线订阅中心 (GitHub Pages)
docs/logo.svg                  # Logo
tests/                         # 507 项测试, 全部无网络
  data/adblock-tester.html     #   adblock-tester 页面快照 (浏览器跑分输入)
  data/mobileproxy-missed.json #   移动端漏拦样本 (proxy 跑分输入)
  data/regressions.tsv         #   匹配回归正/负样本 (阻断发布)
  test_parsing.py              #   词法分类
  test_merging.py              #   合并 / 去重 / 仲裁
  test_edge.py                 #   裸 IP / 尾随 $ 边界
  test_whitespace_mods.py      #   含空格修饰符值
  test_bare_exception_arbitration.py  # 裸整域例外仲裁
  test_browser_profile.py      #   全格式完整性
  test_headers.py              #   输出头部与分卷
  test_title.py                #   标题重复回归
  test_stats.py                #   统计口径
  test_local_additions.py      #   extra_rules 合入
  test_parts_lifecycle.py      #   分卷切分与清理
  test_scriptlets.py           #   scriptlet 语法与合并
  test_benchmark.py            #   跑分评分逻辑
  test_live_benchmark.py       #   浏览器跑分规则匹配
  test_triage.py               #   Issue 初筛
  test_fetch_io.py             #   下载与重试
  test_badges.py               #   徽章生成
  test_subscription_links.py   #   订阅链接与文档一致性
  test_e2e.py                  #   端到端
  test_adblock_tester.py       #   adblock-tester 回归
  test_safe_tracking_domains.py#   追踪域安全边界
  test_abp_testpages.py       #   ABP 官方测试页语法回归
  test_quality_gate.py        #   未知修饰符 / $all 覆盖率门控
  test_rule_lint.py           #   静态 lint / 差分 / 模糊容错
  test_pipeline_gates.py      #   AST / 完整性 / 差分 / 匹配回归门禁
  test_p0_semantics.py        #   P0 语义回归
  test_review_fixes.py        #   代码审查问题回归
.github/workflows/update.yml   # 每日更新 + Pages 部署
.github/workflows/live-benchmark.yml  # 每周真实浏览器跑分 (非阻断)
.github/workflows/issue-triage.yml    # Issue 自动初筛
.github/workflows/fuzz.yml     # 夜间模糊测试 (异步反馈)
.github/ISSUE_TEMPLATE/        # 误杀 / 漏拦表单
LICENSE                        # 本仓库代码许可证 (MIT)
output/                        # 订阅文件 (CI 自动重新生成)
```

## DIY

```bash
git clone https://github.com/wansheng8/LJGZ.git
cd LJGZ

python merge_filters.py --test              # 冒烟自检
python -m unittest discover -s tests         # 507 项测试
python merge_filters.py                      # 下载合并 → ./output/
python benchmark.py --out output/benchmark.json   # 离线覆盖率跑分
```

增删上游只需编辑 `config.json`（任何 ABP 兼容列表均可）：

```json
{ "name": "我的列表", "url": "https://example.com/filter.txt", "enabled": true }
```

`extra_rules` 可补充上游未覆盖的规则，最后合入、优先级最高；域名级 scriptlet 规则写进 `scriptlets/custom.txt`。Fork 后工作流自动生效，产出你自己的订阅。

## 常见问题

<details>
<summary><b>订阅后规则数明显偏少 / 不拦截？</b></summary>

先确认用的是 GitHub Pages 的 `all.txt`。jsDelivr 超 20MB 会返回 `Failed to fetch`，此时改用 ghproxy 镜像（`https://ghproxy.net/https://raw.githubusercontent.com/...`）。旧版订阅需在扩展里手动「立即更新」才会拉取新内容。

</details>

<details>
<summary><b>为什么 `all.txt` 有 58MB？</b></summary>

全格式包含全部域名（精确域集合与子域折叠后的条数以 `stats.json` 为准；`ubo.txt` / `abp.txt` 是它按客户端方言裁剪后的子集）、网络规则、元素隐藏与例外，且不再做域名截断。首次导入较慢，之后按 `! Expires: 12 hours` 增量检查。

</details>

<details>
<summary><b>为什么 hosts / domains 和 all.txt 的数量不同？</b></summary>

`all.txt` 会做子域折叠（父域已拦则子域省略）与同域 type 规则消解；hosts / domains 保留精确子域条目。

</details>

## 致谢与许可

本项目的规则全部来自以下上游，本仓库只做下载、去重、归并与格式转换；除 README 已列出的语义变更外，不改变规则语义，也不主张对上游规则的著作权。

| 上游 | 覆盖 |
|---|---|
| [EasyList](https://easylist.to/) · EasyList China · EasyPrivacy · EasyList Cookie · Fanboy Annoyance · Fanboy Social | 通用广告、中文广告、隐私追踪、Cookie 提示、烦恼元素 |
| [uBlock Origin uAssets](https://github.com/uBlockOrigin/uAssets)（filters / badware / privacy / unbreak / quick-fixes / resource-abuse / annoyances-cookies / annoyances-others） | 广告、恶意软件、算力滥用、隐私、破站修复、Cookie 与页面烦恼元素 |
| [AdGuard Filters](https://github.com/AdguardTeam/AdguardFilters)（Base / Tracking / Chinese / Mobile / URL Tracking / Social / Popups / Annoyances）· [AdGuard DNS filter](https://github.com/AdguardTeam/AdGuardSDNSFilter) | 广告、追踪、中文、移动、弹窗、遮罩烦恼元素、DNS |
| [OISD](https://oisd.nl/) Full | DNS 综合拦截（Full 完整版） |
| [anti-AD](https://github.com/privacy-protection-tools/anti-AD) | 中文广告 / 追踪域名 |
| [StevenBlack hosts](https://github.com/StevenBlack/hosts) | 综合 hosts |
| [hagezi DNS blocklists](https://github.com/hagezi/dns-blocklists) Pro++ / TIF | DNS 综合拦截（Pro++）与恶意/钓鱼/C2 威胁情报（TIF） |
| [Peter Lowe's Ad and tracking server list](https://pgl.yoyo.org/adservers/) | 经典广告 / 追踪 hosts |
| [MVPS Hosts](https://winhelp2002.mvps.org/hosts.htm) | 经典广告 hosts |
| [CJX list](https://github.com/cjx82630/cjxlist) | 中文烦恼元素 |
| [AdRules](https://github.com/Cats-Team/AdRules) DNS / Adblock | 中文广告 / 追踪 / 恶意软件（DNS + 完整浏览器规则） |
| [xinggsf Adblock-Plus-Rule](https://github.com/xinggsf/Adblock-Plus-Rule) rule / mv | 国内常规网页广告与视频站点广告 |
| [jiekouAD](https://github.com/damengzhu/banad) | 移动端盗版站点广告 |
| [AWAvenue Ads Rule](https://github.com/TG-Twilight/AWAvenue-Ads-Rule) | 中文移动端广告 |
| [Dan Pollock's hosts](https://someonewhocares.org/hosts/) | 经典广告 / 追踪 hosts |
| [AdAway](https://github.com/AdAway/adaway.github.io) | 移动端广告 / 分析 hosts |
| [malware-filter](https://gitlab.com/malware-filter)（URLhaus / Phishing） | 恶意软件与钓鱼域名 |
| [Blackbook](https://github.com/stamparm/blackbook) | 恶意软件 / 钓鱼 |
| [NoCoin](https://github.com/hoshsadiq/adblock-nocoin-list) | 挖矿脚本 |
| [Adblock Plus（AdBlocker）anti-adblock filters](https://easylist-downloads.adblockplus.org/antiadblockfilters.txt) | 反广告拦截对抗 |
| [Adblock Tester](https://adblock-tester.com/) | 页面级跑分样本（本地快照 `tests/data/adblock-tester.html`） |

**各列表的许可证以各自文件头部的声明为准**（部分为 GPL / CC BY-SA 等，具体以原文为准）。下游再分发或商用前请逐一核对这些声明。本仓库的引擎代码与文档仅用于聚合上述列表。

本仓库自有代码与文档（`merge_filters.py`、`benchmark.py`、`tools/`、`docs/`）采用 [MIT 许可证](LICENSE)；上游规则不在此许可范围内。

---

<div align="center">

<img src="https://capsule-render.vercel.app/api?type=rect&color=0:090218,30:ff007f,70:00f0ff,100:090218&height=3&section=footer" width="100%"/>

<p><code>[NEURAL_UPLINK_SECURED // LJGZ_CYBER_ENGINE // STAR_TO_BOOST ⭐]</code></p>

<sub>本项目仅做聚合与去重；除 README 已列出的语义变更外，不改变规则语义 · 上游列表版权归各作者，许可证以各列表头部声明为准</sub>

</div>
