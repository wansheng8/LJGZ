# 拦截能力边界：哪些问题不是"改规则"能修的

> 数据来源：仓库内 `output/all.txt`（2026-12-14，1,961,039 条规则行）与本轮真实流水线
> `stats.json`；官方口径见 [`syntax-matrix.md`](./syntax-matrix.md)。本文只描述事实与
> 机制，不承诺"再改改就能拦住"。

## 1. 规则层现在是什么水平

| 指标 | 数值 | 说明 |
|---|---|---|
| 规则总数（`all.txt`） | 1,961,289 | 全语法超集，喂 AdGuard 扩展 |
| 整域规则 `\|\|domain^` | 1,278,766（**65.2%**） | 只认域名、不看路径 |
| uBO 产物规则 | 1,952,007 | 方言归一后（`ubo.txt`） |
| ABP 产物规则 | 1,912,155 | 方言归一后（`abp.txt`） |
| scriptlet（`##+js` 11,973 + `#%#//scriptlet` 11,543） | 23,516 | 唯一能在页面内改播放器逻辑的手段 |
| HTML 过滤（`##^`） | 115 | uBO 专有，可改响应体内联脚本 |
| `$removeparam` | 3,641 | 去追踪参数，对广告请求无效 |
| `$redirect` | 2,813 | 重定向到占位资源 |

规则语法层面本轮已核到官方行号（`docs/syntax-matrix.md` §4 共 11 处修正），产物过
`tools/rule_lint.py` 与 uBO 官方解析器（`tools/ubo_parse_probe.mjs`）双重校验。

## 2. 拦不住的第一类：同域一手广告（视频贴片）

**机制**：`\|\|domain^` 这种整域规则只能回答"这个域名拦不拦"。而 B 站、优酷、爱奇艺、
腾讯视频的贴片广告与正片走**同一个域名、同一套 CDN**（`bilivideo.com` / `youku.com` /
`iqiyi.com` / `v.qq.com` 下的不同分片 URL）。于是：

- 拦域名 → 正片一起断（用户直接看不了视频）；
- 放域名 → 广告一起放。

这不是规则写错，是 **URL 级过滤的能力边界**。加再多列表也改变不了"同域"这个事实。

**各站的页内手段有多少**（`all.txt` 实测，按站点域名匹配）：

| 站点 | URL 规则 | `##+js`（脚本注入） | `##^`（HTML 过滤） | `$removeparam` |
|---|---|---|---|---|
| bilibili.com | 204 | 5 | 0 | 47 |
| youku.com | 152 | 3 | 0 | 4 |
| iqiyi.com | 262 | 5 | 0 | 16 |
| v.qq.com | 55 | 7 | 0 | 0 |
| mgtv.com | 48 | 0 | 0 | 0 |
| douyin.com | 57 | 2 | 0 | 2 |
| weibo.com | 79 | 1 | 0 | 0 |
| zhihu.com | 107 | 3 | 0 | 4 |

注意 `##^` 全为 0：HTML 过滤要匹配响应体里的稳定特征，视频站页面每次改版都变，写进去
第二天就失效，且误匹配会把播放脚本删掉。这条不是"没做"，是**做了会砸**。

**结论**：上游列表对这些站已经给了精准 scriptlet（上面每站那几条就是 `json-prune
data.cm_info.ads`、`set-constant ...AD_DESTROY` 这一类），广告仍在，说明客户端能力
也就到这一步。剩下的只能靠：

- 客户端侧脚本（uBO 自带 scriptlet 运行时、AdGuard 注入脚本）配合站点改版持续更新；
- 视频站会员 / 官方客户端；
- DNS 层挡独立广告域（对同域贴片无效）。

本项目**不做**、也不承诺以下"修复"：

- 把 `\|\|domain^` 改写成路径规则（会把正片一起拦掉）；
- 为视频站批量生成 `##^`（高误伤）；
- 声称"换成某个列表就能拦贴片"。

## 3. 拦不住的第二类：源抓取稳定性

48 个上游源里，大列表（EasyList China、adrules、anti-AD 等）单文件 3–10 MB，本地并发 6 路
抓取时偶发超时/限流：

| 场景 | 结果 |
|---|---|
| CI（GitHub Actions，48 源） | 48/48 成功 |
| 事后单独探活（`probe_sources.py`） | 48/48 返回 200 |
| 本地 6 路并发重跑（历史，45 源时期） | 32/45 成功，产物 ~38MB |

也就是说"本地只拿到 32 个源"是**抓取时序**问题，不是规则丢失。判断方法：看 `stats.json`
的 `sources_ok` / `sources_failed`，不要用产物字节数推断。

改善方向（本轮不做）：降并发、指数退避重试、ETag 条件请求。CI 侧全量成功，所以订阅产物
本身是完整的。

## 3b. 客户端硬上限：MV3 / uBO Lite 装不下完整列表

浏览器扩展的能力不只看方言，还看它能把多少条规则**装进去**。uBO 完整版（MV2）把规则读进内存引擎，
没有条数硬上限；uBOL / 其它 MV3 扩展只能把规则编译成 `declarativeNetRequest` 规则，受 Chromium 配额约束：

| 常量（Chrome 扩展文档） | 值 | 含义 |
|---|---|---|
| `MAX_NUMBER_OF_DYNAMIC_RULES` | 30000 | 动态规则总数上限（uBOL 把**导入列表**装在这里） |
| `MAX_NUMBER_OF_UNSAFE_DYNAMIC_RULES` | 5000 | 其中「不安全」动态规则（含 `regexFilter`）上限 |
| `MAX_NUMBER_OF_REGEX_RULES` | 1000 | 正则规则上限（动态 / 静态分开计） |
| `GUARANTEED_MINIMUM_STATIC_RULES` | 30000 | 静态规则集保底条数（超出计入全局限额） |

来源：<https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest>（常量表原值）。
uBOL 官方 FAQ 也写明：Chromium 全局静态规则上限 330K，超出的规则 `will not be enforced`。

**实测**（用 uBOL 2026.1103.1743 自带的 `js/static-filtering-parser.js` + `js/ubo-parser.js`
走它的编译管线，输入是本仓库产物）：

| 产物 | 输入规则 | 编译出的 DNR 规则 | 能否装进 uBOL(30,000) |
|---|---|---|---|
| `ubo-part-01.txt` | 831,957 | 89 | ✅（纯整域块，被合并） |
| `ubo-part-02.txt` | 668,660 | 12,747 | ✅ |
| `ubo-part-03.txt` | 250,271（+142,801 元素隐藏 / 18,130 脚本注入） | 31,371 | ❌ 单独就超 |
| `ubo-part-04.txt` | 13,481（+40,736 / 7,538） | 9,628 | ✅ |
| 四卷合计 | 1,764,369 | **53,835** | ❌ `updateDynamicRules` 整批被拒 |
| `adguard.txt` | 1,275,103（整域块 + 21 条白名单） | **642** | ✅（AdGuard Home 用） |
| `ubol.txt`（uBOL 专用订阅） | ≈1,495,000（整域块 + 网络例外 + 上游 `$important` + `$domain=` 站点限定网络规则 + 域名级元素隐藏/scriptlet） | **13,700**（含 regex 262；另有 129,474 条元素隐藏 + 25,779 条 scriptlet 走 content script，不占 DNR） | ✅ 预算内（30,000） |
| `ubo.txt`（完整版） | 2,029,737 | ≈ 四卷之和 | ❌ |

结论与订阅规则：

- **uBO 完整版** → `ubo.txt`（或分卷），内存引擎无条数上限；1.98M 条在 `@gorhill/ubo-core`
  上实测加载 13–17 秒、常驻约 690MB。
- **uBO Lite (MV3)** → 只订 `ubol.txt`（整域块 + 网络例外 + `$domain=` 站点限定规则 + 域名级元素隐藏/scriptlet，实测 **13,700 条 DNR**）；
  **不要**订 `ubo.txt` / 四卷。uBOL 的 `updateUserRules()` 先删旧规则再整批 `updateDynamicRules`，
  一旦超限整批失败 → 导入列表 0 条生效（症状就是「广告突然全部不拦了」）。
- 元素隐藏 / 脚本注入在 uBOL 里不占 DNR 规则（走 content script），但**通用**（无域名）规则要求
  列表被信任，第三方订阅的 `##.ad` 这类通用规则会被丢弃。
- Safari 内容拦截器更紧：AdGuard for Safari 为此把列表拆成 6 个 blocker、每块最多 50,000 条
  （<https://kb.adguard.com/kb/adguard-mini-for-mac/features/settings/safari-extensions/>）。

**症状「时拦时不拦」怎么来的**：uBOL 每编译/更新完一份导入列表都会整批重装动态规则（`updateUserRules()` → `delete old` → `updateDynamicRules`）。分卷是逐个编译完成的——part-01+02 时 85+12,770=12,855 ≤ 30,000，安装成功（广告被拦）；等 part-03/04 也编译完，累计 53,835 超过上限，**整批被拒且旧规则已经被先删掉** → 0 条生效（广告回来）。所以同一台机器会「有时拦、有时不拦」，直到订阅改成 `ubol.txt`（13,700 条 DNR）才会稳定。

## 4. 客户端侧还能加的（不属于规则能解决的部分）

| 客户端 | 可开的东西 | 效果 |
|---|---|---|
| uBO 完整版 | "Quick fixes"、"uBlock filters – Badware risks"、中文语言列表 | 补充上游未覆盖的新站点 |
| uBO Lite (MV3) | 只能订整域块（`adguard.txt`，642 条 DNR）；内置规则集必须开着当兜底 | 装不下 `ubo.txt` / 分卷，见 §3b |
| uBO 高级模式 | `trusted-*` scriptlet 权限（默认关） | 启用 `trusted-replace-fetch-response` 一类改写型规则 |
| AdGuard 扩展 | 语言过滤"中文"、注入脚本、ExtendedCss | 与 `all.txt` 叠加 |
| Pi-hole / AdGuard Home | 订阅 `hosts.txt` / `domains.txt` / `adguard.txt` | 挡独立广告域（同域贴片无效） |
| 浏览器 | 关闭第三方 Cookie、开启防跟踪 | 减少定向广告而不是贴片 |

## 5. 怎么复核本文的数字

```bash
# 规则总量与整域规则占比
python -c "import re;n=d=0
for l in open('output/all.txt',encoding='utf-8',errors='ignore'):
    l=l.rstrip()
    if not l or l[0] in '![': continue
    n+=1; d+=bool(re.match(r'^\|\|[a-z0-9.*-]+\^$',l))
print(n,d,round(100*d/n,1))"

# 各站手段覆盖（URL 规则 / ##+js / ##^ / $removeparam）
#   见本次统计脚本思路：按站点域名匹配 all.txt 行并分类

# 产物语法双重校验
python tools/rule_lint.py output/ubo.txt
node tools/ubo_parse_probe.mjs output/ubo.txt   # 需要先按该文件头部注释准备 uBO 源码
```

## 6. uBO Lite 导入列表「导入成功却 0 条生效」的根因（2026-12-24 实测并修复）

现象：uBOL 控制面板显示分卷都已启用、共 38,853 条规则，但页面拦截毫无变化；
读 LevelDB 发现 `userDnrRuleCount` 键不存在（`getEffectiveUserRules()` 返回 0）——
编译产物进了 storage，Chrome 的 `updateDynamicRules` 却整批拒收。

根因（两层，均有官方文档/源码依据）：

1. **regex 配额**：Chrome 文档 *Rule limits*：`MAX_NUMBER_OF_REGEX_RULES = 1000`
   （dynamic 与 session regex 共用），uBOL 默认 `strictBlockMode: true`
   (`js/config.js:35`)；`updateStrictBlockRules()` (`js/ruleset-manager.js:260-330`)
   把 badware/urlhaus 编成 **749 条 session regex redirect**，加上 uBOL 自带 200 条
   special dynamic regex，已占 949/1000；ubol.txt 再带 214 条 regex → 1,163 > 1,000
   → Chrome 回 `Dynamic rule count for regex rules exceeded`。
2. **非法 regexFilter**：关掉严格模式后，214 条里仍有 41 条被 Chrome 拒：17 条用
   lookaround `(?!…)`（RE2 不支持）、24 条编译后超 2KB（docs: *each rule must be
   less than 2KB once compiled*）→ 同样整批拒收
   （`Rule with id … specifies an incorrect value for the "regexFilter" key`）。
   `updateUserRules()` (`js/ruleset-manager.js:745-822`) 先删旧、整批 add，任一非法即全灭。

修复：`ljgz/output.py::_ubol_extra` 不再收 `/…/` 形式的 uBO regex 规则（`^/` 直接跳过），
CI 加 `grep -qE '^/' output/ubol.txt` 阻断守卫。去掉 214 条 regex 后，动态规则
4,095 条一次过（block 3,335 / redirect 791 / modifyHeaders 10）。

附带结论：
- **优先级**：uBOL 给导入列表的 DNR priority 是 10，低于内置规则集的 redirect
  （11/16）→ 同一 URL 有内置 redirect 时 block 打不过。基准站探针用
  `$important,domain=<站>` 把 priority 提到 41 才生效（config.json 的 9 条补刀）。
- **编译超时**：uBOL `background.js parseRawFilters` 有 60 秒硬超时；实测 Node 里
  parse 只要 2.4s，**minimizeRuleset/minimizeRules/validateRules 要 43.9s**（134 万条
  网络规则）。列表走 GitHub Pages 慢下载（十几 MB 要几十秒）就必然超时。→ 用
  `gcore.jsdelivr.net` 镜像（实测直连 2.5MB/s）+ 3 卷逐个启用（对已编译卷复用缓存，
  每卷只花 24s / 17s / 2s）可稳定编进。
