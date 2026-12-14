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

45 个上游源里，大列表（EasyList China、adrules、anti-AD 等）单文件 3–10 MB，本地并发 6 路
抓取时偶发超时/限流：

| 场景 | 结果 |
|---|---|
| 本轮 CI（GitHub Actions，45 源） | 45/45 成功 |
| 事后单独探活（`probe_sources.py`） | 45/45 返回 200 |
| 本地 6 路并发重跑（历史） | 32/45 成功，产物 ~38MB |

也就是说"本地只拿到 32 个源"是**抓取时序**问题，不是规则丢失。判断方法：看 `stats.json`
的 `sources_ok` / `sources_failed`，不要用产物字节数推断。

改善方向（本轮不做）：降并发、指数退避重试、ETag 条件请求。CI 侧全量成功，所以订阅产物
本身是完整的。

## 4. 客户端侧还能加的（不属于规则能解决的部分）

| 客户端 | 可开的东西 | 效果 |
|---|---|---|
| uBO / uBO Lite | "Quick fixes"、"uBlock filters – Badware risks"、中文语言列表 | 补充上游未覆盖的新站点 |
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
