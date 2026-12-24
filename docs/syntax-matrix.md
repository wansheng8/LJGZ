# 官方语法口径对照表 (LJGZ)

> 抓取时间 **2026-12-14**，全部来源当场 `curl` 落盘（HTTP 200），逐条给出原文行号。
> 本表是 `ljgz/parser.py` / `ljgz/merger.py` / `ljgz/dialects.py` 里每个语法判断的唯一依据：
> **代码改口径必须先改这里**，反之亦然。

## 1. 依据来源

| 引擎 | 文档 | 落盘大小 | 说明 |
|---|---|---|---|
| uBlock Origin | [Static-filter-syntax](https://github.com/gorhill/uBlock/wiki/Static-filter-syntax)（wiki 原文 markdown，落盘名 `ubowiki.md`） | 75,344 B | 选项索引在 `## Extended syntax` 列表（`:169` 起），逐项 `#### \`name\`` 小节 |
| AdGuard | [Create your own filters](https://adguard.com/kb/general/ad-filtering/create-own-filters/)（KnowledgeBase markdown 源） | 224,846 B | 每个修饰符一个 `#### **\`$name\`**` 小节，共 53 个 |
| Adblock Plus | [Filter cheatsheet](https://adblockplus.org/filter-cheatsheet) + [How to write filters](https://help.adblockplus.org/hc/en-us/articles/360062733293) | 65,353 B / 127,303 B | cheatsheet 给选项表，help 页给 `$csp` / `$rewrite` / `$addheader` 等高级选项 |

| uBlock Origin Lite (uBOL) | [FAQ](https://github.com/uBlockOrigin/uBOL-home/wiki/Frequently-asked-questions-(FAQ))（wiki 原文 markdown）+ [README](https://github.com/uBlockOrigin/uBOL-home/blob/main/README.md) | 16,117 B / 3,024 B | 落盘名 `ubol_faq.md` / `ubol_home_readme.md`；DNR 上限、导入列表怎么被编译都在这两份里（行号见 §6） |
| Chrome 扩展 API | [declarativeNetRequest](https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest) | 369,546 B | 落盘名 `chrome_dnr.html`；`MAX_NUMBER_OF_DYNAMIC_RULES` / `MAX_NUMBER_OF_REGEX_RULES` / `GUARANTEED_MINIMUM_STATIC_RULES` 的官方取值与正文（行号见 §6） |

复现（三个 URL 均可直连，无需代理）：

```bash
curl -sS -L https://raw.githubusercontent.com/wiki/gorhill/uBlock/Static-filter-syntax.md -o ubo.md
curl -sS -L https://raw.githubusercontent.com/AdguardTeam/KnowledgeBase/master/docs/general/ad-filtering/create-own-filters.md -o ag.md
curl -sS -L https://adblockplus.org/filter-cheatsheet -o abp.html
curl -sS -L https://help.adblockplus.org/hc/en-us/articles/360062733293 -o abp_hc.html
```

## 2. 元素隐藏分隔符：三家各认哪些

"出现次数"是该字符串在上表文档正文里的字面出现次数（0 = 文档从未给出这种写法）。

| 分隔符 | uBO | AdGuard | ABP | 语义 | `all.txt` | → `ubo.txt` | → `abp.txt` |
|---|---|---|---|---|---|---|---|
| `##` | 152 | 389 | 20 | 元素隐藏 | 原样 | 原样 | 原样 |
| `#@#` | 3 | 13 | 4 | 元素隐藏例外 | 原样 | 原样 | 原样 |
| `#?#` | 0 | 23 | 11 | 扩展 CSS | 原样 | 归一为 `##`（uBO 用 `##` + procedural） | 原样 |
| `#@?#` | 0 | 2 | 0 | 扩展 CSS 例外 | 原样 | 归一为 `#@#` | 归一为 `#@#`（cheatsheet 示例即 `#@#`） |
| `#$#` | 0 | 5 | 2 | **两种语义**：AdGuard 是 CSS 注入（`sel{decl}`），ABP 是 **snippet**（`name args`，cheatsheet "Snippet filters"） | 原样 | `sel{decl}` 原样（wiki `:1327`："uBO can transparently convert and use the AG CSS injection rules"）；`name args` 改写为 `##+js(name, args)`（uBO 无 snippet 机制，原样保留就是死规则：uBO 解析器实测 2,740 条 error） | `sel{decl}` 丢弃（`abp-css-injection-unsupported`）；`name args` **保留**（`abp-snippet-kept`，这才是 ABP 官方语法） |
| `#$?#` | 0 | 10 | 0 | 扩展 CSS 注入 | 原样 | 原样（uBO 不认 → 客户端忽略，见 §5 缺口） | 丢弃 |
| `#@$#` | 0 | 2 | 0 | CSS 注入例外 / ABP snippet 例外 | 原样 | `sel{decl}` 原样；`name args` → `#@#+js(name, args)` | `sel{decl}` 丢弃；`name args` 保留 |
| `#@$?#` | 0 | 1 | 0 | 扩展 CSS 注入例外 | 原样 | 原样 | 丢弃 |
| `#%#` | 0 | 19 | 0 | AdGuard scriptlet / 裸 JS 注入 | 原样 | 仅 `#%#//scriptlet(...)` → `##+js(...)`；裸 JS 丢弃 | 丢弃 |
| `#@%#` | 0 | 11 | 0 | scriptlet 例外 | 原样 | → `#@#+js(...)` | 丢弃 |
| `##^` | 6 | 0 | 0 | HTML 过滤（uBO `:1371`；AdGuard 用 `$$`） | 原样 | 原样 | 丢弃 |
| `$$` / `$@$` | 0 / 0 | 27 / 4 | 0 / 0 | AdGuard HTML 过滤 | 原样 | 原样（uBO 不支持该写法，`:1099` 起是 `##^`） | 丢弃 |
| `##+js(` / `#@#+js(` | 6 / 2 | 0 / 0 | 0 / 0 | scriptlet 注入 | 原样 | 原样；**无域名一律丢弃**（wiki `:1436`："Generic `+js` filters are ignored: those filters must be specific"） | 丢弃 |

表里 uBO / AdGuard / ABP 三列的"0"是**文档从未给出这种写法**，不等于客户端一定拒收（AdGuard 实际能吃一部分 uBO 语法），但既然官方口径没有，本项目的分客户端产物就按 0 处理，让每条规则都能被文档背书。

实测语料（38MB / 1,065,714 条规则行）各分隔符条数：`##` 166,553（含 `##^`）、`#%#` 11,963、`#$#` 9,819、`#?#` 7,412、`#@#` 4,524、`#$?#` 638、`#@?#` 23、`#@%#` 19、`#@$#` 7。

## 3. 网络选项：逐项归属

### 3.1 三家通用 (23)

`$all` 之外，uBO 与 AdGuard 小节名完全重合的 23 项：
`all` `badfilter` `csp` `denyallow` `document` `domain` `elemhide` `genericblock` `generichide` `header` `important` `inline-font` `inline-script` `match-case` `method` `permissions` `ping` `redirect` `redirect-rule` `removeparam` `replace` `specifichide` `to`

其中三家都支持的（逐项能在这三份文档里找到）：`document` `elemhide` `generichide` `match-case` `third-party` / `~third-party` `csp`（ABP 3.1+，help 页）、`domain=`（ABP help 页）、请求类型 `script` `image` `stylesheet` `object` `subdocument` `xmlhttprequest` `websocket` `ping` `other` `popup` `webrtc`（仅 ABP cheatsheet 仍列，见 §3.2）。

ABP 文档**没有**列出的常见项：`badfilter`、`important`、`font`、`media`（ABP 实现里有，但 cheatsheet 选项表和 help 页都没写）——本项目对 ABP 仍保留这几项，宁可让过滤器自己判，也不因为文档缺行而提前删规则。

### 3.2 uBO 明确不支持

- `~~$genericblock~~` —— wiki `:40-46` 原文 *"It is not supported."*，理由是会静默关掉大量泛用规则。AdGuard / ABP 支持。**`ubo.txt` 里必须没有它**，`abp.txt` 可以留。
- `~~$webrtc~~` —— wiki `:212` 删除线；AdGuard KB `:1074` 也写 *"This modifier is removed and is no longer supported. Rules with it are considered as invalid."* 只有 ABP cheatsheet 仍列，故 `abp.txt` 保留、`ubo.txt` 丢弃。

### 3.3 uBO 专有（AdGuard 无同名小节）

`_`（aka noop，`:175` / `:259`）、`*`（all URLs）、`cname`、`css`（=`stylesheet`）、`empty`、`1p`/`3p`（=`first-party`/`third-party`）、`first-party`、`frame`（=`subdocument`）、`from`（=`domain`）、`ipaddress`、`mp4`、`popunder`、`strict1p`、`strict3p`、`top`、`uritransform`、`urlskip`、`xhr`（=`xmlhttprequest`）。
另外 `##`/`#?#` 上的动作算子：`:style()` `:remove()` `:remove-attr()` `:remove-class()`（uBO 专有，ABP 无）。

### 3.4 AdGuard 专有（uBO 无同名小节）

`cookie`、`stealth`、`jsinject`、`content`、`extension`、`urlblock`、`app`、`network`、`noop`、`referrerpolicy`、`removeheader`、`hls`、`jsonprune`、`xmlprune`、`urltransform`、`reason`、`strict-first-party`、`strict-third-party`、`$` 前缀修饰符 `[$domain=…]` / `[$path=…]`。

### 3.5 ABP 专有

`$rewrite=abp-resource:<name>`（help 页 `:1098`，ABP 3.5+）、`$addheader=`（4.32+）、`$header`（help 页有，cheatsheet 无）。ABP **没有** `$redirect` / `$removeparam` / `$all` / `$stealth` / `$cookie` / `##+js` / `#$#`（`#$#` 在 ABP 是 snippet 分隔符，不是 CSS 注入）。

### 3.6 三家当前文档都没有

`$sitekey`（历史选项，已从三家文档下线）、`$object-subrequest`（ABP 旧资源类型）。语料里 `$sitekey` 0 条，暂不影响产物。

## 4. 本轮按官方口径修正的 11 处

| # | 位置 | 修正前 | 修正后 | 依据 / 数据 |
|---|---|---|---|---|
| 1 | `dialects.UBO_OPTIONS` | 无 `_` | 加入 `_`；`_looks_like_mods()` 放行 `_`，不再整行绕过选项校验 | uBO wiki `:175` `- [_](#_-aka-noop) _(aka "noop")_` |
| 2 | `dialects.ABP_OPTIONS` | 无 `csp` / `rewrite` | 加入两项（合计救回 93 条） | ABP help 页 `:1082-1108`（`csp=` 3.1+、`rewrite=abp-resource:` 3.5+） |
| 3 | `dialects.ABP_RENAME` | 只 `from`→`domain`、`css`→`stylesheet` | 增加 `doc`→`document`、`ehide`→`elemhide`、`ghide`→`generichide`、`xhr`→`xmlhttprequest`、`frame`→`subdocument`（3,770 条从"被 ABP 忽略"变为生效） | cheatsheet 选项表只列这 5 个正式写法 |
| 4 | ABP 扩展 CSS 例外 | `#@?#` 原样 | 归一为 `#@#`（21 条） | cheatsheet 示例 `exception.example.com#@#div:-abp-has(...)` |
| 5 | `merger._OFFICIAL_MODS` | 缺 `reason` / `strict-first-party` / `strict-third-party`，旧测试还把 `reason` 当假 token | 补入并改测试 | AdGuard KB `:3137` `#reason-modifier`、`:759` `#strict-first-party-modifier` |
| 6 | `parser._split_modifiers` | `@@/正则/$选项` 在正则的 `$` 锚点处被切开，`$` 后 `/match-case,…` 不像修饰符 → 整行原样放过 | 先剥 `@@` 再按正则字面量切分（29 条规则重新接受选项校验，`$stealth` 因此被正确剔除） | 客户端语法：正则规则写作 `/regex/$options`；实测样例 `@@/\/\d{5,7}$/$domain=…` |
| 7 | `dialects.to_ubo` scriptlet 分支 | 曾要求 scriptlet 参数括号全配对，276 条（137+36，去重后 `##+js` 净增 271 条）被误杀 | 按 uBO 官方口径只要求整行以 `)` 收尾：`/^\+js\(.*\)$/`（`static-filtering-parser.js:2393`）、`/^\/\/scriptlet\(.*\)$/`（`:2401`）都是贪婪匹配到行尾，参数内部括号不参与配对 → `ljgz/parser.py` 放宽、276 条回收（`unbalanced-scriptlet-args` 现 0）；被截断（行尾无 `)`）与 `##^` HTML 过滤仍按 `_parens_balanced` 丢弃 | node 跑 uBO `AstFilterParser` 对 276 条转换后规则实测 **0 error**；`tools/rule_lint.py` 三产物全 OK；截断样例（`##+js(prevent-setTimeout, show(` 等）仍判 invalid |
| 8 | `output.write_outputs` | 归一后可能产生重复行；`stats.ubo_rules` 用 `len(body)` 把注释算进去 | 归一后按首次出现顺序去重；`*_rules` 只数非注释行（与 `rule_lint` 的"规则"口径一致） | `ubo_rules` 1,059,640、`abp_rules` 1,023,089，两文件 lint 均 OK |
| 9 | `dialects._split_args_quoted` | 切分 AG `//scriptlet(...)` 参数时 `if a.strip()` 丢掉空 token：`('adjust-setTimeout', '', '', '0.02')` 被切成 `adjust-setTimeout, 0.02`——参数整体左移，语义静默改变（全量实测 AG 侧 `, ,` 空位 0 条、`''` 空串 624 条，前者是同类隐患） | 保留空 token：`''` 仍按 `##+js(name, v, )` 输出，中间空位原样留下 | 用 uBO **自己的解析器**实测（`src/js/static-filtering-parser.js` `AstFilterParser`，master）：`##+js(adjust-setTimeout, , , 0.02)` → `['adjust-setTimeout','','','0.02']`；`##+js(set-constant, P, )` → `['set-constant','P','']` —— 空位/空串与 AdGuard 语义一致，故 `''` 转 `##+js(..., )` **无损**，不必保留 AG 原行（解析器虽也识别 `#%#//scriptlet`，产物统一 `##+js` 便于客户端日志与 CI 自检） |
| 10 | `dialects._cosmetic_to_abp` | `#$#` 一律丢弃（原因 `abp-snippet-conflict`，10,464 条量级）—— 但 `#$#name args` 本来就是 ABP **官方 snippet 语法**，等于把 ABP 自己的功能删了 | 用 `is_css_injection()` 分流：`sel{decl}` / `#$?#` → 丢弃（`abp-css-injection-unsupported`）；`name args` → **保留**（`abp-snippet-kept`） | ABP cheatsheet "Snippet filters" 原文：*"For a snipet filter, the separator is `#$#`"*，示例 `example.com,example.net#$#log Hello world!`（`abp.html` 第 1054 行区段） |
| 11 | `dialects._cosmetic_to_ubo` | 同一批 `#$#name args` 被当 CSS 注入原样写进 `ubo.txt` —— uBO 只认 `#$#sel{decl}`，这 2,874 条在客户端是死规则 | snippet 形态改写为 `##+js(name, a1, a2)`（参数由空格改逗号，`\,` 转义）；`sel{decl}` 仍原样保留 | 用 uBO 自己的解析器（`AstFilterParser`）跑全量 `ubo.txt`：1,951,773 行中 **2,740 行 hasError**；改后同一语料重跑降到 **526 行（−2,214）**，与 `ubo_dialect.converted` 的增量 2,214 完全吻合；`##+js(...)` 解析通过 |
| 12 | `dialects.to_ubo` / `to_abp` 缺 HTML 过滤分支 | AdGuard `$$` / `$@$` 行在两家产物里**原样透传**（uBO、ABP 都不认 `$$`，是死规则） | 新增 `_split_adg_html()` + `_adg_html_to_ubo()`：`$$sel[tag-content="X"]` → `##^sel:has-text(X)`、`$$sel:contains(X)` → `##^sel:has-text(X)`、`$$sel` / `$$sel[attr="v"]` → `##^sel`；`$@$` 例外 / `@@…$$` / wildcard / min-length / max-length / 无序通用 `$$` 丢弃（`adguard-html-filter-exception` / `adguard-html-filter-unsupported` / `generic-html-filter-ignored`）；ABP 侧一律丢弃（`not-abp-html-filter`） | AdGuard KB "HTML filtering rules"（`example.org$$script[tag-content="banner"]`、`$$div:contains(banner)`、`example.com$@$script[tag-content="banner"]`）；uBO wiki `:1371-1372`（`##^` 语法）与 `:1388`（`:contains` "now deprecated and internally converted into an equivalent `##^script:has-text(...)`"）。实测 45 源中真实 `$$` 规则 **0 条**（命中全是 scriptlet 参数里的 `'$$$'` 之类），故现有产物行数不变；uBO 解析器（`canFilterResponseBody: true`）对改写后的 4 种形态实测 0 error |

对真实语料的净效果（38MB `all.txt` / 1,065,713 条，修订前后各跑一遍完整 `write_outputs`）：

| 产物 | 修订前 | 修订后 | 说明 |
|---|---|---|---|
| `ubo.txt` | 1,059,872 条 / 37,326,980 B | **1,059,640 条 / 37,299,745 B** | −232：多了 137+36 条 invalid 剔除与去重，少了把 `$stealth` 漏进去的 29 条正则规则；`ubo_dialect` = kept 1,043,238 / converted 16,496 / dropped 5,979 |
| `abp.txt` | 1,023,033 条 / 33,926,466 B | **1,023,089 条 / 33,955,287 B** | +56 净增（`$csp` 84、`$rewrite` 9、`#@?#` 21 新增，别名改写 3,770 条不增行数）；`abp_dialect` = kept 1,018,981 / converted 4,148 / dropped 42,584 |

两个产物都过 `tools/rule_lint.py --max-unknown 10`：`ubo.txt` 1,059,650 行 / 规则 1,059,640 / 注释 9 → `OK`；`abp.txt` 1,023,099 行 / 规则 1,023,089 / 注释 9 → `OK`。

## 5. 已知缺口（不是 bug，是本地无法等价改写）

| 现象 | 条数 | 原因与处理 |
|---|---|---|
| uBO 丢 `abp-extended-pseudo` | 21（原 2,444 → 回收 2,423） | `#?#` 里只剩 `:-abp-properties()`、`:has-text(…We're…)`（参数带引号，uBO flags=4）、`:is(…:has(…)…)`（procedural 不能嵌进 `:is()`，flags=4）等 uBO 确实不接受的形态，由 `dialects._ubo_procedural_bad()` 挡掉。**`:-abp-contains` / `:contains` 现已改写为 `:has-text(`**：uBO 官方解析器 `normalizedOperators`（`src/js/static-filtering-parser.js:3330-3336`）把两者归一为 `has-text`；但实测 `##…:-abp-contains(…)` 仍判 flags=4、`##…:has-text(…)` flags=0（`tools/ubo_parse_probe.mjs`），故显式改写。`ubo.txt` 1,952,044 → **1,954,243** 行 |
| uBO 丢 `adguard-js-injection` | 440 | `#%#` 裸 JS 注入（无 `//scriptlet(` 包裹），uBO 只能执行内置脚本，不能下发任意 JS；`#%#//scriptlet(...)` 形式是例外（解析器原生识别，见 §4 第 9 项） |
| uBO 丢 `adguard-html-filter-*` / 通用 `$$` | 45 源实测 0 条 | AdGuard `$$` HTML 过滤缺等价写法时丢弃（`$@$` 例外、wildcard/min-length/max-length）；能改写的一律改（见 §4 第 12 项）。源里目前没有真实 `$$` 规则，属于为后续加源上的保险 |
| uBO 报错的 29 条标记为上游畸形 | 29 | `:-abp-properties(...)`（`abp-extended-pseudo` 挡不住的原样形态）、`:matches-property(...)` 里含未转义引号/斜杠、`##...! url:` 注释尾巴粘在规则上——均为上游质量问题，不做二次改写 |
| uBO 原样保留 `#$?#` | 638 | uBO 文档无此分隔符，客户端会忽略该行。理论上可转 `##sel:style(decl)`，但需要拆 `{decl}` 并校验选择器可否 procedural，本轮不做（宁缺勿错） |
| ABP 丢 `not-abp-syntax` | 19,461 | 脚本注入 / CSS 注入，ABP 能力外的部分 |
| ABP 丢 `abp-css-injection-unsupported` | 10,463 | `#$#sel{decl}` / `#$?#` 是 AdGuard 的 CSS 注入，ABP 只有 `#?#` 扩展 CSS、没有注入机制。**`#$#name args`（ABP 官方 snippet）已改为保留**——旧版把它整批当"语义冲突"丢弃是错的，见 §4 第 10 项 |
| uBO 残留上游畸形规则 | 386 | 用 uBO 官方解析器跑全量 `ubo.txt`（1,954,279 条）：`uritransform=`/`urlskip=` 238、其它 61、`replace=` 55、元素隐藏 29、行首 `$` 3 —— 都来自上游列表本身，占比 0.020%，属规则质量问题，不做二次改写（改错比丢更糟）。对比：修 §4 第 11 项之前是 2,740 条。注：早前口径 526 里的 **115 条 `##^` 是探针误报**，`AstFilterParser` 默认 options 缺 `canFilterResponseBody`（`static-filtering-parser.js:2415-2418` 记 `AST_ERROR_CAPABILITY`），已在 `tools/ubo_parse_probe.mjs` 打开 |
| ABP 丢 `option:removeparam` / `$all` / `$redirect` | 2,927 / 1,515 / 1,594 | ABP 无这些选项；`$redirect=noop.js` 理论上可映射到 `$rewrite=abp-resource:blank-js`，但内置资源名不一一对应，不做 |
| ABP 丢 `option:stealth` / `option:cookie` | 1,882 / 1,143 | AdGuard 专有 |

## 6. 订阅归纳（客户端 → 订阅链接 → 能用的语法 → 依据）

每个客户端只发它能解析的语法，产物一一对应。**同一份 `all.txt`（AdGuard 超集）不要喂给 uBO / ABP，
更不要喂给 uBO Lite（MV3）**——它装不下（见本节「MV3 硬上限」）。

| 客户端 | 订阅链接 | 能用的语法（官方依据） | 用不了 / 会出事的写法 |
|---|---|---|---|
| uBlock Origin（完整版，MV2 / Firefox） | `output/ubo.txt`（+ `ubo-part-NN.txt`） | `##+js(...)` 脚本注入、`##^` HTML 过滤（uBO wiki `ubowiki.md:163/1371/1429`）、`#$#sel{decl}` CSS 注入（uBO 内部转换）、ABP 全量网络选项 | `#%#` 裸 JS、`#?#` 的 ABP 伪类（构建期已丢弃/改写）；`$stealth`、`$cookie` 等 AdGuard 专有选项（uBO wiki 无此节，见 §3.2） |
| uBlock Origin Lite (MV3) | **`output/ubol.txt`**（+ `ubol-part-NN.txt`） | 整域块 `||d^` + 网络例外 `@@` + 上游 `$important` + `$domain=` 站点限定网络规则 + **域名级**元素隐藏（`##` / `#@#`）+ 域名级 scriptlet（`##+js`）：uBOL 2026.1103.1743 编译器实测 ≈1,495,000 条 → **13,700 条 DNR**（整域块合并 22 条、例外/重要/$domain= 规则逐条 1:1） + 129,474 条域名级元素隐藏 + 25,779 条 scriptlet（content script / userscript，不占 DNR） | `ubo.txt` / `ubo-part-01..04`：53,835 条 DNR > `MAX_NUMBER_OF_DYNAMIC_RULES = 30000`（`chrome_dnr.html:5848`）整批被拒；通用（无域名）元素隐藏被丢（`compile-filters.js:132-135`）；`##^` / `#$#` / `#%#` / `#?#` 不认（构建期已剔除） |
| AdGuard 浏览器扩展 | `output/all.txt`（+ `all-part-NN.txt`） | AdGuard 是三家超集：`#%#//scriptlet()`、`#$#` CSS 注入、`#?#` 扩展 CSS、`##^`、`$stealth`、`$cookie`、`$removeparam`、`$redirect`…（AdGuard KB create-own-filters） | 无（全量超集） |
| Adblock Plus 4.x | `output/abp.txt`（+ `abp-part-NN.txt`） | 网络语法 + `#?#` 扩展 CSS（必须绑域名）+ `#$#snippetName args`（ABP cheatsheet「Snippet filters」）；`$csp`（3.1+）、`$rewrite=abp-resource:`（3.5+）；条件词只认 `third-party` / `~third-party` | `##+js(...)` / `#%#` / `##^`（ABP 无脚本注入、无 HTML 过滤）；`#$#sel{decl}`（ABP 把 `#$#` 当 snippet，CSS 注入会被当 snippet 解析）；`$removeparam` / `$redirect` / `$all` / `$stealth` / `$cookie`；**abp.txt 已是 ABP 解析器实测 0 非法的形态**：`3p`/`1p`/`first-party`/`~3p` 已改写（ABP 不认缩写，只认 `third-party`/`~third-party`）、`object-subrequest`→`object`（ABP 4.x 已移除该类型）、`$domain=` 非 ASCII 域转 punycode、短于 ABP 下限的通用 URL（`||ad.`/`||gg.`）与无域 `#?#` 已丢弃 |
| AdGuard Home / AdGuard DNS | `output/adguard.txt` | `||d^` + DNS 修饰符（`$dnstype`、`$denyallow` 等）+ DNS 白名单（AdGuard KB DNS filtering syntax） | 元素隐藏 / 脚本注入（DNS 层不执行） |
| Pi-hole / hosts / 路由器 | `output/hosts.txt` | 只有 `0.0.0.0 domain` | 整个浏览器语法层 |
| Cloudflare Gateway / NextDNS | `output/domains.txt` | 纯域名，一行一域 | 同上 |
| DNS 白名单（AGH 的第二条订阅） | `output/whitelist.txt` | `@@|d^|` / `@@||d^$important` 整域例外 | 不是通用误杀兜底 |

**客户端解析器实测（2026-12-24，用各家自己的解析器跑本地产物）**

| 产物 | 客户端自己的解析器 | 实测结果 |
|---|---|---|
| `ubo.txt` | @gorhill/ubo-core 0.1.30 `StaticNetFilteringEngine.useLists` + `matchRequest` | 2,025,152 行加载 19.8s，18/18 探针（BLOCK/allow）符合预期 |
| `abp.txt` | adblockpluscore 0.11.1 `Filter.fromText`（ABP 4.x 源码） | 1,979,243 条规则 **0 条 InvalidFilter**（修前 1,644 条：`3p`/`1p`/`~3p` 1,594、`object-subrequest` 46、短通用 URL 2、非 ASCII `$domain=` 1、通用 `#?#` 1） |
| `all.txt` | @adguard/agtree 5.0.1 `RuleParser.parse` | 逐行 2,032,137 条 **0 语法错误** |
| `ubol.txt` | uBOL 2026.1103.1743 自带 `static-filtering-parser.js` + `ubo-parser.js`（`measure2.mjs` 离线编译） | 13,700 DNR / regex 262 + 129,474 域名级元素隐藏 + 25,779 scriptlet |

**ABP 构建期归一（`ljgz/dialects.py` 的 `ABP_RENAME` + `_abp_rename_token`）**：ABP 解析器不认缩写——`3p`→`third-party`、`1p`→`~third-party`、`~3p`→`~third-party`、`~1p`→`third-party`、`first-party`/`firstparty`→`~third-party`、`object-subrequest`→`object`；`$domain=` 里的非 ASCII 域转 punycode（`скачатьофис.рф`→`xn--80aayfwofft0a1d.xn--p1ai`）；短于 ABP 长度下限的通用 URL（`||ad.`、`||gg.`）与无域 `#?#` 直接丢弃（ABP 判非法：adblockpluscore `lib/filters/index.js:254-264`、`filter_elemhideemulation_nodomain`）。守护测试 `tests/test_dialects.py::OfficialSyntaxTest`（新增 6 条）。

**MV3 硬上限（官方值，逐个核对过）**

| 常量 / 说法 | 值 | 官方出处（本地快照行号） |
|---|---|---|
| `MAX_NUMBER_OF_DYNAMIC_RULES`（uBOL 把**导入列表**装在这里） | 30000 | Chrome 扩展文档 `developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest`，`chrome_dnr.html:5848`（正文 `:4710`） |
| `MAX_NUMBER_OF_UNSAFE_DYNAMIC_RULES`（含 `regexFilter` 等） | 5000 | 同上 `chrome_dnr.html:5893`（正文 `:4707`） |
| `MAX_NUMBER_OF_REGEX_RULES`（动态/静态分开计） | 1000 | 同上 `chrome_dnr.html:5867`（正文 `:4717`） |
| `GUARANTEED_MINIMUM_STATIC_RULES` | 30000 | 同上 `chrome_dnr.html:5829`（正文 `:4682`） |
| Chromium 全局静态规则上限 330K，超出的 `will not be enforced` | — | uBOL FAQ `ubol_faq.md:125` |
| 「uBOL 里没有过滤器列表这回事」，导入列表被编译成 rulesets；2026-06 起才支持订阅外部列表 | — | uBOL FAQ `ubol_faq.md:104`、`:184` |
| Safari 单 content blocker 上限：AdGuard 拆 6 块、每块最多 50,000 条 | — | AdGuard KB「Safari extensions」 |
| jsDelivr 单文件 >20 MB 直接 `403 File size exceeded the configured limit of 20 MB` | — | 实测（见 README）；只能订分卷 |

**产物规模以 `output/stats.json` 为准**（`ubol_rules` / `ubol_parts` 等），文档不写死字节数。
源码落点：`ljgz/output.py` 的 `_ubol_extra()` + `write_outputs`（`ubol_body = res.adguard_blocks + _ubol_extra(ubo_body)`）；
守护测试 `tests/test_ubol_guidance.py`。

## 7. 代码与文档的对应关系

| 语法判断 | 代码位置 | 守护测试 |
|---|---|---|
| 分隔符识别与最长优先 | `ljgz/parser.py` `COSMETIC_SEPS` / `_find_cosmetic()` | `tests/test_parsing.py` |
| 正则规则 `@@/regex/$options` 切分 | `ljgz/parser.py` `_split_modifiers()` | `tests/test_parsing.py::test_exception_regex_options_split` |
| uBO 选项白名单 | `ljgz/dialects.py` `UBO_OPTIONS` | `tests/test_dialects.py::OfficialSyntaxTest` |
| ABP 选项白名单 / 别名 | `ljgz/dialects.py` `ABP_OPTIONS` / `ABP_RENAME` / `_abp_rename_token` / `_idna_domain_value` / `_abp_generic_too_short`（2026-12-24 按 adblockpluscore `contentTypes`+`filters/index.js` 重建：删 3p/1p/first-party/object-subrequest，改由 `ABP_RENAME` 归一） | `tests/test_dialects.py::OfficialSyntaxTest`（3p/1p 改写、object-subrequest→object、IDN、短通用 URL、无域 `#?#`、改名后语义重复） |
| scriptlet 参数合法性 | `ljgz/parser.py` `parse_line()` + `ljgz/dialects.py` `to_ubo()` | `test_scriptlet_inner_unbalanced_parens_kept` / `test_upstream_unbalanced_js_kept` / `test_truncated_scriptlet_still_dropped`（uBO 口径：`static-filtering-parser.js:2393` / `:2401` 只要求整行以 `)` 收尾） |
| AdGuard HTML 过滤 `$$` → `##^` | `ljgz/dialects.py` `_split_adg_html()` / `_adg_html_to_ubo()` | `test_adguard_html_filter_to_ubo` / `test_adguard_html_filter_dropped_when_unsupported` |
| `#$#` 两种语义分流（CSS 注入 vs ABP snippet） | `ljgz/dialects.py` `is_css_injection()` | `TestSnippetToUbo` / `test_abp_snippet_kept` / `test_css_injection_dropped` |
| scriptlet 空参/空位保真 | `ljgz/dialects.py` `_split_args_quoted()` | `test_scriptlet_empty_slot_not_shifted` / `test_empty_string_arg_roundtrip_kept_positional` |
| uBO 官方解析器交叉验证（离线工具） | `tools/ubo_parse_probe.mjs` | 人工执行；本文件 §5「uBO 残留上游畸形规则」即其输出 |
| 修饰符合法性 lint | `ljgz/merger.py` `_OFFICIAL_MODS` | `tests/test_quality_gate.py` |
| 产物方言清洁度（CI 阻断） | `.github/workflows/update.yml`「分客户端方言自检」 | grep `#%#` / `#?#` / `#$#` / `##+js` / `##^` / `$stealth` 等 |
| uBO Lite 专用产物（整域块 + 例外 + 域名级元素隐藏/scriptlet） | `ljgz/output.py`（`_ubol_extra()` + `write_outputs`） | `tests/test_ubol_guidance.py`（README 链接、产物形态、DNR 预算说明） |
| 分客户端产物语法 lint（CI 阻断） | `.github/workflows/update.yml`「分客户端产物语法 lint」 | `rule_lint.py output/ubo.txt` + `output/abp.txt` |

改语法口径的顺序：**先改本文件 → 再改代码常量 → 再补上面的守护测试 → 跑 `python -m unittest discover -s tests`**。
