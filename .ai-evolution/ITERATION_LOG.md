# ITERATION_LOG

## iteration-001 — 2026-12-25 — 移除 uBO Lite (MV3) 订阅（用户决定）

**问题**：用户决定长期只用 uBlock Origin（完整版），uBOL (MV3) 订阅不再维护 →
`ubol.txt` / `ubol-part-01..03` 及全部相关代码/测试/文档/CI 守卫应删除。

**修改**：
- `ljgz/output.py`：删 `_ubol_extra()`、`write_outputs` 的 ubol 分支、stats 的 `ubol_parts/ubol_rules`
- 删 `tests/test_ubol_guidance.py`（8 项）；`tests/test_parts_lifecycle.py` 删 ubol 单测（1 项）→ 507→498
- `.github/workflows/update.yml`：删 ubol grep 守卫块 + `rule_lint output/ubol.txt`
- `README.md`：删 uBO Lite 卡片行/警告段/表格行；测试数 507→498；发布状态行去 ubol 字段
- `docs/index.html`：删 uBOL 卡片对象 + `renderParts('ubol.txt', …)`
- `docs/syntax-matrix.md`：删 uBOL 相关行（§6 行、解析器表行、源码落点行等）
- `docs/blocking-limits.md`：删 §3b（MV3 上限）与 §6（uBOL 0 条生效根因）
- 删除 `output/ubol.txt`、`output/ubol-part-01..03.txt`

**测试**：unittest 498 OK；ruff OK
**质量裁决**：PASS（待 CI 复验）
**下一轮**：T-002 等 CI，T-003 复查残留

## iteration-002 — 2026-12-25 — 清理 uBOL 残留 + README 发布状态同步 + 回归守卫

**任务**：
- T-003 复查 uBOL 残留 → 发现 `tests/test_adblocktesters.py` 注释残留 1 处 → 已改写
- 新增 `tests/test_no_ubol.py` 回归守卫（output/ 与 stats 无 ubol；代码/文档/工作流无 ubol 字样）
- README「发布状态」行从 run #486/`6b4b07f` 同步到 run #493/`bc45172`（新体积与 stats 数字，注明 uBO Lite 已移除）

**测试**：unittest 500（498+2）OK；ruff OK
**裁决**：PASS（待 CI #? 复验）

## iteration-003 — 2026-12-25 — 文档数字同步（测试数/发布状态）

- README 测试数 498→500（5 处，实际 500；迭代 002 加守卫后遗留的 ±2 漂移）
- README 发布状态行 → run #494/`ef21d67`（11:18）：ubo_rules 2,028,732、abp_rules 1,982,977、
  体积 61,456,485 / 57,092,760 / 62,428,254 B
- 扫描结论：stats 健康（upstream_invalid 90/3.47M=0.0026%、unknown_mods_total 0、integrity_warnings []）
- 测试 500 OK；ruff pass


## iteration-004 — 2026-12-26 — 精简上游：停用 5 个重叠 DNS 大表（用户要求，体积减半）

- config: hagezi-tif / hagezi-pro-plus / adrules-dns / oisd-full / adguard-dns-filter enabled=false（48→43 源）
- update.yml: 过渡放宽 体积门禁 0.45、差分 --max-removed-ratio 0.8；补回 extra_rules ||advibe.click^
- 结果（run #501 全绿，build b11735c）：domains_unique 1,318,941→310,106（−76.5%）、
  ubo_rules 2,028,732→1,017,402（−50%）、ubo.txt 61.46→38.95 MB、adguard.txt 30.17→7.63 MB、
  hosts 37.3→10.97 MB；分卷 4→3（ubo/all）、4→2（abp）
- 试验历程：run #499 差分门禁失败 → 放宽；run #500 abb_probe 失败（advibe.click 随源消失）→ 补回 extra_rules


## iteration-005 — 2026-12-26 — 清理「分卷」文档残留（取消分卷后的收尾）

- README: 删 all-part-NN 行/分卷 bullet/test_parts_lifecycle 行; ubo/abp 行去 part-NN; jsDelivr 段与 58MB→40MB 修正; 发布状态行→run #503/5823cbf (43 源/1,017,409 rules/测试 490)
- docs/syntax-matrix: 三处订阅列去 (+ *-part-NN.txt); jsDelivr 行改「大文件不能走 jsDelivr」
- docs/index.html: 卡片文案去分卷提示（JS 里 partBox/renderParts 死代码未删 — 留待下轮）
- 测试 490 OK / ruff OK


## iteration-006 — 2026-12-26 — 死代码清理 + 上游数同步（自动下一轮）

- docs/index.html: 删 partBox / renderParts 死代码（分卷时代遗留，4 处「分卷」只余 1 处正向文案「不再提供分卷」）
- README: 「48 个上游」→「43 个」（2 处）；无旧体积/旧规则数残留（grep 复核）
- .ai-evolution/CURRENT_STATE.md 重写为现状态（490 项 / 43 源 / 单文件产物 / 门禁过渡值）；NEXT_TASKS.md 重排（T-008 收紧门禁, T-009 bilibili, T-010 extra_rules 审计）
- 测试 490 OK / ruff OK；index.html JS 语法 node 校验 OK


## iteration-007 — 2026-12-26 — 生成订阅的官方解析器全量验证 + uBO 86 条 error 清零

- 用官方解析器读生成产物: agtree (all.txt) 1,024,426 行 0 err; adblockpluscore (abp.txt) 971,352 行 0 err; uBO 官方 static-filtering-parser.js (master, 170,336 B) 读 ubo.txt 1,017,216 行 → **86 err**
- 86 条分类 (parser 实测): @@…$important 10 / $document=x 1 / $denyallow 无 domain 2 / 非 regex $match-case 3 / #$#@media 41 / :matches-property( 18 / ABP 伪类 (:abp-contains 等) 9 / `! url:` 垃圾 2
- 修: ljgz/dialects.py to_ubo 与 _cosmetic_to_ubo 加 8 个 drop 原因 (ubo-important-exception / ubo-document-value / ubo-denyallow-without-domain / ubo-nonregex-matchcase / ubo-css-media / ubo-matches-property / ubo-abp-pseudo / upstream-junk); #?# 分支 `:-?abp-contains(` 改写兼容 :abp-contains
- 测试 +12 → 502; CI 守卫加 4 条 grep (update.yml 分客户端方言自检); README 490→502 x6
- CI #507 全绿 → 构建 d2ed570 → 复测: ubo.txt 0 err / all 0 err / abp 0 err


## iteration-008 — 2026-12-26 — 全项目检查 (scorecard)

- upstream: 43/43 ok, failed 0, unknown_mods_total 0, integrity_warnings []
- pipeline_gate: AST 不可解析 90/1,618,335 = 0.0056% | gate OK
- rule_lint: all/ubo/abp/adguard 全部 OK; match_probe 161/161; abb_probe OK; adt_probe OK
- 工程: unittest 502 OK, ruff OK
- CI: 更新过滤规则 #507 success, 夜间模糊测试 #16 success, Live Benchmark #11 success, 清理仓库历史 #1 success
- 发布: 8 个 URL 全 200 且 Content-Length == git blob (all 38,903,546 / ubo 37,925,309 / abp 33,614,538 / adguard 7,323,550 / hosts 10,602,296 / domains 7,667,760 / whitelist 456 / stats 18,086); published stats == repo stats
- 头/自洽: ! Rules: 1,024,637 == 规则行数; badges 一致 (102.5万 / 36.7万 / 11:33)
- 发现并修复陈旧数字: README 发布状态(#503→#507, d2ed570, 新字节) ; docs/blocking-limits.md:66 48→43 源; CURRENT_STATE 数字


## iteration-009 — 2026-12-29 — GitHub 报错排查: run #519 失败 → adguard-tracking 上游重构缩水

- 现象: run #519 (2026-12-28 21:46 UTC) 在「AST 解析与上游完整性门禁」失败, annotation: `上游疑似截断: adguard-tracking 规则数 548000 → 185067 (下降 66.2%)`
- 排查: 实际下载 filters.adtidy.org/.../filters/3.txt → 5,981,199 B / 188,777 行 / Version 2.1.19.20 / Checksum 头齐全 / filters.json 里 filter 3 未弃用 → 上游真实重构瘦身, 不是截断
- 修 1: merge_filters.py 新增 truncated_sources() (字节 < 上版 50% → 下载层即时重下 2 次, 10s/20s), run() 接通
- 修 2: config.json adguard-tracking 加 `allow_shrink: true`; upstream_integrity_warnings 结果按 allowed_shrink_sources() 过滤 (允许的收缩不再告警)
- 修 3: fetcher._normalize_source 保留 allow_shrink 字段 (run #522 仍被拦的直接原因: load_sources 归一化时丢字段) + 测试
- 测试 502→505→507→508; ruff OK; CI #523 全绿 → 构建 906e90a
- 结果: total 1,024,637→661,106 (-35.5%); ubo_rules 1,017,345→653,813; abp_rules 971,493→608,021; ubo.txt 25.1MB / abp 20.8MB / all 26.1MB / adguard 7.36MB; ! Rules: 661106; integrity_warnings []
- 文档: README 发布状态→#523/906e90a + 字节/规则; 40MB→26MB; jsDelivr 段改 (all/ubo/abp 仍超20MB, adguard/hosts/domains 回落); CURRENT_STATE 数字


## iteration-010 — 2026-12-29 — 反广告拦截反制完善: ABP scriptlet→snippet 镜像

- 背景: 「订阅反检测反制也要完善」— 之前 abp.txt 丢弃全部 uBO/AdGuard scriptlet (`not-abp-syntax`), ABP 用户只拿到 28 条 snippet
- 依据: ABP 官方 snippet 库 45 个 (help.adblockplus.org「Snippet filters tutorial」2026-12-29 抓取) + uBO scriptlet 别名 (uBlock src/js/resources/*.js builtinScriptlets, master 抓取)
- 实现: ljgz/dialects.py 新增 ABP_SNIPPETS / UBO_SCRIPTLET_ALIASES / UBO_TO_ABP_SNIPPET / _abp_quote / _abp_snippet_from_js / _abp_snippet_from_scriptlet; _cosmetic_to_abp 接入 `##+js(...)` 与 `#%#//scriptlet(...)` 两条转换路径
- 结果: abp #$# snippet 行 6,718 (原 ~2.7k); youtube snippet 65 行 (含 quick-fixes 的 `youtube.com#$#json-prune 'playerResponse.adPlacements ... legacyImportant'`); abp_rules 608,021→612,542; converted 8,231→14,349
- 验证: adblockpluscore 官方解析器 (sim) 0 err; rule_lint sim OK; 测试 +7 → 515; CI #525 全绿 → 构建 6856e01
