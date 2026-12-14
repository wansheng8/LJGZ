# 稳定性处理流程与任务清单

> 目标：这套流程部署在 GitHub Actions 上长期无人值守运行，**增加上游链接、更换源、上游抖动都不应导致"整轮不发布"或"静默降级"**。
> 原则：护栏在前、能力在后；产物 URL 不变；任何改动都可回滚。

---

## 一、两条流程

### A. 稳态（无变更，全自动，人只看两处）

```
每日 00:00 / 12:00 UTC → update job（14 步）→ 推 output/ → deploy-pages → 三路分发
每日 06:00 / 18:00 UTC → cleanup-actions（保留最新 3 条 run）
每月 1 日 03:00 UTC    → gc-history（清 output/ 历史，订阅 URL 不变）
```

| 频率 | 看什么 | 触发动作的门槛 |
|---|---|---|
| 每次 run | Actions 页面的「源体检」表（`tools/source_summary.py` 生成） | 出现 `❌ failed` 或有 `🕒 stale` |
| 每周 | `stats.json` 的 `sources[]` / `sources_stale` | 同一源连续 3 轮 stale → 换源 |
| 每月 | `gc-history` 那次 run 是否 success + `git count-objects -vH` | 失败 → 手动 `workflow_dispatch`；pack > 600 MiB → 查是否有新源带进大文件 |

**门禁失败时的处理顺序**：先看源体检表定位是哪个源 → 再看 `stats.json` 的 `integrity_warnings` → 只有确认是上游规则本身变了才动配置，不要放宽门禁。

### B. 变更（加源 / 换源 / 改规则，固定 6 步）

```jsonc
// 1 配置：config.json 的 sources 里加一项，只有 name + url 是必填
{
  "name": "my-new-source",
  "url": "https://example.com/filters.txt",
  "enabled": true,
  "critical": false,        // true = 核心源，失败且无缓存则阻断发布
  "timeout": 30,            // 秒，默认 30
  "retries": 3,             // 次，默认 3
  "max_bytes": 32000000     // 默认 32MB（实测最大源 17.8MB）
}
```

```
2 干跑   python merge_filters.py --config config.json --outdir "$TEMP/ljgz-dry"
         只写临时目录，不碰仓库 output/
3 体检   python tools/source_summary.py "$TEMP/ljgz-dry/stats.json"
         看这条源的 http_code / bytes / elapsed_ms / attempts
4 看增量 规则总数相对上一版的变化（>20% 或 <90% 都要人工确认）
5 观察   连续 3 轮 run 成功、无 stale、体积稳定
6 晋升   若稳定性足够，把 critical 置为 true
```

**红线**：可解析率 < 95%、或总量偏离上一版 > 20% → 不晋升。

⚠️ 加源**不要**同时把 `critical` 设为 true。先让它在普通源里跑几轮，确认稳定后再晋升 —— 否则一个不稳定的新源会立刻变成整轮阻断源。

---

## 二、任务清单

| # | 任务 | 落点 | 验收 | 状态 |
|---|---|---|---|---|
| **T0.1** | 源级契约 `critical/timeout/retries/max_bytes` | `ljgz/fetcher.py` `_normalize_source()` | 只写 `name`+`url` 的源拿到完整默认；配置写错报 `ValueError` | ✅ |
| **T0.2** | `stats.json` 逐源明细 `sources[]` | `ljgz/fetcher.py` `fetch_source()` + `merge_filters.py` `run()` | `len(sources) == 源数`，含 http_code/bytes/elapsed_ms/attempts/stale | ✅ |
| **T0.3** | CI 源体检表 | `tools/source_summary.py` + `update.yml` step | Actions 页面出现「源体检」，失败/走缓存的源置顶 | ✅ |
| **T1.1** | 失败源缓存兜底 | `ljgz/sourcecache.py` + `run()` + `actions/cache` | 第一轮成功、第二轮该源挂掉 → 仍出包，标 `status=stale` | ✅ |
| **T1.2** | 门禁分级 + 退出码软化 | `ljgz/gate.py` + `merge_filters.main()` | 普通源失败 ≤3 → exit 0；critical 源失败 → exit 1 | ✅ |
| **T1.3** | `max_bytes` 与 HTML 错误页拒绝 | `ljgz/fetcher.py` `_http_get()` / `_looks_like_html()` | 超限与 200+HTML 都判 failed，不污染产物 | ✅ |
| **T2.1** | 体积改相对下限 | `ljgz/gate.py` `volume_gate_verdict()` + `update.yml` | 规则数 < 上一版 90% → 阻断 | ✅ |
| **T4.1** | 回归样本 20 → 161 条 | `tests/data/regressions.tsv` + `tools/match_probe.py` | 161 条全 PASS，含 URL 模式与页面层 | ✅ |
| **T5.1** | `rule_lint` 4 次 → 3 次 | `update.yml` | 实测省 25.6s（64.4s → 38.8s） | ✅ |
| **T3.1** | 清理历史 `output/` 并把清理自动化 | `git filter-repo` + `.github/workflows/gc-history.yml` | 实测 481→98 提交、836.57→**327.20 MiB**（下限 = 一份产物 ≈ 423 MB raw 的打包体积）；订阅 URL 不变；每月 1 日 03:00 UTC 自动清理 | ✅ |
| **T3.2** | 改发 orphan `gh-pages` | — | **放弃**：`raw.githubusercontent.com/…/main/output/*.txt` 与 `@main` 是硬约束（README 30+ 处、docs/index.html、jsDelivr），改分支 = 每个订阅者都要改地址；每月清历史已达同一目标（体积封顶） | ⛔ 改走 T3.1 定期清理 |
| **T6.1** | 页面层补强（回收 ABP 扩展 CSS） | `ljgz/dialects.py` `_cosmetic_to_ubo()` + `_ubo_procedural_bad()` | 原丢 2,444 条的 `#?#` 里 `:-abp-contains`/`:contains` 改写 `:has-text(` 后生效（uBO 官方解析器 `normalizedOperators` static-filtering-parser.js:3330-3336；实测 `##…:has-text(…)` flags=0、`##…:-abp-contains(…)` flags=4）；参数带引号/`:is()` 嵌 `:has()` 的 21 条仍丢。**回收 2,423 条**，`ubo.txt` 1,952,044 → 1,954,243；三产物 lint OK、161 样本 PASS | ✅ |
| **T6.2** | scriptlet 回收 + AdGuard `$$` → uBO `##^` 映射 | `ljgz/parser.py` `parse_line()`；`ljgz/dialects.py` `_split_adg_html()` / `_adg_html_to_ubo()`；`tools/ubo_parse_probe.mjs` | scriptlet 按 uBO 口径只要求整行以 `)` 收尾（static-filtering-parser.js:2393 / :2401，参数内括号不参与配对）→ **276 条回收**（`##+js` 净增 271，`unbalanced-scriptlet-args` 归零）；`$$sel[tag-content="X"]`/`$$sel:contains(X)` → `##^sel:has-text(X)`，`$@$`/wildcard/min-length/max-length 丢弃；探针补 `canFilterResponseBody: true`（:2415 记 AST_ERROR_CAPABILITY）修正 115 条 `##^` 误报，上游残留 526 → **386**（0.020%）；t6 实跑 45/0 源、三产物 lint OK、161/161 PASS、463 测试 | ✅ |

### T1.2 的分级规则（"加源不炸"的核心）

| 情形 | 结果 |
|---|---|
| `critical: true` 的源失败，且无缓存兜底 | **阻断** |
| `critical: true` 的源失败，但走了缓存（stale） | 放行 + 警告 |
| 普通源失败，全部有 stale 兜底 | 放行 + 警告 |
| 普通源失败、无兜底，失败数 ≤ 3 | 放行 + 警告 |
| 普通源失败、无兜底，失败数 > 3 | 阻断（视为整体网络/上游故障） |

当前 `critical` 集合（7 / 45）：`easylist`、`easylistchina`、`anti-ad-china`、`ubo-filters`、`adguard-base`、`adguard-chinese`、`adguard-dns-filter`。

---

## 三、里程碑

| 里程碑 | 含任务 | 达成标志 | 状态 |
|---|---|---|---|
| **M1 可度量** | T0.1–T0.3 | 每次 run 能看到逐源体检表 | ✅ |
| **M2 加源不炸** | T1.1–T1.3, T2.1 | 坏源 run 仍 success；critical 源坏必 fail | ✅ |
| **M3 体积可控** | T3.1（T3.2 放弃） | `.git` 基线 ≈327 MiB（一份产物，不可再降）、每月自动回落，离 1 GB 软限 ≥ 600 MiB 余量 | ✅ |
| **M4 敢改规则** | T4.1 | 161 条双向样本全 PASS | ✅ |
| **M5 更快更强** | T5.1, T6.1 | CI 省 25.6s；页面层有护栏支撑 | ✅ |

---

## 四、验收口径（怎么自证稳了）

1. **加一个必然 404 的源** → run 仍 success，产物正常，`stats.json` 里该源 `status: "failed"`、`stale: false`，源体检表置顶显示。
2. **把最后一个 critical 源改成不可达** → run **必须 fail**（`ljgz.gate` 报"核心源下载失败"）。
3. **模拟上游缩水** → 把 stats 的规则数改小 15% → `ljgz.gate --prev` 必须阻断。
4. **连续 3 次发布后** `git count-objects -vH` 的 pack 增量 ≈ 0（需 T3 完成）。
5. **458 项测试全绿** + `ruff check .` 通过 + 6 道门禁一个都不放松。

本地复跑：

```bash
python -m unittest discover -s tests
ruff check .
python tools/match_probe.py output/all.txt tests/data/regressions.tsv
python -m ljgz.gate output/stats.json --prev /path/to/prev-stats.json
python tools/source_summary.py output/stats.json
```

---

## 五、回滚

| 改动 | 回滚方式 |
|---|---|
| 新增/修改源 | 删掉或改回 `config.json` 那一项，无需改代码 |
| 缓存兜底干扰排查 | `LJGZ_SOURCE_CACHE= /dev/null` 或删 cache key |
| 门禁口径 | `git revert` 对应 commit；门禁阈值都在 `ljgz/gate.py` 顶部的常量里 |
| 产物变差 | `git revert` 产物提交，Pages 下一轮自动跟回 |
