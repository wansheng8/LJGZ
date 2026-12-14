from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Set, Tuple

from .parser import (
    _ANCHOR_RE,
    _DNS_HOST_MASK_RE,
    _WILD_PREFIX_RE,
    K_COMMENT,
    K_COSMETIC,
    K_DOMAIN,
    K_EXCEPTION,
    K_HEADER,
    K_INVALID,
    K_NETWORK,
    K_PREPROC,
    Rule,
    _covered,
    _is_dns_pattern,
    _is_domain,
    _split_modifiers,
    _split_mods_raw,
    norm_domain,
    parse_line,
    split_mod_tokens,
)

# ---------------------------------------------------------------------------
# 2. 合并层: Merger / MergeResult
# ---------------------------------------------------------------------------

# AdGuard Home 可兑现的网络修饰符 (语法文档 §8) — 用于筛选可进 DNS 输出的网络规则
_DNS_NET_MODS = {"dnsrewrite", "dnstype", "client", "ctag", "important", "denyallow"}


# ABP / uBO / AdGuard 三家引擎公开文档里的全部官方修饰符 (key 名, 不含 =值)。
# 用于规则质量门控: 上游规则里出现不在此集的 token → 客户端会把整行当无效
# 丢弃 (拦不住), 数量持续监控。引擎专有修饰符 ($all / $cookie / $stealth) 也
# 在集内 —— 它们只是跨引擎不生效, 不是非法 token (不会导致整行被丢弃)。
_OFFICIAL_MODS = {
    # ABP / uBO / AdGuard 通用 (请求类型 + 通用修饰符)
    "script", "image", "stylesheet", "object", "subdocument",
    "xmlhttprequest", "xhr", "websocket", "webrtc",
    "ping", "beacon", "other", "doc", "document", "iframe", "frame",
    "font", "media", "popup", "popunder", "csp", "important", "badfilter",
    "domain", "third-party", "3p", "first-party", "1p", "all",
    "match-case", "rewrite", "redirect", "redirect-rule",
    "generichide", "ghide", "elemhide", "ehide", "stealth",
    "genericblock",
    # ABP 官方扩展选项: sitekey 例外常写作 @@$document,sitekey=... (无 pattern);
    # object-subrequest 是 ABP 旧版资源类型别名, inline-font 为 uBO 类型;
    # addheader 是 ABP 4.32.0 新增的响应/请求头注入修饰符。
    "sitekey", "object-subrequest", "inline-font", "addheader",
    # uBO / AdGuard
    "referrerpolicy", "removeparam", "queryprune", "jsonprune", "hidemethod",
    "strict1p", "strict3p", "method", "header", "removeheader", "permissions",
    # AdGuard 内容修饰符 (DNS 过滤站不兑现, 但属官方语法, 不是无效 token)
    "content", "extension", "jsinject", "urlblock", "specifichide", "shide",
    # AdGuard 专有 (DNS + 高级)
    # `$reason` / `$strict-first-party` / `$strict-third-party` 见 AdGuard KB
    # "Create your own filters" 的 #reason-modifier / #strict-first-party-modifier;
    # 早期漏列, 会把官方写法误判成脏 token。
    "reason", "strict-first-party", "strict-third-party",
    "cookie", "dnsrewrite", "dnstype", "denyallow", "client", "ctag",
    "csspath", "replace", "uritransform", "urltransform", "css", "inline-script",
    "network", "permission", "app", "all-other", "all-redirect",
    "ipaddress", "urlskip", "to", "from",
    "xmlprune", "hls", "mp4",
    # uBO 专有: 例外规则里绕过 CNAME 反解拦截 (Firefox MV2-only);
    # $empty 是 uBO 的 "重定向到空资源" 简写 (xinggsf mv 等中文列表在用)
    "cname", "empty",
}

# 合法修饰符 token 形状: 可选 ~ 取反 + 名称, 或 name=value。
# 含 / * 空格 反斜杠 的"名称"只可能是上游 URL 里的字面 $ 被当成了修饰符分隔符
# (如 ||host/$web/*index.html$doc、@@||host/$rpc/google...$domain=...)。
# 这类规则客户端解析后修饰符非法, 整行会被丢弃 → 我们同样不保留 (纯占体积)。
_MOD_KEY_RE = re.compile(r"^~?[a-z0-9][a-z0-9_-]*$")


# 可被"裸域名块 ||d^"完全覆盖的纯请求类型/上下文修饰符。
# 这些标签只是收窄"拦哪种资源", 而裸 ||d^ 已拦该域所有请求 → 同域窄规则冗余。
# 凡含 =值(domain=/to=)、~否定、redirect/rewrite、$all、$important、denyallow
# 的规则都不在此集内 → 一律保留 (各有独立语义, 误删会漏拦)。
# document / doc 也**不在**此集: AdGuard/ABP 中不带 $document 的裸 ||d^ 不拦
# 地址栏直达的主文档, 删掉 ||d^$document 会漏拦整页 (uBO 的 strict blocking
# 只是近似等价, 不能拿来做跨引擎的"严格子集"论证)。
_SUBSUME_OK_MODS = {
    "script", "image", "stylesheet", "object", "subdocument",
    "xmlhttprequest", "xhr", "websocket", "webrtc",
    "ping", "beacon", "other", "iframe", "font",
    "3p", "third-party", "1p", "first-party",
}
# 网络规则正文形如 ||d^ (纯域锚点, 无路径/通配) 才可参与同域消解
_TYPERULE_RE = re.compile(r"^\|\|([a-z0-9.-]+)\^$", re.I)


def _norm_mod_token(t: str) -> str:
    """修饰符名大小写不敏感, 值保持原样 (replace=/Foo/ 区分大小写)。

    `$domain=` / `$denyallow=` 的值是域名集合, 大小写与顺序都无语义,
    因此排序并小写, 让 badfilter / 去重能正确命中。
    """
    name, sep, value = t.partition("=")
    name = name.lower()
    if sep and name.lstrip("~") in {"domain", "denyallow"}:
        value = "|".join(sorted(p.lower() for p in value.split("|")))
    return name + (sep + value if sep else "")


def _canon_key(pattern: str, mod_tokens) -> str:
    """规则语义键: pattern + 规范化(排序)修饰符。修饰符顺序无关 → 同键去重。"""
    if not mod_tokens:
        return pattern
    return pattern + "$" + ",".join(sorted(_norm_mod_token(t) for t in mod_tokens))


def _net_canon_key(rule: Rule) -> str:
    return _canon_key(rule.pattern, split_mod_tokens(rule.modifiers))


def _excepted(domain: str, exc: Set[str]) -> bool:
    """域名自身或任一上级域在例外集中 → 视为已放行。

    与 `||d^` 的子域语义对称: 拦 d 会连带拦 sub.d, 放行 d 也应连带放行 sub.d。
    """
    parts = domain.split(".")
    for k in range(len(parts)):
        if ".".join(parts[k:]) in exc:
            return True
    return False


@dataclass
class MergeResult:
    """finalize() 的产物。各字段均为可直接写出的行列表。"""
    all_blocks: List[str] = field(default_factory=list)      # 全格式输出: ||d^ 域名拦截
    all_network: List[str] = field(default_factory=list)     # 全格式输出: 网络规则原文
    all_cosmetic: List[str] = field(default_factory=list)    # 全格式输出: 元素隐藏/注入
    all_exceptions: List[str] = field(default_factory=list)  # 全格式输出: @@ 例外
    adguard_blocks: List[str] = field(default_factory=list)  # AGH: 子域折叠+例外剔除后的 ||d^
    adguard_dns: List[str] = field(default_factory=list)     # AGH: 完整订阅(blocks+DNS网络规则+白名单)
    hosts: List[str] = field(default_factory=list)          # 0.0.0.0 d
    domains: List[str] = field(default_factory=list)         # 纯域名
    whitelist: List[str] = field(default_factory=list)       # DNS 白名单 (@@ 原文)
    stats: dict = field(default_factory=dict)
    dropped_bare_exceptions: int = 0       # 被丢弃的裸整域无条件例外数


class Merger:
    """规则汇合器: 精确+语义去重, badfilter, 例外保护, 子域折叠。"""

    def __init__(self, collapse_subdomains: bool = True,
                 subsume_type_rules: bool = True):
        self.collapse = collapse_subdomains
        self.subsume_types = subsume_type_rules
        self._dom_imp: Dict[str, bool] = {}      # 域名 → 是否 $important
        # 域名 → 首见的 `||...` 原文。all.txt 保留原文, 避免把 `||d` 收窄成
        # `||d^` 后丢失 d.evil.com 覆盖; DNS 产物仍用规范化 `||d^`。
        self._dom_raw: Dict[str, str] = {}
        self._net: Dict[str, str] = {}           # 语义键 → 原文
        self._cosmetic: Dict[str, str] = {}
        self._exc: Dict[str, Rule] = {}           # 例外原文 → Rule
        self._badfilter_targets: Set[str] = set()
        # 原始 pattern (区分 ||d 与 ||d^; 语义键会把两者都归一为 ||d^)
        self._badfilter_raw: Set[str] = set()
        # 被 `@@...$badfilter` 取消的例外语义键 (排除例自身不再输出)
        self._badfilter_exc_targets: Set[str] = set()
        self._stats_dropped = 0
        self._dead_mod_dropped = 0   # 修饰符被字面 $ 切坏、客户端必然整行丢弃的规则
        self._local_count = 0
        self._subsumed_count = 0
        self._unknown_mods: Counter = Counter()   # 未知修饰符 token → 出现次数
        # AST 解析门禁: 上游非空行总数 / 不可解析行数 / 逐源不可解析行数。
        # 不可解析率是硬性语法红线, 与 Linter 的"可解析但违规"分开统计。
        self._upstream_lines = 0
        self._upstream_candidates = 0
        self._upstream_invalid = 0
        self._upstream_rules = 0
        self._invalid_by_source: Counter = Counter()
        # $all 镜像覆盖率: 默认全 0, 让 stats 字段始终存在 (质量门控据此判断
        # 指标缺失, 而不是把缺失当成"0 缺口"静默放行)
        self._all_coverage: Dict[str, int] = {
            "pure_all_total": 0,
            "pure_all_covered": 0,
            "pure_all_mirrored": 0,
            "pure_all_uncovered": 0,
        }

    # -- 收集 ------------------------------------------------------------
    def add_rule(self, rule: Rule) -> bool:
        """合入一条规则; 返回是否真正进入候选集合 (供逐源规则数统计)。"""
        if rule.dropped:
            self._stats_dropped += 1
            return False
        # 修饰符名称含 / * 空格 反斜杠 → 上游 URL 里的字面 $ 被误当分隔符,
        # 客户端解析后修饰符非法、整行丢弃, 我们同样不保留
        if rule.modifiers and rule.kind in (K_NETWORK, K_EXCEPTION):
            toks = split_mod_tokens(rule.modifiers.lower())
            if any(not _MOD_KEY_RE.match(m.split("=", 1)[0].strip()) for m in toks):
                self._stats_dropped += 1
                self._dead_mod_dropped += 1
                return False
        # 未知修饰符统计: 只对网络规则 + 例外规则做 (cosmetic / domain 无修饰符)
        if rule.modifiers and rule.kind in (K_NETWORK, K_EXCEPTION):
            for m in split_mod_tokens(rule.modifiers.lower()):
                key = m.split("=", 1)[0].strip()
                if key.startswith("~"):
                    key = key[1:]
                if key and key not in _OFFICIAL_MODS:
                    self._unknown_mods[key] += 1
        if rule.source == "local-additions":
            self._local_count += 1
        if rule.kind == K_DOMAIN:
            for d in rule.domains:
                self._dom_imp[d] = self._dom_imp.get(d, False) or rule.important
                raw = rule.raw.strip()
                if raw.startswith("||") and d not in self._dom_raw:
                    self._dom_raw[d] = raw
        elif rule.kind == K_NETWORK:
            mods = {m.split("=", 1)[0] for m in split_mod_tokens(rule.modifiers.lower())}
            if "badfilter" in mods:
                # badfilter 规则自身不拦截; 其语义键(去除 badfilter 后)即失效目标。
                # 客户端通常要求 badfilter 位于修饰符末尾、大小写与原文一致;
                # 本项目按排序键匹配, 文档已限定该差异。
                keep = [t for t in split_mod_tokens(rule.modifiers) if t.lower() != "badfilter"]
                self._badfilter_targets.add(_canon_key(rule.pattern, keep))
                # 只有"裸 badfilter"(没有其它修饰符)才按原文精确取消;
                # `||d^$script,badfilter` 只取消 ||d^$script, 不能连 ||d^ 一起删。
                if not keep:
                    self._badfilter_raw.add(rule.pattern)
            else:
                self._net.setdefault(_net_canon_key(rule), rule.raw)
        elif rule.kind == K_COSMETIC:
            self._cosmetic.setdefault(rule.raw, rule.raw)
        elif rule.kind == K_EXCEPTION:
            toks = split_mod_tokens(rule.modifiers.lower())
            if "badfilter" in {t.split("=", 1)[0] for t in toks}:
                # 例外同样支持 $badfilter: 记录"去掉 badfilter 后"的语义键,
                # finalize 时据此剔除目标例外; 本行自身不输出。
                keep = [t for t in toks if t.split("=", 1)[0] != "badfilter"]
                self._badfilter_exc_targets.add(
                    _canon_key(rule.pattern.lower(), keep))
                # 本行不产出任何产物, 但本身是可解析规则, 仍计入逐源规则数。
                return True
            self._exc.setdefault(rule.raw, rule)
        return True

    def add_lines(self, lines: Iterable[str], source: str = "") -> dict:
        """逐行容错解析并合入; 返回该源的 {lines, candidates, invalid, rules}。

        `lines` 只计非空行, `candidates` 再排除注释/预指令/表头, `invalid`
        是 parse_line 判定为 K_INVALID 的候选行数 (AST 不可解析)。注释等
        合法但被丢弃的行不进入不可解析率分母, 否则会稀释该指标。
        """
        summary = {"lines": 0, "candidates": 0, "invalid": 0, "rules": 0}
        for ln in lines:
            if not ln.strip():
                # 空行仍交给 add_rule 计数 (dropped 统计的历史语义), 但不进入
                # AST 门禁的分子/分母。
                self.add_rule(parse_line(ln, source))
                continue
            summary["lines"] += 1
            rule = parse_line(ln, source)
            if rule.kind in (K_COMMENT, K_HEADER, K_PREPROC):
                self.add_rule(rule)
                continue
            summary["candidates"] += 1
            if rule.kind == K_INVALID:
                summary["invalid"] += 1
                self._invalid_by_source[source] += 1
                self.add_rule(rule)
            elif self.add_rule(rule):
                # 只有真正入池的规则才计入: 死修饰符 (整行会被客户端丢弃)
                # 不算"可解析规则", 否则逐源完整性基线会系统性偏高。
                summary["rules"] += 1
        self._upstream_lines += summary["lines"]
        self._upstream_candidates += summary["candidates"]
        self._upstream_invalid += summary["invalid"]
        self._upstream_rules += summary["rules"]
        return summary

    @staticmethod
    def _has_numeric_label(d: str) -> bool:
        """域名是否含"全数字 label 段"。IP 段 (9.9.9.9 / 10.0.0.1) 在 AdBlock
        语义里有歧义, 且数字段域名罕见 — 一律不折叠 (保守保护)。"""
        return any(re.fullmatch(r"\d+", seg) for seg in d.split(".") if seg)

    def _fold_redundant(self, items):
        """子域折叠。

        items: [(domain, important, canon)] (finalize 的 survive 列表)。
        返回 kept — 未被折叠的条目 (IP 数字 label 保护, 不折叠; 折叠关闭时
        全保留)。

        折叠判据必须保住 `$important`: 子域被父域覆盖时, 只有父域链上存在
        同等强度的拦截 (父域也带 $important) 才能丢; 否则丢掉子域的
        `$important` 会让上游 `@@` 例外重新盖住它 ——
        test_safe_tracking_domains 的前提就是"只有 $important 能压过例外"。
        子域的 $important 仍不向父域提升 (提升会连带压过兄弟子域的例外),
        只保留子域自身那条。
        """
        if not self.collapse:
            return list(items)
        blocked_any = {d for d, _, _ in items}
        blocked_imp = {d for d, imp, _ in items if imp}
        kept = []
        for d, imp, canon in items:
            if self._has_numeric_label(d):
                kept.append((d, imp, canon))
                continue
            parts = d.split(".")
            folded = False
            for k in range(1, len(parts)):
                anc = ".".join(parts[k:])
                # 子域非 important: 父域任意拦截都已覆盖; 子域 important:
                # 必须父域拦截也带 $important 才算覆盖。
                if anc in blocked_imp or (not imp and anc in blocked_any):
                    folded = True
                    break
            if not folded:
                kept.append((d, imp, canon))
        return kept

    def _subsume_type_rules(self, candidates: List[str],
                            browser_items: List[Tuple[str, bool, str]]) -> List[str]:
        """同域纯 type 网络规则消解。

        candidates: all_network 候选 (已去 badfilter)。
        browser_items: 截断后的浏览器域名块 (domain, important, canon)。

        若某域 d 已进 all_blocks (即 ||d^ 全请求类型拦截), 则同域"纯 type"
        窄规则 (||d^$script 等) 是严格子集 → 删除 (拦截结果不变, 省体积)。
        红线: 含 =值 / ~ / redirect / rewrite / $all / $important / denyallow
        的窄规则一律保留; 数字 label (IP 段) 跳过; 被截断掉的域的窄规则也
        保留 (裸规则不在 all.txt, 删了会漏拦)。
        """
        if not self.subsume_types:
            return candidates
        covered = {d for d, _, _ in browser_items}
        keep = []
        removed = 0
        for raw in candidates:
            pattern, mods = _split_modifiers(raw)
            m = _TYPERULE_RE.match(pattern)
            can_drop = False
            if m:
                d = m.group(1).lower().rstrip(".")
                if d in covered and not self._has_numeric_label(d):
                    tok = [t.lower() for t in split_mod_tokens(mods)]
                    # 必须全部是纯 type/上下文标签, 且非空
                    if tok and all(t in _SUBSUME_OK_MODS for t in tok):
                        can_drop = True
            if can_drop:
                removed += 1
            else:
                keep.append(raw)
        self._subsumed_count = removed
        return keep

    # -- 收敛 ------------------------------------------------------------
    def _all_mirrors(self, items, net_candidates, bad):
        """`$all` 兼容镜像: AdGuard / uBO 1.20+ 支持的修饰符 → 跨引擎等价规则。

        `$all` 由 AdGuard 与 uBO 1.20+ 支持; ABP 不认该 token, 会把整行判为
        无效并丢弃。镜像就是
        "去掉 $all 的同一规则": 无类型修饰符即全请求类型, 与 $all 强度相同,
        但**不用 $important** —— 不提高优先级, 站点自己的 `@@` 仍可放行。

        纯域形态 `||d^$all` 只在该域尚无其它全类型拦截时才补 (否则上千条
        冗余); 路径/正则/带 `domain=` 等复合形态按原式去 $all 补一条。

        同时记录镜像覆盖率指标到 `self._all_coverage`:
          pure_all_total       —— 全部上游纯 $all 域 (不含 badfilter)
          pure_all_covered     —— 其中被父域裸规则覆盖, 无需镜像
          pure_all_mirrored    —— 其中补了镜像
          pure_all_uncovered   —— 真缺口: 既无父域覆盖又没补镜像 (IP 段等)
        监控这个指标可发现上游新 $all 域 / 父域规则被删导致的覆盖率下降。

        返回 (域名镜像, 网络镜像)。
        """
        blocked = {d for d, _, _ in items}
        index = {d: i for i, (d, _, _) in enumerate(items)}
        dom_mirrors = []
        mirrored = {}                    # 域名 → dom_mirrors 下标 (用于 important 升级)
        net_mirrors = []
        seen_net = set()
        pure_all_total = 0
        pure_all_covered = 0
        pure_all_mirrored = 0
        for raw in net_candidates:
            pattern, mods = _split_modifiers(raw)
            toks = _split_mods_raw(mods)
            keys = {t.split("=", 1)[0].strip().lower() for t in toks}
            if "all" not in keys or "badfilter" in keys:
                continue
            rest = [t for t in toks
                    if t.split("=", 1)[0].strip().lower() != "all"]
            body = ",".join(rest).strip()
            # 纯域形态两种: `||d^$all` 与 `*.d^$all`; 后者在别的产物里
            # 同样归并为 d, `$all` 不能让它从 DNS 产物里消失。
            m = _ANCHOR_RE.match(pattern) or _WILD_PREFIX_RE.match(pattern)
            if m and body.lower() == "important":
                # `||d^$all,important` 是整域重要拦截, 与纯 `$all` 一样
                # 必须进入 DNS 产物; 已有普通条目则升级为 $important。
                d = norm_domain(m.group(1))
                if d in index:
                    dd, old_imp, _ = items[index[d]]
                    if not old_imp:
                        items[index[d]] = (dd, True,
                                           "||{}^$important".format(dd))
                elif d in mirrored:
                    # 同域先出现过纯 `$all` 镜像 → 升级为 important,
                    # 否则排序靠前的纯 $all 会吞掉后面的 important 语义。
                    mi = mirrored[d]
                    dd, old_imp, _ = dom_mirrors[mi]
                    if not old_imp:
                        dom_mirrors[mi] = (dd, True,
                                           "||{}^$important".format(dd))
                elif _is_domain(d) and not self._has_numeric_label(d) \
                        and not _covered(d, blocked):
                    mirror = "||{}^$important".format(d)
                    if _canon_key(mirror, []) not in bad:
                        mirrored[d] = len(dom_mirrors)
                        dom_mirrors.append((d, True, mirror))
                        blocked.add(d)
                continue
            if m and not body:
                d = norm_domain(m.group(1))
                pure_all_total += 1
                if _covered(d, blocked):
                    pure_all_covered += 1
                elif _is_domain(d) and not self._has_numeric_label(d):
                    # DNS 产物统一用 ||d^; 原文 ||d$all 仍保留在 all_network,
                    # 浏览器层不会丢失 `$all` 规则本身的语义。
                    mirror = "||{}^".format(d)
                    if _canon_key(mirror, []) not in bad:
                        mirrored[d] = len(dom_mirrors)
                        dom_mirrors.append((d, False, mirror))
                        blocked.add(d)          # 去重: 后续同域 $all 视为已覆盖
                        pure_all_mirrored += 1
                continue
            mirror = pattern + ("$" + body if body else "")
            mirror_key = _canon_key(pattern, split_mod_tokens(body))
            if mirror != raw and mirror_key not in bad and mirror not in seen_net:
                seen_net.add(mirror)
                net_mirrors.append(mirror)
        self._all_coverage = {
            "pure_all_total": pure_all_total,
            "pure_all_covered": pure_all_covered,
            "pure_all_mirrored": pure_all_mirrored,
            "pure_all_uncovered": pure_all_total - pure_all_covered - pure_all_mirrored,
        }
        return dom_mirrors, net_mirrors

    def finalize(self) -> MergeResult:
        res = MergeResult()
        bad = self._badfilter_targets

        # 网络规则候选: 去除被 badfilter 击中的 (同域 type 消解在 all_blocks
        # 截断后统一做, 需要 browser_items 的覆盖集合, 见下)。
        net_candidates = sorted(raw for key, raw in self._net.items() if key not in bad)

        # 例外裁决拆成互不引用的两层:
        #   ① 浏览器层 (all.txt): 只清理"裸整域例外", 其余 @@ 原样输出, 交给
        #      客户端自己仲裁; 拦截规则不因例外剔除 —— $document 在 uBO /
        #      AdGuard 里本就是整站放行, 客户端算得比我们猜更准。
        #   ② DNS 层 (adguard / hosts / domains / whitelist): DNS 端没有内容
        #      类型概念。整域例外 (`@@||d^$important`) 把该域从 DNS 拦截产物
        #      剔除并写整域白名单; 精确例外 (`@@|d^|`) 只写精确白名单, 不剔
        #      拦截 (域名条目含子域语义, 剔除会连带放行子域)。$document /
        #      $doc 只作用于浏览器层, 不升级为整域 DNS 放行。
        # 裸整域例外 (无修饰符的 @@||d^) 两层都不认: 它会全盘架空对应域的
        # 拦截, 且常来自上游"放行合法点击链接"的误判 (实测 314 条中 25 个域
        # 的全部拦截被打穿, 是"订阅了却拦不住"的根因)。
        bare_whole_domain = 0
        global_exceptions = 0
        # 先执行例外层的 badfilter 抵消: 被 `@@...$badfilter` 明确取消的例外
        # 不得出现在任何产物里 (否则不支持该修饰符的客户端会继续放行)。
        cancelled_exceptions = 0
        # 例外裁决在副本上进行: finalize() 不改写 Merger 状态, 可重复调用
        # (第二次调用仍能得到相同的产物与统计)。
        exc = dict(self._exc)
        if self._badfilter_exc_targets:
            for raw, r in list(exc.items()):
                key = _canon_key(r.pattern.lower(),
                                 split_mod_tokens(r.modifiers.lower()))
                if key in self._badfilter_exc_targets:
                    del exc[raw]
                    cancelled_exceptions += 1
        for r in list(exc.values()):
            # 只清理"双竖线整域"裸例外; 单竖线 |d^| 只放行一个精确主机,
            # 不会架空整域 (含子域), 不应按整域例外删除。
            if (r.source != "local-additions"
                    and r.dns_relevant and not r.exact and not r.important
                    and not r.modifiers.strip()
                    and r.raw.startswith("@@||")):
                del exc[r.raw]
                bare_whole_domain += 1
        # 全局例外 `@@*$important` / `@@*$document` / `@@||*^$~third-party`
        # 都会一次放行所有站点, 不允许上游用一行规则把所有人的拦截清零。
        # 本地 extra_rules 例外, 这是使用者自己的显式覆盖。
        for r in list(exc.values()):
            pat = r.pattern.strip()
            # `||*` / `||*^` 与 `*` 等价, 同样匹配任意主机; 只认 `*` 会漏掉
            # 这种写法, 让一行 `@@||*^$document` 把整个订阅放行。
            is_global = (pat in ("", "*")
                         or bool(re.fullmatch(r"\|{0,2}\*(?:\^)?\|?", pat)))
            # 只有带正的白名单值 (domain=/client=/ctag=/sitekey=) 才算收窄;
            # 纯否定集合 (`domain=~keep.com`) 是"除该域外全部站点", 仍是
            # 全局放行; `$important` / `$document` / `$~third-party` 也不收窄。
            scoped = False
            for tok in split_mod_tokens(r.modifiers.lower()):
                name, sep, val = tok.partition("=")
                name = name.lstrip("~")
                if not sep or name not in {"domain", "client", "ctag", "sitekey"}:
                    continue
                if any(p and not p.startswith("~")
                       for p in re.split(r"[|;]", val)):
                    scoped = True
                    break
            if (r.source != "local-additions" and is_global and not scoped):
                del exc[r.raw]
                global_exceptions += 1

        # ① 浏览器层: 例外原样输出 (含 $document 等, 由客户端仲裁)
        res.all_exceptions = sorted(exc)
        res.dropped_bare_exceptions = bare_whole_domain

        # ② DNS 层: 独立计算可兑现例外 + 白名单
        # 双竖线 `@@||d^` 是整域语义 (含子域); 单竖线 `@@|d^|` 是精确主机
        # 语义 (AdGuard Home 的 `|` 锚定主机名首/尾), 两者不能互相改写。
        # $document / $doc 属浏览器层, 不进白名单, 也不从 DNS 拦截产物剔除。
        dns_broad: Set[str] = {r.domain for r in exc.values()
                               if r.dns_relevant and not r.exact}
        dns_exact_imp: Dict[str, bool] = {}
        for r in exc.values():
            if r.dns_relevant and r.exact:
                dns_exact_imp[r.domain] = (
                    dns_exact_imp.get(r.domain, False) or r.important)
        dns_exact = set(dns_exact_imp) - dns_broad

        # 域名条目: (domain, important, canonical)
        items = []
        for d in sorted(self._dom_imp):
            imp = self._dom_imp[d]
            canon = "||{}^".format(d) + ("$important" if imp else "")
            raw = self._dom_raw.get(d)
            # badfilter 按原文匹配: ||d 与 ||d^ 是两条不同规则。
            if raw and raw in self._badfilter_raw:
                continue
            if canon in bad:
                if not raw:
                    continue
                rp, rm = _split_modifiers(raw)
                raw_key = _canon_key(rp, split_mod_tokens(rm))
                if raw_key.lower() == canon.lower():
                    continue
            items.append((d, imp, canon))

        # `$all` 兼容镜像 (见 _all_mirrors): 域镜像在折叠 / DNS 例外 / hosts
        # 裁决之前并入, 与普通拦截走同一条流水线; 网络镜像在消解之后追加
        # (它们带独立 pattern, 不在域名集合里)。
        dom_mirrors, net_mirrors = self._all_mirrors(items, net_candidates, bad)
        items.extend(dom_mirrors)
        items.sort()

        # DNS 输出裁决 (只看 DNS 层, 浏览器层不引用): 命中整域 $important
        # 例外的域从 hosts / domains / adguard 剔除。结果只影响 DNS 产物。
        # 裁决沿祖先链继承: `||d^` 的拦截本身含子域语义, 例外必须对称地覆盖
        # 子域 —— 否则 hosts / domains 这种没有 @@ 机制的格式里, "放行 d" 会被
        # 上游仍在拦的 sub.d 打败, 白名单形同虚设 (声明放行却仍在拦)。
        # 精确例外 (`@@|d^|`) 例外: 它只放行 d 这一个主机, 不能把整条 `||d^`
        # 从 DNS 产物删掉 —— domains / adguard 的域名条目含子域语义, 删掉会
        # 连带放行 sub.d (fail-open)。保留拦截并写精确白名单, 让 AGH 精确放行。
        survive = []
        for d, imp, canon in items:
            if _excepted(d, dns_broad):
                continue
            survive.append((d, imp, canon))

        # 白名单只列真正生效的例外: 普通精确例外若被 $important 拦截
        # (自身或祖先) 压过, 仍写进白名单会与 adguard.txt 里的拦截自相矛盾。
        surviving_imp = {d for d, imp, _ in survive if imp}

        def _imp_covered(domain: str) -> bool:
            parts = domain.split(".")
            return any(".".join(parts[k:]) in surviving_imp
                       for k in range(len(parts)))

        res.whitelist = sorted(
            ["@@||{}^$important".format(d) for d in dns_broad]
            + ["@@|{}^|{}".format(d, "$important" if imp else "")
               for d, imp in dns_exact_imp.items()
               if d in dns_exact and (imp or not _imp_covered(d))]
        )

        # 子域折叠 (不向父域提升 $important): 两套裁决各自折叠, 互不影响。
        #   · 浏览器 items: 不剔例外 → all_blocks 保留全部拦截, 由客户端用
        #     同文件里的 @@ 原文仲裁 ($document 在 AdGuard/ABP 是整站例外,
        #     uBO 不支持用它关闭过滤)。
        #   · DNS survive: 已剔例外 → adguard_blocks 与 hosts/domains 对齐。
        browser_items = self._fold_redundant(items)
        surviving_domains = {d for d, _, _ in browser_items}
        # all.txt 保留 `||...` 原文 (尤其是 `||d`, 归一成 `||d^` 会丢失
        # d.evil.com 覆盖); 没有原文的条目 ($all 镜像) 用规范化形式。
        # 原文与 $important 状态不一致时 (同域另一条规则升级了优先级) 用
        # 规范化形式, 避免丢掉 $important。
        res.all_blocks = []
        for d, imp, canon in browser_items:
            raw = self._dom_raw.get(d)
            if raw is not None and (("$important" in raw) == imp):
                res.all_blocks.append(raw)
            else:
                res.all_blocks.append(canon)
        dns_kept = self._fold_redundant(survive)

        # 同域 type 消解 (高效拦截 + 省体积): 若域名 d 已被"全请求类型"拦截
        # (browser_items 里有 ||d^ / ||d^$important), 则同域纯类型窄规则
        # ||d^$script / ||d^$image 等是严格子集 — 裸规则已拦 d 的所有请求,
        # 删窄规则不改变任何拦截结果, 只省体积。保守红线:
        #   · 仅当所有修饰符都是纯"请求类型/上下文"标签才删 (SUBSUME_OK)
        #   · 含 =值(domain=/to=) / ~否定 / redirect / rewrite / $all /
        #     $important / denyallow 的一律保留 (有独立语义, 误删会漏拦)
        #   · 数字 label (IP 段) 跳过
        #   · 覆盖集用截断后的 browser_items: 被截断的域 (裸规则已不在 all.txt)
        #     的窄规则不会误删, 拦截能力 0 损失。
        res.all_network = self._subsume_type_rules(net_candidates,
                                                   browser_items)

        # `$all` 网络镜像 (路径/正则/带 domain= 的复合形态): 只在没有同式
        # 规则时追加, 避免重复。
        net_added = 0
        if net_mirrors:
            existing = set(res.all_network)
            add = sorted(set(net_mirrors) - existing)
            net_added = len(add)
            if add:
                res.all_network = sorted(res.all_network + add)

        # hosts / domains: 精确匹配语义, 保留子域 (不折叠), 排序
        res.domains = [d for d, _, _ in survive]
        res.hosts = ["0.0.0.0 " + d for d, _, _ in survive]

        # adguard_blocks: DNS 层折叠结果 (已剔例外, 与 hosts/domains 对齐)
        res.adguard_blocks = [c for _, _, c in dns_kept]

        # AGH 完整订阅: blocks + DNS 可兑现网络规则 + DNS 白名单
        dns_net = self._dns_capable_network(bad)
        res.adguard_dns = res.adguard_blocks + dns_net + res.whitelist

        res.all_cosmetic = sorted(self._cosmetic)
        res.stats = {
            "local_additions": self._local_count,
            # 与 all.txt 的域名规则行数一致 (折叠后): 四类计数之和 == 产物
            # 头部 `! Rules`。hosts/domains 按精确匹配语义另留子域, 故更长。
            "domains_unique": len(res.all_blocks),
            # 去重主机名数 = domains.txt / hosts.txt 的实际行数。徽章与订阅中心
            # 取这个 (用户能对着文件数出来), domains_unique 是折叠后的规则条数,
            # 两者相差的就是被父域覆盖掉的子域 (约 6 万)。
            "domains_lines": len(res.domains),
            "network_unique": len(res.all_network),
            "cosmetic_unique": len(res.all_cosmetic),
            "exceptions_unique": len(res.all_exceptions),
            "whitelist_unique": len(res.whitelist),
            "badfilter_targets": len(bad),
            "badfilter_exceptions": cancelled_exceptions,
            "dropped": self._stats_dropped,
            "dropped_dead_mods": self._dead_mod_dropped,
            "dropped_bare_exceptions": bare_whole_domain,
            "dropped_global_exceptions": global_exceptions,
            "subsumed_type_rules": self._subsumed_count,
            # 只统计真正进入 all_blocks 的域镜像; 被父域折叠掉的不算。
            "all_compat_mirrors": sum(
                1 for d, _, _ in dom_mirrors if d in surviving_domains
            ) + net_added,
            # AST 解析门禁: 不可解析行占比 (硬语法红线, 与 Linter 警告分开)
            "upstream_lines": self._upstream_lines,
            "upstream_candidates": self._upstream_candidates,
            "upstream_rules": self._upstream_rules,
            "upstream_invalid": self._upstream_invalid,
            "upstream_invalid_rate": (
                round(self._upstream_invalid / self._upstream_candidates, 6)
                if self._upstream_candidates else 0.0),
            "invalid_by_source": dict(self._invalid_by_source.most_common(10)),
            # 扩展建议 2: 规则质量门控 —— 未知修饰符 (客户端会丢弃整行)
            "unknown_mods_total": sum(self._unknown_mods.values()),
            "unknown_mods_top": dict(self._unknown_mods.most_common(10)),
            # 扩展建议 3: $all 镜像覆盖率 —— 上游 $all 域被父域/镜像覆盖的比例
            "all_coverage": self._all_coverage,
        }
        return res

    def _dns_capable_network(self, bad: Set[str]) -> List[str]:
        """修饰符属于 AGH 支持集、pattern 是主机名掩码或 /regex/ 的网络规则。

        无修饰符时只收主机名掩码 (`||*.d^` 等): 这类规则不会被归并为
        K_DOMAIN, 若这里再丢掉, AGH 订阅就会漏拦; 裸正则/子串规则不一定是
        主机名形状, 仍交给浏览器层, 不塞进 DNS 订阅。
        """
        out, seen = [], set()
        for key, raw in self._net.items():
            if key in bad or key in seen:
                continue
            pattern, mods = _split_modifiers(raw)
            keys = {m.split("=", 1)[0] for m in split_mod_tokens(mods.lower())}
            if keys:
                if not keys <= _DNS_NET_MODS:
                    continue
            elif not self._is_safe_host_mask(pattern):
                continue
            if not _is_dns_pattern(pattern):
                continue
            seen.add(key)
            out.append(raw)
        return sorted(out)

    @staticmethod
    def _is_safe_host_mask(pattern: str) -> bool:
        """无修饰符时只收"含真实 label"的主机名掩码。

        防止上游一行 `||*^` / `||*.*^` 被当成 AGH 全局拦截写进 DNS 订阅;
        `||*.d^` 这类带实际 label 的掩码原样保留, 与浏览器层语义一致。
        """
        if not _DNS_HOST_MASK_RE.match(pattern):
            return False
        return bool(re.search(r"[a-z0-9]", pattern[2:].rstrip("^|")))


