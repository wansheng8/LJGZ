from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Set, Tuple

# ---------------------------------------------------------------------------
# 规则类别常量
# ---------------------------------------------------------------------------
K_COMMENT = "comment"      # 注释/头部元数据/空行 — 丢弃
K_PREPROC = "preproc"     # !#include / !#if 等 uBO 预解析指令 — 不进入合并输出
K_HEADER = "header"        # [Adblock Plus 2.0] 列表头 — 丢弃
K_COSMETIC = "cosmetic"   # ## 元素隐藏 / #$# CSS / #%# JS / ##+js / $$ HTML — 原样保留
K_DOMAIN = "domain"       # 可归并为 DNS 域名语义的规则 (||d^ / 裸域名 / hosts / *.d)
K_NETWORK = "network"     # 网络规则 (带内容类型/行为修饰符或正则/子串模式) — 原样保留
K_EXCEPTION = "exception"  # @@ 例外规则 — 原样保留, 且 dns_relevant 者进 DNS 白名单
K_INVALID = "invalid"     # 无法解析的行 — 丢弃

# ---------------------------------------------------------------------------
# 词法辅助
# ---------------------------------------------------------------------------

# 元素隐藏/注入类分隔符, 按"最长优先"排列; 匹配时取出现位置最早者。
COSMETIC_SEPS = (
    "#@$?#",   # AdGuard 扩展CSS样式注入例外
    "#@?#",    # AdGuard 扩展选择器例外
    "#@%#",    # AdGuard scriptlet/JS 注入例外
    "#@$#",    # AdGuard CSS 注入例外
    "#$?#",    # AdGuard 扩展CSS样式注入
    "#@#",     # 元素隐藏例外 (uBO: 例外 scriptlet 前缀)
    "#$#",     # AdGuard CSS 注入 / ABP 片段过滤器
    "#?#",     # 扩展选择器 (ABP/AdGuard)
    "#%#",     # AdGuard 内联 JS 注入
    "##",      # 元素隐藏 (uBO: 含 ##^ HTML过滤 / ##+js scriptlet)
)

# 例外规则中 DNS 侧可兑现的修饰符: 空(裸例外, 会被丢弃) / important
# $document / $doc 是浏览器内容类型 —— 只放行"页面文档", 不能升级为整域
# DNS 放行, 否则会把同域接口/图片/脚本一并放开。
_DNS_OK_EXC_MODS = {"important"}

# 拦截规则可归并为纯域名规则的修饰符子集 (语法文档 §8: AGH 仅支持少数修饰符)
_DNS_SAFE_BLOCK_MODS = {"important"}

# hosts 式行的本机/保留名 — 全部出现则该行无有效域名, 丢弃
_HOSTS_LOCAL_NAMES = {
    "localhost", "localhost.localdomain", "local", "broadcasthost",
    "ip6-localhost", "ip6-loopback", "ip6-allnodes", "ip6-allrouters",
    "ip6-allhosts", "ip6-allinterfaces", "ip6-localnet", "ip6-mcastprefix",
    "0.0.0.0", "255.255.255.255",
}

# 单个主机名标签: 字母数字开头/结尾, 中间可连字符, ≤63
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST_RE = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*$")
# 严格域名: ≥2 个标签, TLD 以字母开头且 ≥2 字符 (排除裸 IP)
_TLD = r"[a-z][a-z0-9-]{0,61}[a-z0-9]"
# 严格域名: 首标签 + 0..n 个中间标签 + TLD (即 ≥2 标签), TLD 以字母开头 (排除裸 IP)
_DOMAIN_RE = re.compile(rf"^{_LABEL}(?:\.{_LABEL})*\.{_TLD}$")

_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_IPV6ISH_RE = re.compile(r"^[0-9a-f:.%]+$", re.IGNORECASE)

# ||domain^ 或 ||domain — 纯域名锚点形式 (含 AdGuard 的 ||domain^|)
_ANCHOR_RE = re.compile(r"^\|\|([a-z0-9.-]+?)(\^|\|\^)?\|?$", re.IGNORECASE)
# AGH pattern 允许的形状: 主机名掩码 ||host^ / ||host / ||*.host^ (域名内允许 * 通配)
_DNS_HOST_MASK_RE = re.compile(r"^\|\|[a-z0-9_.*-]+\^?\|?$", re.IGNORECASE)
# *.domain
_WILD_PREFIX_RE = re.compile(r"^\*\.([a-z0-9.-]+?)(\^?)$", re.IGNORECASE)
# Pi-hole 常见正则形状: (^|\.)a\.b$ / (\.|^)a\.b$  →  a.b
_PIHOLE_SUB_RE = re.compile(
    r"^\((?:\\\.\|\^|\^\|\\\.)\)((?:[a-z0-9-]+\\\.)*[a-z0-9-]+)\$$",
    re.IGNORECASE,
)
# ^a\.b$ 形状
_PIHOLE_EXACT_RE = re.compile(r"^\^((?:[a-z0-9-]+\\\.)*[a-z0-9-]+)\$$", re.IGNORECASE)

# 规则体里不应出现的恶意 payload 特征 (URL 编码或明文的 PHP/JS 后门片段)。
# 只对"子串/通配网络规则"启用: 锚点域 ||d^ / 正则 / hosts 等不做这层过滤 ——
# 它们的 pattern 由语法形态约束, 不可能被植入这类片段。
_MALICIOUS_PAYLOADS = [
    re.compile(r"%3[cC]\?php"),                            # URL 编码 <?php
    re.compile(r"%3[cC]script"),                           # URL 编码 <script
    re.compile(r"<\?php", re.IGNORECASE),                  # 明文 <?php
    re.compile(r"substr\s*\(\s*md5\s*\(\s*microtime\s*\(\s*\)\s*\)",
               re.IGNORECASE),                              # spam 注册 token 生成
    re.compile(r"base64_decode\s*\(\s*[""']?[A-Za-z0-9+/=]{40,}",
               re.IGNORECASE),                              # 大块 base64 后门
    re.compile(r"gzinflate\s*\(\s*[""']?[A-Za-z0-9+/=]{40,}",
               re.IGNORECASE),                              # gzinflate 后门
]


def _payload_suspicious(pattern: str) -> bool:
    """URL 模式是否含恶意 payload 特征。只应在不含锚点/正则的子串规则上调用。"""
    for rx in _MALICIOUS_PAYLOADS:
        if rx.search(pattern):
            return True
    return False


@dataclass
class Rule:
    """一行规则(或被丢弃的行)的解析结果。"""
    raw: str = ""                       # 原始行 (已 strip)
    kind: str = K_INVALID
    dropped: bool = False                # 是否不进入任何输出
    domains: Tuple[str, ...] = ()       # K_DOMAIN: 归并出的域名 (小写)
    pattern: str = ""                   # K_NETWORK/K_EXCEPTION: URL 模式部分
    modifiers: str = ""                 # 修饰符原文 ($ 后部分)
    domain: str = ""                    # 从模式提取的主域名 (诊断/统计用)
    dns_relevant: bool = False          # K_EXCEPTION: 该例外是否对 DNS 输出生效
    exact: bool = False                 # K_EXCEPTION: 单竖线精确例外 (|d^| / |d^)
    important: bool = False             # 是否含 $important
    source: str = ""                    # 来源列表短名

    def __bool__(self) -> bool:         # 便于 `if rule:` 判定"保留行"
        return not self.dropped


def _is_host(s: str) -> bool:
    """宽松主机名校验 (用于元素隐藏的域名前缀): 允许单标签。"""
    return bool(s) and len(s) <= 253 and bool(_HOST_RE.match(s))


def _is_domain(s: str) -> bool:
    """严格域名校验: ≥2 标签 + 字母开头 TLD (排除 IP 形如 1.2.3.4)。"""
    return bool(s) and len(s) <= 253 and bool(_DOMAIN_RE.match(s))


def norm_domain(d: str) -> str:
    """域名规范化: 小写、去 FQDN 尾点。"""
    return d.strip().strip(".").lower()


def _split_modifiers(s: str) -> Tuple[str, str]:
    """把规则拆成 (pattern, modifiers)。识别开头的 /regex/ 字面量;
    其余按第一个未转义的 `$` 切分。

    只有闭合 `/` 位于行尾或紧跟 `$修饰符` 时才算正则字面量。`/88/tag.min.js`、
    `/ad/getban?$script` 这类路径规则虽然有多个斜杠, 但**不是** `/正则/` 语法,
    必须保留完整 pattern —— 否则会被截断成 `/88/`、`/ad/`, 连同修饰符一起丢失,
    并在按语义键去重时互相覆盖。
    """
    if s.startswith("/") and len(s) > 1:
        # 找闭合的未转义 '/'
        i = 1
        while i < len(s):
            if s[i] == "\\":
                i += 2
                continue
            if s[i] == "/":
                rest = s[i + 1:]
                if rest.startswith("$"):
                    return s[: i + 1], rest[1:]
                if not rest:
                    return s, ""
                break                      # 斜杠后还有路径 → 不是正则字面量
            i += 1
    # `@@/正则/$选项`: 例外前缀 + 正则字面量。不处理的话, 正则在 `$` 锚点处被切开,
    # `$` 后的 "/match-case,..." 又不像修饰符, 整行会被当成"$_属于正文"原样放过,
    # AdGuard 专有选项 ($stealth 等) 就会跟着进 uBO/ABP 产物 (实测 29 条)。
    if s.startswith("@@/") and len(s) > 3:
        inner, mods = _split_modifiers(s[2:])
        if mods:
            return "@@" + inner, mods
        if inner == s[2:] and inner.endswith("/"):
            return s, ""                   # 闭合 `/` 在行尾: 无选项的例外正则
    # 普通模式: 第一个未转义 $
    i = 0
    while i < len(s):
        if s[i] == "\\":
            i += 2
            continue
        if s[i] == "$":
            return s[:i], s[i + 1:]
        i += 1
    return s, ""


def _closing_slash(s: str, i: int) -> int:
    """从 i+1 起找未转义的 `/`, 找不到返回 -1。

    用来判断一个 `/` 到底是正则字面量的开头, 还是普通路径值的一部分
    (如 `$path=/adsmanager` 没有闭合 `/`, 不是正则)。
    """
    j = i + 1
    while j < len(s):
        c = s[j]
        if c == "\\" and j + 1 < len(s):
            j += 2
            continue
        if c == "/":
            return j
        j += 1
    return -1


def _split_top_level(s: str, sep: str = ",") -> List[str]:
    """按顶层分隔符切分; `'string'` / `"string"` / `/regex/` 字面量内的
    分隔符不切。反斜杠转义统一跳过。用于修饰符切分 —— `replace='...JS 里
    的逗号...'`、`ipaddress=/^(.*)$/` 这类值里天然含逗号, 朴素 split 会
    把它们切成垃圾 token (P5)。

    字面量起始规则:
      · `'` / `"` 任何位置都是字面量起始 (修饰符值里的字符串引号绝不可能
        是别的东西, 如 replace='...')
      · `/` 只在 `=`, `,` 或字符串开头后才视为正则起始, 且要求后面存在
        未转义的闭合 `/` —— 避免把 URL 路径里的 `//`、`path=/adsmanager`
        这类普通路径值误判为正则开头
    """
    out, buf, i = [], [], 0
    n = len(s)
    quote = None  # None | "'" | '"' | "/"
    while i < n:
        c = s[i]
        # 反斜杠转义: 吞掉下一个字符 (无论是否在引号内)
        if c == "\\" and i + 1 < n:
            buf.append(s[i:i + 2])
            i += 2
            continue
        # 顶层分隔符 (不在任何字面量内) → 切
        if c == sep and quote is None:
            out.append("".join(buf))
            buf = []
            i += 1
            continue
        # 进入字面量 (顶层才进)
        if quote is None:
            if c in ("'", '"'):
                quote = c
                buf.append(c)
                i += 1
                continue
            if c == "/":
                # 正则起始判据: 前一个有效字符是 `=`, `,` 或开头,
                # 且后面确实存在未转义的闭合 `/` —— `path=/adsmanager`
                # 这类普通路径值不算正则
                prev_ok = (i == 0) or (s[i - 1] in ("=", ","))
                if prev_ok and _closing_slash(s, i) >= 0:
                    quote = "/"
                    buf.append(c)
                    i += 1
                    continue
                # 否则 `/` 是 URL 路径的一部分 (如 `//`), 不当作字面量
        # 退出字面量
        if quote is not None and c == quote:
            quote = None
            buf.append(c)
            i += 1
            continue
        buf.append(c)
        i += 1
    if buf:
        out.append("".join(buf))
    return out


def split_mod_tokens(mods: str):
    """按顶层逗号切分修饰符 (字面量内的逗号不切)。"""
    return [t.strip() for t in _split_top_level(mods, ",") if t.strip()]


def _mods_subset_of(mods: str, allowed) -> bool:
    """空/纯空白修饰符视为无修饰符。"""
    return set(split_mod_tokens(mods.lower())) <= allowed


# 上游列表混入的非语义修饰符记号: 任何引擎都不认, 会让客户端把整行当无效
# 规则丢弃 (拦不住)。它们不承载过滤语义, 去掉后规则回归标准语法:
#   · `_____`   占位符 (出现在带 denyallow 的规则里)
#   · `reason=` 人读的原因说明 (malicious / tracker …)
_NON_SEMANTIC_MOD_TOKENS = {"_____"}
_NON_SEMANTIC_MOD_PREFIXES = ("reason=",)


def _split_mods_raw(mods: str):
    """按顶层逗号切分, 保留原文 (含 `\\,` 转义 / 字面量内逗号), 便于原样拼回。"""
    return _split_top_level(mods, ",")


def _sanitize_modifiers(mods: str) -> str:
    """去掉非语义修饰符并修复重复前缀; 未命中时原样返回, 不做无谓改写。"""
    if not mods:
        return mods
    parts = _split_mods_raw(mods)
    keep = [_fix_doubled_mod_prefix(p) for p in parts
            if p.strip().lower() not in _NON_SEMANTIC_MOD_TOKENS
            and not p.strip().lower().startswith(_NON_SEMANTIC_MOD_PREFIXES)]
    if len(keep) == len(parts) and all(a == b for a, b in zip(keep, parts)):
        return mods
    return ",".join(keep).strip()


def _fix_doubled_mod_prefix(part: str) -> str:
    """修复上游把修饰符前缀重复写进值里的笔误: `domain=$domain=a|b` → `domain=a|b`。

    重复前缀会让首项变成非法域名, 客户端要么忽略该项要么整条例外失效;
    只对官方修饰符生效, 其他键的值一律不动。
    """
    if "=" not in part:
        return part
    from .merger import _OFFICIAL_MODS
    key, val = part.split("=", 1)
    k = key.strip()
    if k.lower() not in _OFFICIAL_MODS:
        return part
    changed = False
    while True:
        low = val.lower()
        if low.startswith("$" + k.lower() + "="):
            val = val[len(k) + 2:]
            changed = True
        elif low.startswith(k.lower() + "="):
            val = val[len(k) + 1:]
            changed = True
        else:
            break
    return key + "=" + val if changed else part


def _find_cosmetic(s: str) -> Optional[int]:
    """返回最早的元素隐藏/注入分隔符位置; 前缀须是合法域名列表, 否则 None。"""
    best = None
    for sep in COSMETIC_SEPS:
        idx = s.find(sep)
        if idx < 0:
            continue
        if best is None or idx < best:
            best = idx
    if best is None:
        return None
    if not _valid_cosmetic_prefix(s[:best]):
        return None
    # `###…` 行的 `##` 之后必须接着 id 选择器。若是空白/#/行尾, 那是上游用 `#`
    # 画的分隔注释 (如 `### Version: …` / `####…`), 不是元素隐藏规则。
    if best == 0 and s.startswith("##"):
        sel = s[2:]
        if sel[:1] == "#" and (len(sel) == 1 or sel[1] in "# \t"):
            return None
    return best


def _valid_cosmetic_prefix(p: str) -> bool:
    """元素隐藏分隔符之前的部分须为: 空 / * / 域名列表 / [$...] 修饰符 / 主机名正则。"""
    p = _strip_cosmetic_mod_blocks(p.strip())
    if p == "" or p == "*":
        return True
    # 域列表里可能混入含逗号的 /^moon(?:-x)?-embed\.com$/ 主机名正则,
    # 必须用字面量感知的切分 (朴素 split 会把正则切碎 → 整条规则降级成
    # 非法网络规则, 元素隐藏彻底失效)
    for part in _split_top_level(p, ","):
        part = part.strip()
        if part.startswith("~"):
            part = part[1:]
        if part.startswith("/") and part.endswith("/") and len(part) > 2:
            continue                       # /^example\.org$/ 主机名正则
        if part.startswith("*."):
            part = part[2:]
        core = part.split("/")[0]          # example.org/checkout → example.org
        if core.endswith(".*"):
            core = core[:-2]               # 实体通配 google.* → google
        if not _is_host_or_idn(core):
            return False
    return True


def _strip_cosmetic_mod_blocks(p: str) -> str:
    """剥掉行首连续的 AdGuard 修饰符块 `[$path=...]` / `[$url=...]`。

    块内值可以是 /regex/ (含 `[0-9a-z]` 字符类), 所以不能直接找第一个 `]`。
    返回剥完后的剩余部分 (通常是域名列表; 也可能是空)。
    """
    while p.startswith("[$"):
        i = 2
        quote = None                       # None | "/" | "'" | '"'
        end = -1
        while i < len(p):
            c = p[i]
            if c == "\\" and i + 1 < len(p):
                i += 2
                continue
            if quote is not None:
                if c == quote:
                    quote = None
                i += 1
                continue
            if c in ("'", '"'):
                quote = c
                i += 1
                continue
            if c == "/" and p[i - 1] in ("=", ",") and _closing_slash(p, i) >= 0:
                quote = "/"
                i += 1
                continue
            if c == "]":
                end = i
                break
            i += 1
        if end < 0:
            return p                       # 括号块不闭合: 交给后续校验判否
        p = p[end + 1:].strip()
    return p


def _is_host_or_idn(host: str) -> bool:
    """主机名校验: ASCII 直接校验; 含非 ASCII 的 IDN 先转 punycode 再校验。"""
    if _is_host(host):
        return True
    try:
        return _is_host(host.encode("idna").decode("ascii"))
    except Exception:
        return False


def _is_reserved_arpa(d: str) -> bool:
    """in-addr.arpa / ip6.arpa 等反向解析保留区 — 不是可拦截主机名。"""
    return norm_domain(d).endswith(".arpa")


def _domain_like_token(tok: str):
    """hosts/杂行扫描: 该 token 是否像一个可拦截域名。"""
    if _is_reserved_arpa(tok):             # in-addr.arpa / ip6.arpa 保留
        return None
    tok = norm_domain(tok)
    return tok if _is_domain(tok) else None


def _extract_anchor_domain(pattern: str) -> str:
    """从 `||domain^` 类模式提取域名; 失败返回空。"""
    m = _ANCHOR_RE.match(pattern)
    if not m:
        return ""
    d = norm_domain(m.group(1))
    if _is_reserved_arpa(d):               # 反向解析区不可归并为域名
        return ""
    return d if _is_domain(d) else ""


def _extract_pipe_host(pattern: str) -> str:
    """从单竖线精确例外 `|d^|` / `|d^` / `|d|` 提取域名; 失败返回空。

    AdGuard Home 的 `|` 锚定主机名首/尾, 这类规则是"精确放行一个主机",
    不能升级成 `||d^` (那会连带放行子域)。`|d` 只在开头锚定, 会命中
    `d.evil.com`, 不属于精确例外; 不在这里归并。
    """
    p = pattern.strip()
    if not p.startswith("|") or p.startswith("||"):
        return ""
    if not (p.endswith("^") or p.endswith("|")):
        return ""
    m = re.match(r"^\|([a-z0-9.-]+)\^?\|?$", p, re.IGNORECASE)
    if not m:
        return ""
    d = norm_domain(m.group(1))
    if _is_reserved_arpa(d):
        return ""
    return d if _is_domain(d) else ""


def _is_dns_pattern(pattern: str) -> bool:
    """AGH pattern 是否为 DNS 层可匹配的形状: 主机名掩码 或 /regex/。

    路径/查询串/端口只存在于 URL, DNS 查询只带主机名 — 这类规则进了
    adguard.txt 也永不命中 (部分 AGH 版本记为无效规则)。
    """
    p = pattern.strip()
    if p.startswith("/") and p.endswith("/") and len(p) > 2:
        return True
    m = _ANCHOR_RE.match(p)
    if m:
        host = m.group(1)
        # IP 掩码在 AGH 里不是有效主机名规则; 纯数字 label 也按 IP 处理。
        if _IPV4_RE.match(host) or all(s.isdigit() for s in host.split(".")):
            return False
    return bool(_DNS_HOST_MASK_RE.match(p))


def _covered(d: str, blocked: Set[str]) -> bool:
    """d 是否已被"全请求类型"的域名拦截覆盖 (自身或任一祖先在 blocked)。

    `||d^` 的匹配含子域, 所以父域在 blocked 里也算覆盖。
    """
    if d in blocked:
        return True
    parts = d.split(".")
    for k in range(1, len(parts)):
        if ".".join(parts[k:]) in blocked:
            return True
    return False


def _parse_exception(s: str, source: str = "") -> Rule:
    body = s[2:]
    pattern, mods = _split_modifiers(body)
    clean = _sanitize_modifiers(mods)
    if clean != mods:                       # 去掉上游非语义记号, 原文同步改写
        s = "@@" + pattern + ("$" + clean if clean else "")
        mods = clean
    dom = _extract_anchor_domain(pattern) if pattern.startswith("||") else ""
    exact_dom = _extract_pipe_host(pattern) if not dom else ""
    lower_mods = {m.split("=", 1)[0] for m in split_mod_tokens(mods.lower())}
    # DNS 相关: 修饰符为空或仅 $important (client/ctag/dnstype/内容类型
    # 含 $document/$doc 均不可在纯域名输出兑现 — 它们只管浏览器层)。
    # 双竖线 `||d^` 是整域语义 (含子域); 单竖线 `|d^|` 是精确主机语义。
    dns_rel = bool(dom or exact_dom) and lower_mods <= _DNS_OK_EXC_MODS
    return Rule(raw=s, kind=K_EXCEPTION, pattern=pattern, modifiers=mods,
                domain=dom or exact_dom, dns_relevant=dns_rel,
                exact=bool(exact_dom),
                important="important" in lower_mods, source=source)


def _parse_single_token(s: str, source: str = "") -> Rule:
    """无空白的规则行: ||锚点 / /regex/ / Pi-hole 正则 / *.域 / 裸域名 / 网络模式。"""
    pattern, mods = _split_modifiers(s)
    clean = _sanitize_modifiers(mods)
    if clean != mods:                       # 去掉上游非语义记号, 原文同步改写
        s = pattern + ("$" + clean if clean else "")
        mods = clean
    lower_mods = {m.split("=", 1)[0] for m in split_mod_tokens(mods.lower())}

    # Pi-hole 正则形状 → 等价域名 (子域含本身, ≡ ||domain^)
    if not mods:
        m = _PIHOLE_SUB_RE.match(s) or _PIHOLE_EXACT_RE.match(s)
        if m:
            d = norm_domain(m.group(1).replace("\\.", "."))
            if _is_domain(d):
                return Rule(raw=s, kind=K_DOMAIN, domains=(d,), domain=d, source=source)

    # ||domain 锚点
    if pattern.startswith("||"):
        d = _extract_anchor_domain(pattern)
        if d and _mods_subset_of(mods, _DNS_SAFE_BLOCK_MODS):
            return Rule(raw=s, kind=K_DOMAIN, domains=(d,), domain=d,
                        important="important" in lower_mods, source=source)
        return Rule(raw=s, kind=K_NETWORK, pattern=pattern, modifiers=mods,
                    domain=d, important="important" in lower_mods, source=source)

    # *.domain 通配前缀
    m = _WILD_PREFIX_RE.match(pattern)
    if m and _mods_subset_of(mods, _DNS_SAFE_BLOCK_MODS):
        d = norm_domain(m.group(1))
        if _is_domain(d) and not _is_reserved_arpa(d):
            return Rule(raw=s, kind=K_DOMAIN, domains=(d,), domain=d,
                        important="important" in lower_mods, source=source)

    # 裸 IP 行 (hosts 文件脏数据): 无域名可拦, 丢弃而非当成子串网络规则
    if not mods and (_IPV4_RE.match(s) or (":" in s and _IPV6ISH_RE.match(s))):
        return Rule(raw=s, kind=K_INVALID, dropped=True, source=source)

    # 裸域名 (无任何修饰符/通配符/锚点); 允许 FQDN 尾点, 先规范化再校验
    if not mods:
        d = norm_domain(s)
        if _is_reserved_arpa(d):           # 反向解析区: 无可拦截域名, 丢弃
            return Rule(raw=s, kind=K_INVALID, dropped=True, source=source)
        if _is_domain(d):
            return Rule(raw=s, kind=K_DOMAIN, domains=(d,), domain=d, source=source)

    # 其余一律按网络规则保留 (子串模式/正则/带修饰符)
    # —— 但不含锚点/正则的纯子串规则如果藏恶意 payload, 客户端同样会
    #     尝试拦它 (语法合法), 只是正常站点绝不可能发这种 URL — 直接丢弃。
    if (not pattern.startswith("||")
            and not pattern.startswith("/")
            and _payload_suspicious(pattern)):
        return Rule(raw=s, kind=K_INVALID, dropped=True, source=source)
    return Rule(raw=s, kind=K_NETWORK, pattern=pattern, modifiers=mods,
                important="important" in lower_mods, source=source)


def _parse_tokens(s: str, source: str = "") -> Rule:
    """含空白的行: hosts 式 (IP 开头) 或杂行。收集其中所有像域名的 token。"""
    toks = s.split()
    start = 0
    if toks and (_IPV4_RE.match(toks[0]) or (":" in toks[0] and _IPV6ISH_RE.match(toks[0]))):
        start = 1                        # 跳过 IP, 进入域名扫描
    doms = []
    for tok in toks[start:]:
        if tok.startswith("#"):           # 行内注释, 停止
            break
        d = _domain_like_token(tok)
        if d:
            if d not in _HOSTS_LOCAL_NAMES and d not in doms:
                doms.append(d)
        elif start == 0 and tok not in _HOSTS_LOCAL_NAMES:
            # 无 IP 前缀、含空白且不是 hosts 形状的正文行 (如 "For support
            # visit example.com.") 不能因为其中出现一个域名就整域拦截。
            return Rule(raw=s, kind=K_INVALID, dropped=True, source=source)
    if not doms:
        return Rule(raw=s, kind=K_INVALID, dropped=True, source=source)
    return Rule(raw=s, kind=K_DOMAIN, domains=tuple(doms), domain=doms[0],
                source=source)


def parse_line(line: str, source: str = "") -> Rule:
    """解析单行, 返回 Rule。这是整个引擎的词法核心。"""
    s = line.strip().lstrip("﻿")
    if not s:
        return Rule(raw="", kind=K_INVALID, dropped=True, source=source)

    # uBO 预解析指令 (先于普通注释: `!#include` 以 `!` 开头)。
    # 注意: 这里只丢弃指令行, 不跟踪 !#if/!#else 块 —— 两个分支的规则都会
    # 进入合并; !#include 的子文件也不会加载 (见 README "其余会改变输出").
    if s.startswith("!#"):
        return Rule(raw=s, kind=K_PREPROC, dropped=True, source=source)

    # 元素隐藏/CSS/JS/HTML 注入类 — 最早分隔符 + 合法域名前缀
    idx = _find_cosmetic(s)
    if idx is not None:
        sep = next((x for x in COSMETIC_SEPS if s.startswith(x, idx)), "")
        if sep and not s[idx + len(sep):].strip():
            # `##` / `domain##` 这类空选择器客户端会整行忽略; 直接丢弃。
            return Rule(raw=s, kind=K_INVALID, dropped=True, source=source)
        # scriptlet (##+js, #%#//scriptlet) 与 HTML 过滤 (##^) 含 JS 片段参数,
        # 截断的规则客户端会整体跳过, 留着只占体积。
        # scriptlet 的合法性按 uBO 自己的口径: static-filtering-parser.js:2393
        # (`/^\+js\(.*\)$/`) 与 :2401 (`/^\/\/scriptlet\(.*\)$/`) 都是贪婪匹配到
        # 行尾的 `)`, 参数内部的括号不参与配对 (如 `prevent-setTimeout, show(`)。
        # 所以只要求整行以 `)` 收尾; 用 _parens_balanced 整行验会把 276 条 uBO
        # 解析器判 0 error 的上游规则误杀 (见 docs/syntax-matrix.md)。
        # HTML 过滤 (##^) 仍走 _parens_balanced — 它没有 `^...$` 贪婪正则兜底。
        # 普通 CSS 选择器 (##, #$#, #?#, $@# 等) 不做这层校验 — _parens_balanced
        # 会把 :has-text(/\(/) 这种含括号的正则字面量里的括号当成规则括号计数,
        # 那会误杀合法规则。
        marker = next((m for m in ("##+js(", "##+js?", "##+abp",
                                   "#%#//scriptlet(", "##^")
                       if m in s), None)
        if marker is not None:
            if marker == "##^":
                from .fetcher import _parens_balanced
                ok = _parens_balanced(s)
            else:
                ok = s.endswith(")")
            if not ok:
                return Rule(raw=s, kind=K_INVALID, dropped=True, source=source)
        return Rule(raw=s, kind=K_COSMETIC, source=source)

    # 列表头 [Adblock Plus 2.0] / [uBlock Origin ...]
    if s.startswith("[") and s.endswith("]") and "]" not in s[:-1]:
        return Rule(raw=s, kind=K_HEADER, dropped=True, source=source)

    # 注释行 (! 或 # 开头)
    if s[0] in "!#":
        return Rule(raw=s, kind=K_COMMENT, dropped=True, source=source)

    # 例外规则唯一合法前缀是 @@。单个 @ 会被客户端当成普通子串模式, 但该
    # 模式以 @ 开头, 实际不会命中正常 URL (上游偶见 @@ 漏写的笔误) → 丢弃。
    if s.startswith("@") and not s.startswith("@@"):
        return Rule(raw=s, kind=K_INVALID, dropped=True, source=source)

    # AdGuard HTML 过滤例外 (@@||d^$$sel / @@||d^$@$sel): `$$` / `$@$` 之后是
    # 选择器而不是 $ 修饰符, 必须按元素隐藏规则原样保留 —— 否则会被拆成
    # `$script[...]` / `@$div` 这类"死修饰符"整行丢弃, 让上游取消 HTML 过滤
    # 的例外失效 (元素仍被隐藏)。
    if s.startswith("@@") and ("$$" in s or "$@$" in s):
        return Rule(raw=s, kind=K_COSMETIC, source=source)

    # 例外规则 (@@) — 先于杂行扫描: 修饰符值可含空格
    if s.startswith("@@"):
        return _parse_exception(s, source=source)

    # AdGuard HTML 过滤: domain$$selector / 例外 domain$@$selector / 通用 $$selector
    if "$@$" in s or "$$" in s:
        sep = "$@$" if "$@" in s else "$$"
        cut = s.find(sep)
        if _valid_cosmetic_prefix(s[:cut]):
            if not s[cut + len(sep):].strip():
                return Rule(raw=s, kind=K_INVALID, dropped=True, source=source)
            return Rule(raw=s, kind=K_COSMETIC, source=source)

    # 含空白 → 判定是「hosts 式/杂行」还是「修饰符值含空格的规则」:
    # 规则形态 = 第一个空白前的部分含 "$" 或以 "||"/"@@"/"|" 开头 (如 $csp=script-src 'none',
    # $dnsrewrite=NOERROR;MX;32 example.mail, $header=/foo\, bar$/), 或完整 /regex/ 字面量
    # → 按单 token 规则解析; hosts 形态 = 空白前是 IP/裸域名 → hosts 扫描。
    if any(ch.isspace() for ch in s):
        first_tok = s.split(None, 1)[0]
        is_regex = s.startswith("/") and _closing_slash(s, 0) > 0
        if ("$" in first_tok or first_tok.startswith("||")
                or first_tok.startswith("@@") or first_tok.startswith("|")
                or is_regex):
            return _parse_single_token(s, source)
        return _parse_tokens(s, source)

    # 单 token 规则
    return _parse_single_token(s, source)


