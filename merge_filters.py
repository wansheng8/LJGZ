#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
merge_filters — 广告过滤规则收集·转换·合并·去重引擎
====================================================

输入兼容: Adblock Plus / uBlock Origin / AdGuard 扩展语法, AdGuard Home,
         Pi-hole (hosts 式 / POSIX ERE 正则), 纯域名列表。

输出(由 merge 阶段生成, 详见 README):
  - all.txt            原样保留全部语法 (ABP/uBO/AdGuard 可订阅)
  - adguard.txt        DNS 场景可用的 ||domain^ + @@例外 + $dnstype/$denyallow 等 DNS 修饰符规则
  - hosts.txt          0.0.0.0 domain hosts 式
  - domains.txt        纯域名列表

本文件当前实现: 词法解析层 parse_line()。
依据: 《广告拦截软件过滤规则语法大全.md》(同目录上级)。
"""
from __future__ import annotations

import os
import re
import sys
import urllib.error
import urllib.request
from glob import glob
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Dict, Iterable, List, Optional, Set, Tuple

__version__ = "0.1.0"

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
        # 括号/引号不配对的截断规则客户端会整体跳过, 留着只占体积。
        # 普通 CSS 选择器 (##, #$#, #?#, $@# 等) 不做这层校验 — _parens_balanced
        # 会把 :has-text(/\(/) 这种含括号的正则字面量里的括号当成规则括号计数,
        # 那会误杀合法规则。
        marker = next((m for m in ("##+js(", "##+js?", "##+abp",
                                   "#%#//scriptlet(", "##^")
                       if m in s), None)
        if marker is not None and not _parens_balanced(s):
            return Rule(raw=s, kind=K_INVALID, dropped=True, source=source)
        return Rule(raw=s, kind=K_COSMETIC, source=source)

    # 列表头 [Adblock Plus 2.0] / [uBlock Origin ...]
    if s.startswith("[") and s.endswith("]") and "]" not in s[:-1]:
        return Rule(raw=s, kind=K_HEADER, dropped=True, source=source)

    # 注释行 (! 或 # 开头)
    if s[0] in "!#":
        return Rule(raw=s, kind=K_COMMENT, dropped=True, source=source)

    # 例外规则 (@@) — 先于杂行扫描: 修饰符值可含空格
    if s.startswith("@@"):
        return _parse_exception(s, source)

    # AdGuard HTML 过滤: domain$$selector / 例外 domain$@$selector
    if "$@$" in s or "$$" in s:
        cut = s.find("$@$")
        if cut < 0:
            cut = s.find("$$")
        if cut > 0 and _is_host(s[:cut].strip().split("/")[0]):
            return Rule(raw=s, kind=K_COSMETIC, source=source)

    # 含空白 → 判定是「hosts 式/杂行」还是「修饰符值含空格的规则」:
    # 规则形态 = 第一个空白前的部分含 "$" 或以 "||"/"@@"/"|" 开头 (如 $csp=script-src 'none',
    # $dnsrewrite=NOERROR;MX;32 example.mail, $header=/foo\, bar$/) → 按单 token 规则解析;
    # hosts 形态 = 空白前是 IP/裸域名 (如 "0.0.0.0 a.com") → hosts 扫描。
    if any(ch.isspace() for ch in s):
        first_tok = s.split(None, 1)[0]
        if ("$" in first_tok or first_tok.startswith("||")
                or first_tok.startswith("@@") or first_tok.startswith("|")):
            return _parse_single_token(s, source)
        return _parse_tokens(s, source)

    # 单 token 规则
    return _parse_single_token(s, source)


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
    # object-subrequest 是 ABP 旧版资源类型别名, inline-font 为 uBO 类型。
    "sitekey", "object-subrequest", "inline-font",
    # uBO / AdGuard
    "referrerpolicy", "removeparam", "queryprune", "jsonprune", "hidemethod",
    "strict1p", "strict3p", "method", "header", "removeheader", "permissions",
    # AdGuard 内容修饰符 (DNS 过滤站不兑现, 但属官方语法, 不是无效 token)
    "content", "extension", "jsinject", "urlblock", "specifichide", "shide",
    # AdGuard 专有 (DNS + 高级)
    "cookie", "dnsrewrite", "dnstype", "denyallow", "client", "ctag",
    "csspath", "replace", "uritransform", "css", "inline-script",
    "network", "permission", "app", "all-other", "all-redirect",
    "ipaddress", "urlskip", "to", "from",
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
    "xmlhttprequest", "ximage-request", "websocket", "webrtc",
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
        # $all 镜像覆盖率: 默认全 0, 让 stats 字段始终存在 (质量门控据此判断
        # 指标缺失, 而不是把缺失当成"0 缺口"静默放行)
        self._all_coverage: Dict[str, int] = {
            "pure_all_total": 0,
            "pure_all_covered": 0,
            "pure_all_mirrored": 0,
            "pure_all_uncovered": 0,
        }

    # -- 收集 ------------------------------------------------------------
    def add_rule(self, rule: Rule) -> None:
        if rule.dropped:
            self._stats_dropped += 1
            return
        # 修饰符名称含 / * 空格 反斜杠 → 上游 URL 里的字面 $ 被误当分隔符,
        # 客户端解析后修饰符非法、整行丢弃, 我们同样不保留
        if rule.modifiers and rule.kind in (K_NETWORK, K_EXCEPTION):
            toks = split_mod_tokens(rule.modifiers.lower())
            if any(not _MOD_KEY_RE.match(m.split("=", 1)[0].strip()) for m in toks):
                self._stats_dropped += 1
                self._dead_mod_dropped += 1
                return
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
                return
            self._exc.setdefault(rule.raw, rule)

    def add_lines(self, lines: Iterable[str], source: str = "") -> None:
        for ln in lines:
            self.add_rule(parse_line(ln, source))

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
        if self._badfilter_exc_targets:
            for raw, r in list(self._exc.items()):
                key = _canon_key(r.pattern.lower(),
                                 split_mod_tokens(r.modifiers.lower()))
                if key in self._badfilter_exc_targets:
                    del self._exc[raw]
                    cancelled_exceptions += 1
        for r in list(self._exc.values()):
            # 只清理"双竖线整域"裸例外; 单竖线 |d^| 只放行一个精确主机,
            # 不会架空整域 (含子域), 不应按整域例外删除。
            if (r.source != "local-additions"
                    and r.dns_relevant and not r.exact and not r.important
                    and not r.modifiers.strip()
                    and r.raw.startswith("@@||")):
                del self._exc[r.raw]
                bare_whole_domain += 1
        # 全局例外 `@@*$important` / `@@*$document` / `@@||*^$~third-party`
        # 都会一次放行所有站点, 不允许上游用一行规则把所有人的拦截清零。
        # 本地 extra_rules 例外, 这是使用者自己的显式覆盖。
        for r in list(self._exc.values()):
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
                del self._exc[r.raw]
                global_exceptions += 1

        # ① 浏览器层: 例外原样输出 (含 $document 等, 由客户端仲裁)
        res.all_exceptions = sorted(self._exc)
        res.dropped_bare_exceptions = bare_whole_domain

        # ② DNS 层: 独立计算可兑现例外 + 白名单
        # 双竖线 `@@||d^` 是整域语义 (含子域); 单竖线 `@@|d^|` 是精确主机
        # 语义 (AdGuard Home 的 `|` 锚定主机名首/尾), 两者不能互相改写。
        # $document / $doc 属浏览器层, 不进白名单, 也不从 DNS 拦截产物剔除。
        dns_broad: Set[str] = {r.domain for r in self._exc.values()
                               if r.dns_relevant and not r.exact}
        dns_exact_imp: Dict[str, bool] = {}
        for r in self._exc.values():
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
            # 扩展建议 2: 规则质量门控 —— 未知修饰符 (客户端会丢弃整行)
            "unknown_mods_total": sum(self._unknown_mods.values()),
            "unknown_mods_top": dict(self._unknown_mods.most_common(10)),
            # 扩展建议 3: $all 镜像覆盖率 —— 上游 $all 域被父域/镜像覆盖的比例
            "all_coverage": self._all_coverage,
        }
        return res

    def _dns_capable_network(self, bad: Set[str]) -> List[str]:
        """修饰符属于 AGH 支持集, 且 pattern 是主机名掩码或 /regex/ 的网络规则。"""
        out, seen = [], set()
        for key, raw in self._net.items():
            if key in bad or key in seen:
                continue
            pattern, mods = _split_modifiers(raw)
            keys = {m.split("=", 1)[0] for m in split_mod_tokens(mods.lower())}
            if not keys or not keys <= _DNS_NET_MODS:
                continue
            if not _is_dns_pattern(pattern):
                continue
            seen.add(key)
            out.append(raw)
        return sorted(out)


# ---------------------------------------------------------------------------
# 3. 下载层: fetch_text + 重试
# ---------------------------------------------------------------------------

class FetchError(Exception):
    """所有下载失败的统一异常。"""


class HTTPStatusError(FetchError):
    def __init__(self, status: int):
        super().__init__(f"HTTP {status}")
        self.status = status


# 不重试的 4xx: 客户端错误, 重试无意义 (429 Too Busy 除外, 会重试)
_NO_RETRY_STATUS = {400, 401, 403, 404, 405, 406, 410}

DEFAULT_UA = ("Mozilla/5.0 (compatible; AdFilterMerge/{}; +https://github.com)"
              .format(__version__))


def _urllib_transport(url: str, timeout: float = 30) -> str:
    """默认传输: urllib (零第三方依赖)。requests 可用在环境时优先使用。"""
    req = urllib.request.Request(url, headers={"User-Agent": DEFAULT_UA})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
    for enc in ("utf-8", "utf-8-sig", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _urllib_status_error(exc: urllib.error.HTTPError) -> HTTPStatusError:
    return HTTPStatusError(exc.code)


def fetch_text(url: str, *, transport=None, retries: int = 3,
               retry_delay: float = 2.0, timeout: float = 30) -> str:
    """下载一个上游列表, 返回解码文本。带指数退避重试。"""
    import time as _time

    transport = transport or _urllib_transport
    last_exc: Exception = None
    for attempt in range(max(1, retries)):
        try:
            return transport(url, timeout)
        except HTTPStatusError as e:
            if e.status in _NO_RETRY_STATUS:
                raise FetchError(f"{url}: HTTP {e.status} (不重试)") from e
            last_exc = e
        except urllib.error.HTTPError as e:          # 默认传输抛出
            if e.code in _NO_RETRY_STATUS:
                raise FetchError(f"{url}: HTTP {e.code} (不重试)") from e
            last_exc = _urllib_status_error(e)
        except Exception as e:                        # OSError / 超时 / 解码异常
            last_exc = e
        if attempt < retries - 1 and retry_delay > 0:
            _time.sleep(retry_delay * (2 ** attempt))
    raise FetchError(f"{url}: {last_exc}") from last_exc


# ---------------------------------------------------------------------------
# 4. 配置加载: load_sources (config.json / config.yaml)
# ---------------------------------------------------------------------------

def sanitize_url(url: str) -> str:
    """清洗 URL: 自动剥掉首尾空白、反引号、单/双引号 — 防止 Markdown 格式被误写入配置。"""
    if not url:
        return ""
    return url.strip().strip("`").strip("'").strip('"').strip()


def load_sources(path: str) -> List[dict]:
    """读取配置文件, 返回启用的 sources 列表 (按 URL 去重, 保序)。"""
    import json

    with open(path, "r", encoding="utf-8") as f:
        text = f.read()

    if path.endswith((".yaml", ".yml")):
        try:
            import yaml                                    # 可选依赖
            data = yaml.safe_load(text)
        except ImportError:
            raise RuntimeError("YAML 配置需要 pyyaml: pip install pyyaml")
    else:
        data = json.loads(text)

    if not isinstance(data, dict):
        raise ValueError("配置文件顶层必须是对象/dict")
    srcs = data.get("sources")
    if not isinstance(srcs, list):
        raise ValueError("config.sources 必须是数组")

    out, seen = [], set()
    for src in srcs:
        if not isinstance(src, dict):
            raise ValueError("config.sources 的每一项必须是对象")
        enabled = src.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ValueError("source.enabled 必须是 true/false, 不能是字符串")
        if not enabled:
            continue
        raw_url = src.get("url", "")
        if not isinstance(raw_url, str):
            raise ValueError("source.url 必须是字符串")
        url = sanitize_url(raw_url)
        if not url.lower().startswith(("http://", "https://")):
            raise ValueError(f"source.url 仅允许 http(s): {url!r}")
        if url != raw_url.strip():
            name = src.get("name") or url.rsplit("/", 1)[-1] or url
            print(f"[config warn] 源 '{name}' 的 URL 含多余字符, 已自动清洗: "
                  f"{raw_url!r} → {url!r}", file=sys.stderr)
        if not url or url in seen:
            continue
        seen.add(url)
        out.append({"name": src.get("name") or url.rsplit("/", 1)[-1] or url,
                    "url": url})
    if not out:
        raise ValueError("config.sources 没有启用的源")
    return out


def _load_config_data(path: str) -> dict:
    import json

    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    if path.endswith((".yaml", ".yml")):
        try:
            import yaml
        except ImportError:
            raise RuntimeError("YAML 配置需要 pyyaml")
        data = yaml.safe_load(text) or {}
    else:
        data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("配置文件顶层必须是对象/dict")
    return data


def load_extra_rules(path: str) -> List[str]:
    """读取配置的 extra_rules: 本地补充规则 (上游未覆盖的缺口, 自主可控)。"""
    rules = _load_config_data(path).get("extra_rules", [])
    if not isinstance(rules, list):
        raise ValueError("config.extra_rules 必须是数组")
    out = []
    for ln in rules:
        if not isinstance(ln, str):
            raise ValueError("config.extra_rules 的每一项必须是字符串")
        ln = ln.strip()
        if ln and ln not in out:
            out.append(ln)
    return out


# 订阅只能调用客户端内置的 scriptlet, 不能下发任意 JS
SCRIPTLET_MARKERS = ("##+js(", "#%#//scriptlet(")
# scriptlet 前缀的域名可以宽松一些 (仍会挡掉明显畸形值), 但**不能复用**
# _DOMAIN_RE —— 那会覆盖上面的严格域名校验, 让裸 IP / 通配 / 下划线混进
# hosts 与纯域名产物。
_SCRIPTLET_DOMAIN_RE = re.compile(
    r"^[a-z0-9]([a-z0-9.*_-]*[a-z0-9])?(\.[a-z0-9_-]+)+$", re.I)


def _parens_balanced(s: str) -> bool:
    """括号配对检查, 跳过转义字符、引号字符串与字符类内的括号。

    朴素的 count("(") == count(")") 会把参数里含转义括号的合法正则
    (如 `##+js(acs, /a\\(b/)`) 误判成语法错误。
    """
    depth = 0
    quote = ""
    in_class = False
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if quote:
            if c == quote:
                quote = ""
        elif c in "'\"":
            quote = c
        elif in_class:
            if c == "]":
                in_class = False
        elif c == "[":
            in_class = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth < 0:
                return False
        i += 1
    return depth == 0 and not quote and not in_class


def load_scriptlet_rules(path: str) -> List[str]:
    """读取自研 scriptlet 文件 (config 的 scriptlet_file)。

    每行必须是 `<域名>` + `##+js(...)` / `#%#//scriptlet(...)`, 只允许调用
    客户端内置 scriptlet。无域名的通用 scriptlet 会报错 —— 这是本项目的
    策略 (uBO 官方允许 `##+js(...)`), 用于避免全局误伤。语法错误直接抛
    ValueError —— 带病规则会被客户端忽略 (等于没写), 必须在合并之前拦住。
    """
    if not path or not os.path.exists(path):
        return []
    out: List[str] = []
    with open(path, "r", encoding="utf-8") as f:
        for lineno, raw in enumerate(f, 1):
            ln = raw.strip()
            # 无域名的通用 scriptlet: uBO 允许, 但本项目只接收域名级规则;
            # 明确报错, 不要静默当成注释跳过。
            if ln.startswith(("#%#//scriptlet(", "##+js")):
                raise ValueError(
                    f"{path}:{lineno} 缺少域名 (本项目要求 <域名>##+js(...)): {ln!r}")
            if not ln or ln.startswith("!") or ln.startswith("#"):
                continue
            marker = next((m for m in SCRIPTLET_MARKERS if m in ln), None)
            if marker is None:
                raise ValueError(f"{path}:{lineno} 不是 scriptlet 规则: {ln!r}")
            domain = ln.split(marker, 1)[0].strip()
            if not _SCRIPTLET_DOMAIN_RE.match(domain):
                raise ValueError(f"{path}:{lineno} 域名不合法: {domain!r}")
            if not _parens_balanced(ln):
                raise ValueError(f"{path}:{lineno} 括号不配对: {ln!r}")
            # 名称允许带引号写法: #%#//scriptlet('name', ...)
            if not re.search(re.escape(marker) + r"\s*['\"]?[a-z0-9-]+", ln, re.I):
                raise ValueError(f"{path}:{lineno} 缺少 scriptlet 名称: {ln!r}")
            if ln not in out:
                out.append(ln)
    return out


def load_scriptlet_file(config_path: str) -> List[str]:
    """按 config.scriptlet_file 读取, 路径相对配置文件所在目录。"""
    data = _load_config_data(config_path)
    rel = str(data.get("scriptlet_file") or "").strip()
    if not rel:
        return []
    base = os.path.dirname(os.path.abspath(config_path))
    candidate = os.path.abspath(os.path.join(base, rel))
    if os.path.commonpath([base, candidate]) != base:
        raise ValueError(f"config.scriptlet_file 必须是配置目录内的相对路径: {rel!r}")
    return load_scriptlet_rules(candidate)


# ---------------------------------------------------------------------------
# 5. 输出层: write_outputs
# ---------------------------------------------------------------------------

# 北京时间 (开发文案: "时间对接北京时间")
BJT = timezone(timedelta(hours=8))

# ABP 兼容客户端 (Adblock Plus 等) 严格要求的首行语法声明
ABP_HEADER = "[Adblock Plus 2.0]"


def now_bjt() -> str:
    return datetime.now(BJT).strftime("%Y-%m-%d %H:%M:%S +0800")


def _header_lines(title: str, now: str, count: int, kind: str,
                  abp: bool = False) -> List[str]:
    title = title or "AdFilter Merge Base"   # 空 → 默认; 非空不作二次包装
    # 标题里的换行/制表符会把下一行变成未注释的规则 (config 可控), 清掉。
    title = re.sub(r"[\x00-\x1f\x7f]+", " ", title).strip()
    head = [ABP_HEADER] if abp else []       # ABP/uBO/AdGuard 认首行语法声明
    return head + [
        f"! Title: {title} · {kind}",
        f"! Description: 多上游广告过滤规则自动合并 (去重/归并/例外保护) — {kind}",
        "! Homepage: https://github.com/wansheng8/LJGZ",
        "! Licence: 各上游列表许可证的并集, 见 README 致谢部分",
        f"! Version: {now}",
        f"! Last Modified: {now} (北京时间 UTC+8)",
        "! Expires: 12 hours",
        f"! Rules: {count}",
        "",
    ]


def _write(path: str, lines: Iterable[str]) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines).rstrip("\n") + "\n")


def _chunk_by_bytes(lines: List[str], *, max_bytes: int) -> List[List[str]]:
    """把行列表切成若干卷, 每卷字节数 (含换行) ≤ max_bytes; 保持行序。"""
    chunks, cur, cur_bytes = [], [], 0
    for ln in lines:
        cost = len(ln.encode("utf-8")) + 1
        if cur and cur_bytes + cost > max_bytes:
            chunks.append(cur)
            cur, cur_bytes = [], 0
        cur.append(ln)
        cur_bytes += cost
    if cur:
        chunks.append(cur)
    return chunks


# ---------------------------------------------------------------------------
# 5.1 徽章文件: shields.io endpoint JSON + 本地静态 SVG (墙内可见, 不依赖外站)
# ---------------------------------------------------------------------------

def _fmt_wan(n: int) -> str:
    """449997 → '45.0万'; 123 → '123' (不足一万显示原数)。"""
    if n < 10000:
        return str(n)
    return f"{n / 10000:.1f}万"


def _strip_tz_bjt(now: str) -> str:
    """"2026-09-27 02:41:00 +0800" → "2026-09-27 02:41"。"""
    return now.split("+")[0].strip()[:16]


def _text_w(s: str, fs: int = 11) -> int:
    """估算文本像素宽 (CJK 全宽, 其余按比例)。"""
    import unicodedata
    w = 0.0
    for ch in s:
        if unicodedata.east_asian_width(ch) in ("W", "F"):
            w += fs
        elif ch == " ":
            w += fs * 0.36
        elif ch in "·|-–/:.":
            w += fs * 0.40
        elif ch.isdigit() or ch.isupper():
            w += fs * 0.66
        else:
            w += fs * 0.55
    return int(round(w))


def _svg_badge(label: str, message: str, color: str) -> str:
    """生成 shields 风格的静态 SVG 徽章 (双段圆角矩形)。color 为无 # 的 hex。"""
    fs, pad, H = 11, 11, 20
    lw = _text_w(label, fs) + pad * 2
    mw = _text_w(message, fs) + pad * 2
    W = lw + mw
    AMP, LT, GT, QUOT = chr(38), chr(60), chr(62), chr(34)

    def esc(s: str) -> str:
        return (s.replace(AMP, AMP + "amp;").replace(LT, AMP + "lt;")
                .replace(GT, AMP + "gt;").replace(QUOT, AMP + "quot;"))
    font = ("Segoe UI, PingFang SC, Hiragino Sans GB, Microsoft YaHei, "
            "Helvetica, Arial, sans-serif")
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
        f'role="img" aria-label="{esc(label)}: {esc(message)}">'
        f'<title>{esc(label)}: {esc(message)}</title>'
        f'<clipPath id="c"><rect width="{W}" height="{H}" rx="6"/></clipPath>'
        f'<g clip-path="url(#c)">'
        f'<rect width="{lw}" height="{H}" fill="#24292f"/>'
        f'<rect x="{lw}" width="{mw}" height="{H}" fill="#{color}"/>'
        f'<text x="{pad}" y="14.5" font-family="{font}" font-size="{fs}" '
        f'font-weight="600" fill="#ffffff">{esc(label)}</text>'
        f'<text x="{lw + pad}" y="14.5" font-family="{font}" font-size="{fs}" '
        f'font-weight="700" fill="#ffffff">{esc(message)}</text>'
        f'</g></svg>'
    )


def write_badge_files(outdir: str, stats: dict, now: str,
                      domains_lines: Optional[int] = None) -> Dict[str, str]:
    """生成 output/badge-*.json (shields endpoint) 与 badge-*.svg (README 直用)。

    domains_lines: hosts/domains 的实际行数 (去重后的主机名数)。徽章取自它,
    而不是折叠后的 all.txt 域名规则数 —— 用户订阅的是 domains.txt, 拿徽章
    数字去数文件行数必须对得上。
    """
    import json as _json

    os.makedirs(outdir, exist_ok=True)
    domains = domains_lines if domains_lines is not None \
        else stats.get("domains_unique", 0)
    rules = sum(stats.get(k, 0) for k in
                ("domains_unique", "network_unique",
                 "cosmetic_unique", "exceptions_unique"))
    updated = _strip_tz_bjt(now)
    specs = [
        ("rules",   "规则总数",     _fmt_wan(rules),   "10b981"),
        ("domains", "拦截域名",     _fmt_wan(domains), "3b82f6"),
        ("updated", "北京时间更新", updated,           "f59e0b"),
    ]
    paths: Dict[str, str] = {}
    for key, label, message, color in specs:
        endpoint = {"schemaVersion": 1, "label": label, "message": message,
                    "color": color, "cacheSeconds": 3600}
        jpath = os.path.join(outdir, f"badge-{key}.json")
        with open(jpath, "w", encoding="utf-8", newline="\n") as f:
            _json.dump(endpoint, f, ensure_ascii=False)
        paths[f"badge-{key}"] = jpath
        spath = os.path.join(outdir, f"badge-{key}.svg")
        with open(spath, "w", encoding="utf-8", newline="\n") as f:
            f.write(_svg_badge(label, message, color))
    # 固定信息徽章 (无数据依赖)
    for key, label, message, color in [
        ("cadence", "更新节奏", "每日 08:00 / 20:00", "8b5cf6"),
        ("compat",  "兼容",     "ABP · uBO · AdGuard · AGH · Pi-hole", "0891b2"),
    ]:
        with open(os.path.join(outdir, f"badge-{key}.svg"), "w",
                  encoding="utf-8", newline="\n") as f:
            f.write(_svg_badge(label, message, color))
    return paths


def write_outputs(res: MergeResult, outdir: str, *, title: str,
                  now: Optional[str] = None,
                  max_part_bytes: int = 18_000_000) -> Dict[str, str]:
    """把 MergeResult 写出为各类订阅文件, 返回 {用途: 路径} 映射。

    · all.txt: 全格式 (域名拦截 + 网络规则 + 元素隐藏 + 例外)
    · adguard.txt: AdGuard Home DNS 订阅
    · hosts.txt / domains.txt / whitelist.txt: DNS 层与纯域名
    all-part-*.txt: 把 all.txt 正文按 max_part_bytes 切卷, 每卷自带完整头部
    (含 [Adblock Plus 2.0] 首行), 多卷全部订阅 == 完整 all.txt;
    用于绕过 jsDelivr 20MB 单文件上限。
    """
    os.makedirs(outdir, exist_ok=True)
    now = now or now_bjt()

    n_all = (len(res.all_blocks) + len(res.all_network)
             + len(res.all_cosmetic) + len(res.all_exceptions))
    n_dns = len(res.adguard_dns)
    n_hosts = len(res.hosts)
    n_dom = len(res.domains)

    paths = {}

    all_body = res.all_blocks + res.all_network + res.all_cosmetic + res.all_exceptions
    # 清理上一轮遗留的分卷文件 (本轮可能不再产生, 或卷数减少)
    for old in glob(os.path.join(outdir, "all-part-*.txt")):
        os.remove(old)
    paths["all"] = os.path.join(outdir, "all.txt")
    _write(paths["all"],
           _header_lines(title, now, n_all, "全格式", abp=True) + all_body)

    # CDN 分卷 (jsDelivr 单文件 <20MB)
    all_parts: List[str] = []
    all_path_size = os.path.getsize(paths["all"])
    if all_path_size > max_part_bytes:
        chunks = _chunk_by_bytes(all_body, max_bytes=max_part_bytes - 4096)
        for ix, chunk in enumerate(chunks, 1):
            key = f"all-part-{ix:02d}"
            paths[key] = os.path.join(outdir, key + ".txt")
            all_parts.append(key + ".txt")
            _write(paths[key],
                   _header_lines(title, now, len(chunk),
                                 f"全格式 分卷 {ix}/{len(chunks)}", abp=True)
                   + chunk)

    paths["adguard"] = os.path.join(outdir, "adguard.txt")
    _write(paths["adguard"],
           _header_lines(title, now, n_dns, "AdGuard Home DNS", abp=True)
           + res.adguard_dns)

    paths["hosts"] = os.path.join(outdir, "hosts.txt")
    hosts_lines = []
    for ln in _header_lines(title, now, n_hosts, "hosts"):
        hosts_lines.append("# " + ln[2:] if ln.startswith("! ") else ln)
    _write(paths["hosts"], hosts_lines + res.hosts)

    paths["domains"] = os.path.join(outdir, "domains.txt")
    dom_head = [("# " + ln[2:]) if ln.startswith("! ") else ln
                for ln in _header_lines(title, now, n_dom, "纯域名")]
    _write(paths["domains"], dom_head + res.domains)

    paths["whitelist"] = os.path.join(outdir, "whitelist.txt")
    # 内容是 ABP 例外规则 (@@...), 按订阅格式写: ABP 头 + ! 注释
    _write(paths["whitelist"],
           _header_lines(title, now, len(res.whitelist), "DNS 白名单", abp=True)
           + res.whitelist)

    paths["stats"] = os.path.join(outdir, "stats.json")
    import json as _json
    # 分卷文件名随体积动态变化; 订阅页据此渲染分卷条目, 避免把卷数写死。
    res.stats["all_parts"] = all_parts
    with open(paths["stats"], "w", encoding="utf-8", newline="\n") as f:
        _json.dump(res.stats, f, ensure_ascii=False, indent=2, sort_keys=True)

    paths.update(write_badge_files(outdir, res.stats, now,
                                   domains_lines=len(res.domains)))

    return paths


# ---------------------------------------------------------------------------
# 6. 主流程: run() + CLI
# ---------------------------------------------------------------------------

def run(config_path: str, *, outdir: str, transport=None,
        retries: int = 3, retry_delay: float = 2.0,
        max_workers: int = 6) -> dict:
    """下载全部源 → 解析合并 → 写出输出。返回运行报告 dict。

    下载阶段并行 (ThreadPoolExecutor, 默认 6 worker): 串行时 22 源 × 最坏
    94s/源 ≈ 35 分钟, 会顶爆 CI 的 job timeout (30min) 被取消 (2026-10-05
    schedule run 实测 15min cancelled 即此类); 并行 6 路后最坏 ≈ 7 分钟。
    合并阶段仍串行 (Merger 非线程安全), 按源序保序填充报告。
    """
    import concurrent.futures

    sources = load_sources(config_path)
    texts: Dict[str, str] = {}       # url → 下载文本
    failed = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        futs = {pool.submit(fetch_text, src["url"], transport=transport,
                            retries=retries, retry_delay=retry_delay): src
                for src in sources}
        for fut in concurrent.futures.as_completed(futs):
            src = futs[fut]
            try:
                text = fut.result()
                if not text.strip():
                    raise FetchError("源返回空内容")
                texts[src["url"]] = text
            except FetchError as e:
                failed.append({"name": src["name"], "error": str(e)})
                print(f"[warn] 源下载失败, 跳过: {src['name']} — {e}",
                      file=sys.stderr)

    if not texts:
        raise FetchError("所有上游源均下载失败, 拒绝生成空列表")

    merger = Merger()
    ok = []
    for src in sources:                          # 按源序合并, 报告保序
        if src["url"] not in texts:
            continue
        n_before = len(merger._dom_imp) + len(merger._net) + \
            len(merger._cosmetic) + len(merger._exc)
        merger.add_lines(texts[src["url"]].splitlines(), source=src["name"])
        n_after = len(merger._dom_imp) + len(merger._net) + \
            len(merger._cosmetic) + len(merger._exc)
        ok.append({"name": src["name"], "rules_added": n_after - n_before})

    # 本地补充规则 (config 的 extra_rules) — 最后合入, 优先级最高
    extras = load_extra_rules(config_path)
    if extras:
        merger.add_lines(extras, source="local-additions")
    # 自研 scriptlet — 优先级也是最高, 放在最后
    scriptlets = load_scriptlet_file(config_path)
    if scriptlets:
        merger.add_lines(scriptlets, source="local-scriptlets")

    res = merger.finalize()
    total_rules = sum(res.stats.get(k, 0) for k in (
        "domains_unique", "network_unique", "cosmetic_unique", "exceptions_unique"))
    if total_rules == 0:
        raise FetchError("合并结果为空 (全部源都没有可解析规则), 拒绝发布空列表")
    # 源统计并入 stats.json (订阅中心/徽章动态化数据源)
    res.stats["sources_total"] = len(sources)
    res.stats["sources_ok"] = len(ok)
    res.stats["sources_failed"] = len(failed)
    res.stats["scriptlet_rules"] = sum(
        1 for ln in res.all_cosmetic
        if any(m in ln for m in SCRIPTLET_MARKERS))
    title = str(_load_config_data(config_path).get("title") or "AdFilter Merge")
    paths = write_outputs(res, outdir, title=title)

    return {
        "paths": paths,
        "sources_ok": len(ok),
        "sources_failed": len(failed),
        "sources_detail": ok + failed,
        "stats": res.stats,
        "now_bjt": now_bjt(),
    }


def main(argv=None) -> int:
    import argparse
    import json as _json

    ap = argparse.ArgumentParser(
        prog="merge_filters",
        description="广告过滤规则收集·转换·合并·去重引擎 (北京时间)")
    ap.add_argument("--config", default="config.json",
                    help="配置文件 (config.json 或 config.yaml)")
    ap.add_argument("--outdir", default=None,
                    help="输出目录 (默认: 配置文件中的 output.dir 或 ./output)")
    ap.add_argument("--test", action="store_true",
                    help="仅运行内置自检 (解析/合并样例), 不下载不写文件")
    args = ap.parse_args(argv)

    if args.test:
        return _selftest()

    outdir = args.outdir
    if not outdir:
        with open(args.config, "r", encoding="utf-8") as f:
            text = f.read()
        if args.config.endswith((".yaml", ".yml")):
            try:
                import yaml
                data = yaml.safe_load(text)
            except ImportError:
                raise SystemExit("YAML 配置需要 pyyaml")
        else:
            data = _json.loads(text)
        outdir = (data.get("output") or {}).get("dir") or "output"

    report = run(args.config, outdir=outdir)
    print(_json.dumps({
        "sources_ok": report["sources_ok"],
        "sources_failed": report["sources_failed"],
        "stats": report["stats"],
        "now_bjt": report["now_bjt"],
        "paths": report["paths"],
    }, ensure_ascii=False, indent=2))
    return 0 if report["sources_failed"] == 0 else 1


def _selftest() -> int:
    """快速冒烟: 若干代表性行进解析+合并, 断言分类结果, 失败返回非零。"""
    sample = [
        "||example.com^", "0.0.0.0 ads.example.com", "js.io",
        "||ads.com^$script", "@@||good.com^$document", "a.com##.ad",
        # 路径规则不得被当成 /regex/ 截断
        "/a/display.php?$script",
        # 例外层的 $badfilter 必须抵消目标例外, 自身也不输出
        "@@||cancel.com^$document", "@@||cancel.com^$document,badfilter",
        "! comment", "[Adblock Plus 2.0]", "", "junk line",
    ]
    m = Merger()
    m.add_lines(sample)
    res = m.finalize()
    import json as _json
    print(_json.dumps(res.stats, ensure_ascii=False, indent=2))
    print(f"domains={res.domains}")

    problems = []
    missing_domains = {"example.com", "ads.example.com", "js.io"} - set(res.domains)
    if missing_domains:
        problems.append("域名缺失: " + ", ".join(sorted(missing_domains)))
    for raw in ("||ads.com^$script", "/a/display.php?$script"):
        if raw not in res.all_network:
            problems.append("网络规则缺失: " + raw)
    if "a.com##.ad" not in res.all_cosmetic:
        problems.append("元素隐藏规则缺失: a.com##.ad")
    if "@@||good.com^$document" not in res.all_exceptions:
        problems.append("例外规则缺失: @@||good.com^$document")
    if "@@||cancel.com^$document" in res.all_exceptions:
        problems.append("$badfilter 未取消目标例外")
    if any("badfilter" in e.lower() for e in res.all_exceptions):
        problems.append("产物残留 badfilter 例外行")

    if problems:
        print("selftest FAILED:\n  " + "\n  ".join(problems))
        return 1
    print("selftest OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
